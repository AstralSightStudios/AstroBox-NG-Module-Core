use std::{
    fs::{self, File},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::Result;
use chrono::Local;
use etherparse::{Icmpv4Header, Icmpv4Type};
use ipstack::{
    IpNumber, IpStack, IpStackConfig, IpStackStream, IpStackTcpStream, IpStackUdpStream,
    IpStackUnknownTransport,
};
use pb::xiaomi::protocol;
use pcap_file::pcap::PcapWriter;
use prost::Message;
use tokio::sync::mpsc::error::TrySendError;
use tokio::{
    io::{self, AsyncWriteExt},
    net::TcpStream,
    runtime::Handle,
    sync::{mpsc, watch},
};
use tokio_util::sync::PollSender;
use udp_stream::UdpStream;

use crate::{
    anyhow_site,
    device::xiaomi::{
        XiaomiDevice,
        config::NetworkConfig,
        packet::{
            self,
            v2::layer2::{L2Channel, L2OpCode, L2Packet},
        },
        system::{XiaomiSystemExt, register_xiaomi_system_ext_on_l2packet},
    },
    ecs::{Component, access::with_device_component_mut},
};
use parking_lot::Mutex;

mod dhcp;
mod meter;
mod tun;

use dhcp::maybe_build_reply;
use meter::BandwidthMeter;
use tun::MiWearTunDevice;

#[derive(Clone, Copy, Debug, Default, serde::Serialize)]
pub struct NetWorkSpeed {
    pub write: f64,
    pub read: f64,
}

#[derive(Component, serde::Serialize)]
pub struct NetworkComponent {
    #[serde(skip_serializing)]
    config: NetworkConfig,
}

impl NetworkComponent {
    pub fn new(config: NetworkConfig) -> Self {
        Self { config }
    }

    pub fn config(&self) -> &NetworkConfig {
        &self.config
    }
}

#[derive(Component)]
pub struct NetworkSystem {
    owner_id: String,
    runtime: Mutex<Option<NetworkRuntime>>,
    meter: Mutex<Option<BandwidthMeter>>,
}

impl Default for NetworkSystem {
    fn default() -> Self {
        Self::new(String::new())
    }
}

impl NetworkSystem {
    pub fn new(owner_id: String) -> Self {
        register_xiaomi_system_ext_on_l2packet::<Self>();
        Self {
            owner_id,
            runtime: Mutex::new(None),
            meter: Mutex::new(None),
        }
    }

    pub fn ensure_runtime(&mut self, handle: Handle, config: NetworkConfig) -> Result<()> {
        if self.runtime.lock().is_some() {
            return Ok(());
        }
        if self.owner_id.is_empty() {
            return Err(anyhow_site!("NetworkSystem missing owner"));
        }
        let meter_window = Duration::from_secs(config.meter_window_secs.max(1));
        let meter = BandwidthMeter::new(meter_window);
        let runtime = NetworkRuntime::new(self.owner_id.clone(), config, handle, &meter)?;
        *self.runtime.lock() = Some(runtime);
        *self.meter.lock() = Some(meter);
        Ok(())
    }

    pub fn sync_network_status(&mut self) -> Result<()> {
        with_device_component_mut::<XiaomiDevice, _, _>(self.owner_id.clone(), |dev| {
            packet::cipher::enqueue_pb_packet(
                dev,
                build_sync_network_status(),
                "NetworkComponent::sync_network_status",
            );
        })
        .map_err(|err| anyhow_site!("failed to access resource config: {:?}", err))?;

        Ok(())
    }

    pub fn get_speed(&self) -> NetWorkSpeed {
        let meter = self.meter.lock().as_ref().unwrap().clone();
        NetWorkSpeed {
            write: meter.write_speed(),
            read: meter.read_speed(),
        }
    }
}

impl XiaomiSystemExt for NetworkSystem {
    fn on_layer2_packet(&mut self, channel: L2Channel, _opcode: L2OpCode, payload: &[u8]) {
        if channel == L2Channel::Pb {
            self.handle_pb_payload(payload);
            return;
        }
        if channel != L2Channel::Network {
            return;
        }

        if log::log_enabled!(log::Level::Trace) {
            log::trace!(
                "[NetworkSystem] received network packet: {}",
                crate::tools::to_hex_string(payload)
            );
        } else {
            log::debug!(
                "[NetworkSystem] received network packet ({} bytes)",
                payload.len()
            );
        }

        if let Some(runtime) = self.runtime.lock().as_ref() {
            if let Err(err) = runtime.push_inbound(payload.to_vec()) {
                match err {
                    IngressError::Closed => {
                        log::debug!("[NetworkSystem] ingress closed, dropping packet");
                    }
                    IngressError::Backpressure => {
                        log::warn!("[NetworkSystem] ingress overwhelmed, dropping packet");
                    }
                }
            }
        } else {
            log::trace!("[NetworkSystem] runtime not ready; dropping network packet");
        }
    }
}

impl NetworkSystem {
    /// 手环要用网时会发 REQUEST_NETWORK_PROXY 向手机要代理，配对的回包是 SYNC_NETWORK_STATUS
    /// （同 REQUEST_PHONE_APP_STATUS → SYNC_PHONE_APP_STATUS 的命名规律）。以前这个请求没人接，
    /// 手环只在认证后收到过一次网络状态；它自己把蓝牙网卡关掉再想重开时就一直等不到回应，
    /// 快应用的 fetch 发不出去，非得重连（认证后那一次同步）才恢复。
    fn handle_pb_payload(&mut self, payload: &[u8]) {
        // 每个 PB 包都会经过这里，先只看头两个字段，不是这条请求就不做完整解码。
        if peek_wear_packet_header(payload)
            != Some((
                protocol::wear_packet::Type::System as u64,
                protocol::system::SystemId::RequestNetworkProxy as u64,
            ))
        {
            return;
        }
        let request = protocol::WearPacket::decode(payload)
            .ok()
            .and_then(|packet| match packet.payload {
                Some(protocol::wear_packet::Payload::System(system)) => system.payload,
                _ => None,
            });
        log::info!(
            "[NetworkSystem] device {} requested network proxy: {:?}",
            self.owner_id,
            request
        );
        if let Err(err) = self.sync_network_status() {
            log::warn!("[NetworkSystem] failed to answer network proxy request: {err:?}");
        }
    }
}

/// 读出 WearPacket 的 `type`（字段 1）和 `id`（字段 2）。prost 按字段号顺序编码，两者都在最前面。
fn peek_wear_packet_header(payload: &[u8]) -> Option<(u64, u64)> {
    fn read_varint(bytes: &[u8], pos: &mut usize) -> Option<u64> {
        let mut value = 0u64;
        for shift in (0..64).step_by(7) {
            let byte = *bytes.get(*pos)?;
            *pos += 1;
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Some(value);
            }
        }
        None
    }

    let mut pos = 0usize;
    if read_varint(payload, &mut pos)? != (1 << 3) {
        return None;
    }
    let packet_type = read_varint(payload, &mut pos)?;
    if read_varint(payload, &mut pos)? != (2 << 3) {
        return None;
    }
    let packet_id = read_varint(payload, &mut pos)?;
    Some((packet_type, packet_id))
}

fn build_sync_network_status() -> protocol::WearPacket {
    let network_status = protocol::NetworkStatus { capability: 2 };

    let pkt_payload = protocol::System {
        payload: Some(protocol::system::Payload::NetworkStatus(network_status)),
    };

    let pkt = protocol::WearPacket {
        r#type: protocol::wear_packet::Type::System as i32,
        id: protocol::system::SystemId::SyncNetworkStatus as u32,
        payload: Some(protocol::wear_packet::Payload::System(pkt_payload)),
    };

    pkt
}

/// 手环的一次 TCP 连接最多替它等这么久。Windows 上连一个丢 SYN 的地址要 21 秒才报错。
const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// 协议栈意外停掉后的重建间隔：连续失败时翻倍，封顶。
const STACK_RESTART_DELAY_MIN: Duration = Duration::from_millis(500);
const STACK_RESTART_DELAY_MAX: Duration = Duration::from_secs(8);
/// 一次跑满这么久才算稳定，重建间隔回到最小值。
const STACK_STABLE_AFTER: Duration = Duration::from_secs(30);

struct NetworkRuntime {
    ingress_tx: mpsc::Sender<Vec<u8>>,
    shutdown: watch::Sender<bool>,
    tasks: Vec<crate::asyncrt::TaskHandle>,
}

impl NetworkRuntime {
    fn new(
        owner: String,
        config: NetworkConfig,
        handle: Handle,
        meter: &BandwidthMeter,
    ) -> Result<Self> {
        let ingress_capacity = config.ingress_buffer.max(1);
        let tun_capacity = config.tun_buffer.max(1);
        let outbound_capacity = config.outbound_buffer.max(1);

        let (ingress_tx, mut ingress_rx) = mpsc::channel::<Vec<u8>>(ingress_capacity);
        // 协议栈重建时换一条新的入站通道；入口循环每一包都从这里取当前那条。
        let (initial_tun_tx, initial_tun_rx) = mpsc::channel::<Vec<u8>>(tun_capacity);
        let tun_tx = Arc::new(Mutex::new(initial_tun_tx));
        let (send_tx, mut send_rx) = mpsc::channel::<Vec<u8>>(outbound_capacity);
        let capture = prepare_capture_writer(&owner, &config);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let mut tasks = Vec::new();

        // 入口循环：设备 -> 协议栈（带 DHCP 处理）
        {
            let owner_clone = owner.clone();
            let tun_tx = tun_tx.clone();
            let mut shutdown = shutdown_rx.clone();
            tasks.push(crate::asyncrt::spawn_with_handle(
                async move {
                    loop {
                        tokio::select! {
                            packet = ingress_rx.recv() => {
                                let Some(data) = packet else { break };
                                match maybe_build_reply(&data) {
                                    Ok(Some(reply)) => {
                                        if let Err(err) = enqueue_network_payload(&owner_clone, reply).await {
                                            log::error!("[NetworkRuntime] failed to send DHCP reply: {err:?}");
                                        }
                                        continue;
                                    }
                                    Ok(None) => {}
                                    Err(err) => log::warn!("[NetworkRuntime] DHCP parse error: {err:?}"),
                                }

                                let sender = tun_tx.lock().clone();
                                if sender.send(data).await.is_err() {
                                    // 协议栈正在重建，旧通道已经关了；丢这一包，TCP 会自己重传。
                                    log::debug!("[NetworkRuntime] network stack restarting, dropping inbound packet");
                                }
                            }
                            _ = shutdown.changed() => break,
                        }
                    }
                },
                handle.clone(),
            ));
        }

        // 发送循环：协议栈 -> 设备
        {
            let owner_clone = owner.clone();
            let mut shutdown = shutdown_rx.clone();
            tasks.push(crate::asyncrt::spawn_with_handle(
                async move {
                    let mut failures = 0usize;
                    loop {
                        tokio::select! {
                            packet = send_rx.recv() => {
                                let Some(payload) = packet else { break };
                                match enqueue_network_payload(&owner_clone, payload).await {
                                    Ok(()) => failures = 0,
                                    Err(err) => {
                                        // 不能退出：以前这里 break，出口通道随之关闭，协议栈下一次写出
                                        // 就报错整体停掉，手环再也上不了网，只有重连才能恢复。丢这一包就好。
                                        failures += 1;
                                        if failures == 1 || failures % 200 == 0 {
                                            log::warn!("[NetworkRuntime] failed to send network payload ({failures}x): {err:?}");
                                        }
                                    }
                                }
                            }
                            _ = shutdown.changed() => break,
                        }
                    }
                },
                handle.clone(),
            ));
        }

        // IpStack 处理循环：协议栈停了就换一套新的，不能让整个会话从此断网。
        {
            let owner_clone = owner.clone();
            let mut shutdown = shutdown_rx.clone();
            let meter_for_stack = meter.clone();
            let mtu = config.mtu;
            tasks.push(crate::asyncrt::spawn_with_handle(
                async move {
                    let session_count = Arc::new(AtomicUsize::new(0));
                    let serial = Arc::new(AtomicUsize::new(0));
                    let mut capture = capture;
                    let mut next_rx = Some(initial_tun_rx);
                    let mut restart_delay = STACK_RESTART_DELAY_MIN;
                    loop {
                        let tun_rx = match next_rx.take() {
                            Some(rx) => rx,
                            None => {
                                let (tx, rx) = mpsc::channel::<Vec<u8>>(tun_capacity);
                                *tun_tx.lock() = tx;
                                rx
                            }
                        };
                        let tun_device = MiWearTunDevice {
                            rx: tun_rx,
                            tx_send: PollSender::new(send_tx.clone()),
                            capture: capture.take(),
                            meter: meter_for_stack.clone(),
                        };
                        let mut stack_cfg = IpStackConfig::default();
                        stack_cfg.mtu(mtu);
                        let mut ip_stack = IpStack::new(stack_cfg, tun_device);
                        let started_at = Instant::now();
                        log::info!(
                            "[NetworkRuntime] network stack started for {} (mtu={})",
                            owner_clone,
                            mtu
                        );

                        let halted = loop {
                            tokio::select! {
                                accept_res = ip_stack.accept() => match accept_res {
                                    Ok(stream) => {
                                        let id = serial.fetch_add(1, Ordering::Relaxed);
                                        handle_stream(id, stream, &session_count);
                                    }
                                    Err(err) => break Some(err),
                                },
                                _ = shutdown.changed() => break None,
                            }
                        };
                        drop(ip_stack);

                        let Some(err) = halted else {
                            log::info!(
                                "[NetworkRuntime] shutting down network stack for {}",
                                owner_clone
                            );
                            break;
                        };
                        if started_at.elapsed() >= STACK_STABLE_AFTER {
                            restart_delay = STACK_RESTART_DELAY_MIN;
                        }
                        log::error!(
                            "[NetworkRuntime] IpStack halted with error: {err}; restarting in {:?}",
                            restart_delay
                        );
                        tokio::select! {
                            _ = tokio::time::sleep(restart_delay) => {}
                            _ = shutdown.changed() => break,
                        }
                        restart_delay = (restart_delay * 2).min(STACK_RESTART_DELAY_MAX);
                    }
                },
                handle,
            ));
        }

        Ok(Self {
            ingress_tx,
            shutdown: shutdown_tx,
            tasks,
        })
    }

    fn push_inbound(&self, packet: Vec<u8>) -> Result<(), IngressError> {
        self.ingress_tx.try_send(packet).map_err(|err| match err {
            TrySendError::Full(_) => IngressError::Backpressure,
            TrySendError::Closed(_) => IngressError::Closed,
        })
    }
}

fn handle_stream(id: usize, stream: IpStackStream, session_count: &Arc<AtomicUsize>) {
    match stream {
        IpStackStream::Tcp(tcp) => spawn_tcp_session(id, tcp, session_count.clone()),
        IpStackStream::Udp(udp) => spawn_udp_session(id, udp, session_count.clone()),
        IpStackStream::UnknownTransport(pkt) => reply_icmp_echo(pkt),
        IpStackStream::UnknownNetwork(pkt) => {
            log::debug!(
                "[NetworkRuntime] unknown network payload ({} bytes)",
                pkt.len()
            );
        }
    }
}

/// 连接放在会话自己的任务里。以前在 accept 循环里原地 await：一个连不上的地址
/// （Windows 上要等满 21 秒）会把之后所有新连接——包括 DNS——全部堵在后面，
/// 手环那边的请求一个接一个超时，越积越多，只有重连清掉协议栈才恢复。
fn spawn_tcp_session(id: usize, mut tcp: IpStackTcpStream, counter: Arc<AtomicUsize>) {
    let remote_addr = tcp.peer_addr();
    crate::asyncrt::spawn(async move {
        let mut peer =
            match tokio::time::timeout(TCP_CONNECT_TIMEOUT, TcpStream::connect(remote_addr)).await
            {
                Ok(Ok(stream)) => stream,
                Ok(Err(err)) => {
                    log::warn!("[NetworkRuntime] TCP#{id} connect {remote_addr} failed: {err}");
                    return;
                }
                Err(_) => {
                    log::warn!(
                        "[NetworkRuntime] TCP#{id} connect {remote_addr} timed out after {:?}",
                        TCP_CONNECT_TIMEOUT
                    );
                    return;
                }
            };
        // 手环那边是小包交互，别让 Nagle 攒包（官方代理同样设了 TCP_NODELAY）。
        let _ = peer.set_nodelay(true);
        let count = counter.fetch_add(1, Ordering::Relaxed) + 1;
        log::info!("[NetworkRuntime] TCP#{id} established -> {remote_addr}, sessions={count}");
        if let Err(err) = io::copy_bidirectional(&mut tcp, &mut peer).await {
            log::info!("[NetworkRuntime] TCP#{id} ended with error: {err}");
        }
        let _ = peer.shutdown().await;
        let _ = tcp.shutdown().await;
        let remaining = counter.fetch_sub(1, Ordering::Relaxed) - 1;
        log::info!("[NetworkRuntime] TCP#{id} closed, sessions={remaining}");
    });
}

fn spawn_udp_session(id: usize, mut udp: IpStackUdpStream, counter: Arc<AtomicUsize>) {
    let local_addr = udp.local_addr();
    let remote_addr = udp.peer_addr();
    crate::asyncrt::spawn(async move {
        let mut peer = match UdpStream::connect(remote_addr).await {
            Ok(stream) => stream,
            Err(err) => {
                log::warn!(
                    "[NetworkRuntime] UDP#{id} connect failed {local_addr} -> {remote_addr}: {err}"
                );
                return;
            }
        };
        let count = counter.fetch_add(1, Ordering::Relaxed) + 1;
        log::info!(
            "[NetworkRuntime] UDP#{id} established {} -> {}, sessions={count}",
            local_addr,
            remote_addr
        );
        if let Err(err) = io::copy_bidirectional(&mut udp, &mut peer).await {
            log::info!(
                "[NetworkRuntime] UDP#{id} ended with error: {err} ({} -> {})",
                local_addr,
                remote_addr
            );
        }
        peer.shutdown();
        let _ = udp.shutdown().await;
        let remaining = counter.fetch_sub(1, Ordering::Relaxed) - 1;
        log::info!(
            "[NetworkRuntime] UDP#{id} closed, sessions={remaining} ({} -> {})",
            local_addr,
            remote_addr
        );
    });
}

fn reply_icmp_echo(pkt: IpStackUnknownTransport) {
    if pkt.src_addr().is_ipv4() && pkt.ip_protocol() == IpNumber::ICMP {
        if let Ok((header, payload)) = Icmpv4Header::from_slice(pkt.payload()) {
            if let Icmpv4Type::EchoRequest(echo) = header.icmp_type {
                let mut response = Icmpv4Header::new(Icmpv4Type::EchoReply(echo));
                response.update_checksum(payload);
                let mut bytes = response.to_bytes().to_vec();
                bytes.extend_from_slice(payload);
                if let Err(err) = pkt.send(bytes) {
                    log::warn!("[NetworkRuntime] ICMP send failed: {err}");
                } else {
                    log::info!("[NetworkRuntime] ICMP echo replied");
                }
                return;
            }
        }
    }
    log::debug!(
        "[NetworkRuntime] unknown transport {:?}",
        pkt.ip_protocol()
    );
}

impl Drop for NetworkRuntime {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
        for task in self.tasks.drain(..) {
            #[cfg(not(target_arch = "wasm32"))]
            task.abort();
        }
    }
}

#[derive(Debug)]
enum IngressError {
    Backpressure,
    Closed,
}

async fn enqueue_network_payload(owner: &str, payload: Vec<u8>) -> Result<()> {
    let owner_id = owner.to_string();
    crate::ecs::with_rt_mut(move |rt| {
        rt.with_device_mut(&owner_id, |world, entity| {
            let dev = world
                .get_mut::<XiaomiDevice>(entity)
                .ok_or_else(|| anyhow_site!("device {} not found for network send", owner_id))?;
            dev.sar
                .lock()
                .enqueue(L2Packet::new(L2Channel::Network, L2OpCode::Write, payload).to_bytes());
            Ok(())
        })
        .ok_or_else(|| anyhow_site!("device {} not found for network send", owner_id))?
    })
    .await
}

fn prepare_capture_writer(owner: &str, config: &NetworkConfig) -> Option<PcapWriter<File>> {
    if !config.enable_capture {
        return None;
    }
    let base_dir: PathBuf = config
        .capture_dir
        .as_deref()
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join("astrobox_rslogs"));
    if let Err(err) = fs::create_dir_all(&base_dir) {
        log::warn!(
            "[NetworkRuntime] failed to create pcap dir {}: {}",
            base_dir.display(),
            err
        );
        return None;
    }
    let timestamp = Local::now().format("%Y%m%d_%H%M%S");
    let sanitized_owner = owner.replace(':', "_");
    let file_path = base_dir.join(format!("{sanitized_owner}_{timestamp}.pcap"));
    match File::create(&file_path) {
        Ok(file) => match PcapWriter::new(file) {
            Ok(writer) => Some(writer),
            Err(err) => {
                log::warn!(
                    "[NetworkRuntime] failed to initialise pcap writer {}: {}",
                    file_path.display(),
                    err
                );
                None
            }
        },
        Err(err) => {
            log::warn!(
                "[NetworkRuntime] failed to create pcap file {}: {}",
                file_path.display(),
                err
            );
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode(packet: protocol::WearPacket) -> Vec<u8> {
        packet.encode_to_vec()
    }

    #[test]
    fn peeks_network_proxy_request_header() {
        let request = protocol::WearPacket {
            r#type: protocol::wear_packet::Type::System as i32,
            id: protocol::system::SystemId::RequestNetworkProxy as u32,
            payload: Some(protocol::wear_packet::Payload::System(protocol::System {
                payload: Some(protocol::system::Payload::NetworkProxyRequest(
                    protocol::network_proxy::Request {
                        r#type: protocol::network_proxy::Type::Pan as i32,
                    },
                )),
            })),
        };
        assert_eq!(
            peek_wear_packet_header(&encode(request)),
            Some((
                protocol::wear_packet::Type::System as u64,
                protocol::system::SystemId::RequestNetworkProxy as u64,
            ))
        );
    }

    #[test]
    fn peek_rejects_other_packets_and_garbage() {
        let status = build_sync_network_status();
        assert_ne!(
            peek_wear_packet_header(&encode(status)),
            Some((
                protocol::wear_packet::Type::System as u64,
                protocol::system::SystemId::RequestNetworkProxy as u64,
            ))
        );
        assert_eq!(peek_wear_packet_header(&[]), None);
        assert_eq!(peek_wear_packet_header(&[0x08]), None);
        assert_eq!(peek_wear_packet_header(&[0x12, 0x00]), None);
    }
}
