//! OPPO Watch S 的每个连接独立维护认证状态和服务通道。
mod link;
mod negotiation;
pub use negotiation::endpoint_answer;
mod glyphix;
mod services;
pub mod service;
#[cfg(test)]
mod tests;

use anyhow::{Context, Result, bail, ensure};
use prost::Message;
use serde_json::Value;
use std::{
    collections::{HashMap, VecDeque},
    sync::Arc,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

pub use service::{
    OwsCommand, OwsHandle, OwsOutput, OwsSessionInfo, OwsTransport, connect as connect_session,
    next_session_id,
};

#[derive(Clone)]
pub struct Bond {
    pub local: [u8; 6],
    pub remote: [u8; 6],
    pub alias: [u8; 6],
    pub key: Zeroizing<[u8; 16]>,
}

pub trait Wire: Send {
    fn send(&mut self, framed: &[u8]) -> Result<()>;
    fn receive(&mut self, timeout: Duration) -> Result<Option<Vec<u8>>>;
    fn connected(&self) -> bool;
    fn authenticated(&mut self) -> Result<()> {
        Ok(())
    }
    fn secondary(&self) -> Result<Option<Box<dyn Wire>>> {
        Ok(None)
    }
}

pub trait Mas: Send {
    fn run(&mut self, metadata: Value, body: &[u8]) -> Result<(Value, Vec<u8>)>;
    fn seed(&self) -> Result<String>;
    fn hash(&self) -> &str;
    fn icon(&self, data: &[u8]) -> Result<Vec<u8>>;
}
pub trait Host: Send + Sync {
    fn mas(&self) -> Result<Box<dyn Mas>>;
    fn progress(&self, done: usize, total: usize);
}

fn random<const N: usize>() -> Result<[u8; N]> {
    let mut buffer = [0; N];
    getrandom::getrandom(&mut buffer).map_err(|_| anyhow::anyhow!("无法生成 OAF 随机数"))?;
    Ok(buffer)
}

struct Packet {
    service: u16,
    channel: usize,
    cmd: u16,
    data: Vec<u8>,
}

#[derive(Message)]
struct Mode {
    #[prost(int32, optional, tag = "1")]
    work: Option<i32>,
    #[prost(int32, tag = "2")]
    seq: i32,
}

struct Session {
    link: link::Link,
    bond: Bond,
    host: Arc<dyn Host>,
    agents: HashMap<u16, u16>,
    channels: HashMap<u16, Vec<u16>>,
    inbox: VecDeque<Packet>,
    main_required: bool,
    glyph: glyphix::State,
}

const TIMEOUT: Duration = Duration::from_secs(10);
#[derive(Debug)]
struct MissingDeviceManager;
impl std::fmt::Display for MissingDeviceManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("手表未提供设备管理服务")
    }
}
impl std::error::Error for MissingDeviceManager {}
fn secure(service: u16, cmd: u16) -> bool {
    service == 1
        && !matches!(
            cmd,
            4 | 5 | 7 | 8 | 15 | 40 | 52 | 56 | 57 | 20 | 29 | 35 | 49 | 132 | 135 | 141 | 147
        )
}

impl Session {
    fn new(wire: Box<dyn Wire>, bond: Bond, host: Arc<dyn Host>) -> Self {
        Self {
            link: link::Link::new(wire),
            bond,
            host,
            agents: HashMap::new(),
            channels: HashMap::new(),
            inbox: VecDeque::new(),
            main_required: false,
            glyph: Default::default(),
        }
    }
    fn handshake(&mut self) -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(30);
        let mut offer = None;
        for _ in 0..3 {
            let frame = self.link.require(deadline)?;
            offer = self.endpoint(&frame)?;
            if offer.is_some() {
                break;
            }
        }
        let wait = offer.context("手表重复请求端点缓存")?;
        self.link
            .authenticate(&self.bond, Instant::now() + TIMEOUT)?;
        let deadline = Instant::now() + TIMEOUT;
        if wait {
            let (sid, data) = self
                .link
                .next(deadline)?
                .context("未收到手表的 OAF 服务查询")?;
            ensure!(sid == 2 && data[0] == 1, "未收到 OAF 服务查询");
            self.discovery(&data)?;
        }
        self.discover()?;
        while self.agents.is_empty() {
            let (sid, data) = self.link.next(deadline)?.context("手表服务发现超时")?;
            ensure!(sid == 2, "服务发现阶段出现未知通道");
            self.discovery(&data)?;
        }
        self.open(1)?;
        self.link.wire.authenticated()
    }

    fn open(&mut self, service: u16) -> Result<()> {
        if self.channels.contains_key(&service) {
            return Ok(());
        }
        let ids = self.request_open(service)?;
        let deadline = Instant::now() + TIMEOUT;
        while !self.channels.contains_key(&service) {
            ensure!(
                self.pump(deadline, Some((service, &ids)))?,
                "打开手表服务 {service} 超时"
            );
        }
        Ok(())
    }

    fn send(&mut self, service: u16, cmd: u16, data: &[u8]) -> Result<()> {
        self.open(service)?;
        let index = if matches!(service, 3 | 103) {
            cmd as usize
        } else {
            0
        };
        let sid = *self.channels[&service]
            .get(index)
            .context("文件通道不可用")?;
        let mut plain = Vec::with_capacity(data.len() + 4);
        let protected = secure(service, cmd);
        if !protected {
            plain.push(0);
        }
        if !matches!(service, 3 | 103) {
            if cmd < 255 {
                plain.push(cmd as u8)
            } else {
                plain.push(255);
                plain.extend(cmd.to_le_bytes());
            }
        }
        plain.extend(data);
        let envelope = if protected {
            self.link.seal(self.bond.key.as_slice(), &plain)?
        } else {
            plain
        };
        self.link.send(sid, &envelope)
    }

    fn packet(&mut self, sid: u16, envelope: &[u8]) -> Result<Option<Packet>> {
        let (service, channel) = self
            .channels
            .iter()
            .find_map(|(&s, ids)| ids.iter().position(|&id| id == sid).map(|i| (s, i)))
            .context("未知 OAF 会话")?;
        let (&kind, payload) = envelope.split_first().context("OAF 消息为空")?;
        let decoded;
        let plain = match kind {
            0 => payload,
            4 => {
                decoded = self.link.unseal(self.bond.key.as_slice(), payload)?;
                &decoded
            }
            _ => bail!("不支持的 OAF 消息封装"),
        };
        let (cmd, data) = if matches!(service, 3 | 103) {
            (0, plain)
        } else {
            match plain {
                [255, a, b, rest @ ..] => (u16::from_le_bytes([*a, *b]), rest),
                [x, rest @ ..] if *x != 255 => (u16::from(*x), rest),
                _ => bail!("OAF 命令不完整"),
            }
        };
        if kind == 0 && secure(service, cmd) {
            return Ok(None);
        }
        Ok(Some(Packet {
            service,
            channel,
            cmd,
            data: data.to_vec(),
        }))
    }

    fn pump(&mut self, deadline: Instant, pending: Option<(u16, &[u16])>) -> Result<bool> {
        let Some((sid, data)) = self.link.next(deadline)? else {
            return Ok(false);
        };
        match sid {
            1 => self.control(&data, pending)?,
            2 => self.discovery(&data)?,
            _ => {
                if let Some(packet) = self.packet(sid, &data)? {
                    match (packet.service, packet.cmd) {
                        (13, 22) => self.ack_face_notification(&packet)?,
                        (1, 35) => {
                            let mode = Mode::decode(packet.data.as_slice())?;
                            if let Some(work) = mode.work {
                                self.main_required = work & 3 != 0;
                                if mode.seq == 0 || mode.seq == 1 {
                                    self.push(packet);
                                }
                            }
                        }
                        (102, 1) if self.glyph.ready() => self.mas_receive(&packet.data)?,
                        _ => self.push(packet),
                    }
                }
            }
        }
        Ok(true)
    }

    fn push(&mut self, packet: Packet) {
        if self.inbox.len() >= 64 {
            self.inbox.pop_front();
        }
        self.inbox.push_back(packet);
    }
    fn discard(&mut self, service: u16, cmd: u16) {
        self.inbox.retain(|p| p.service != service || p.cmd != cmd);
    }
    fn wait(&mut self, timeout: Duration, matches: impl Fn(&Packet) -> bool) -> Result<Packet> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(i) = self.inbox.iter().position(&matches) {
                return Ok(self.inbox.remove(i).unwrap());
            }
            ensure!(self.pump(deadline, None)?, "等待手表响应超时");
        }
    }
    fn progress(&self, done: usize, total: usize) {
        self.host.progress(done, total)
    }
}

/// 双通道模式下，BB15 接收工作模式通知，AA15 承载业务请求。
pub struct Node {
    auxiliary: Session,
    main: Option<Session>,
}
impl Node {
    pub fn connect(wire: Box<dyn Wire>, bond: Bond, host: Arc<dyn Host>) -> Result<Self> {
        let mut auxiliary = Session::new(wire, bond, host);
        if let Err(error) = auxiliary.handshake() {
            // BB15 认证成功且缺少设备管理服务时，设备管理由 AA15 承载。
            if !error.is::<MissingDeviceManager>() {
                return Err(error);
            }
            let Some(socket) = auxiliary.link.wire.secondary()? else {
                return Err(error);
            };
            let mut fallback = Session::new(socket, auxiliary.bond.clone(), auxiliary.host.clone());
            fallback.handshake()?;
            auxiliary.link.wire.authenticated()?;
            return Ok(Self {
                auxiliary: fallback,
                main: None,
            });
        }
        auxiliary.send(1, 35, &[16, 1, 32, 1, 40, 1])?;
        auxiliary.wait(TIMEOUT, |p| p.service == 1 && p.cmd == 35)?;
        let mut node = Self {
            auxiliary,
            main: None,
        };
        node.route()?;
        Ok(node)
    }
    fn route(&mut self) -> Result<()> {
        if !self.auxiliary.main_required {
            self.main = None;
        } else if self.main.is_none() {
            if let Some(socket) = self.auxiliary.link.wire.secondary()? {
                let mut main = Session::new(
                    socket,
                    self.auxiliary.bond.clone(),
                    self.auxiliary.host.clone(),
                );
                main.handshake()?;
                self.main = Some(main);
            }
        }
        Ok(())
    }
    pub fn poll(&mut self, timeout: Duration) -> Result<()> {
        ensure!(self.auxiliary.link.wire.connected(), "手表已断开");
        self.auxiliary.pump(Instant::now() + timeout, None)?;
        self.route()?;
        if let Some(session) = self.main.as_mut() {
            ensure!(session.link.wire.connected(), "手表主通道已断开");
            session.pump(Instant::now() + timeout, None)?;
        }
        Ok(())
    }
    pub fn connected(&self) -> bool {
        self.auxiliary.link.wire.connected()
            && self.main.as_ref().is_none_or(|s| s.link.wire.connected())
    }
    pub fn execute(&mut self, action: &str, args: Value, file: Option<&[u8]>) -> Result<Value> {
        ensure!(self.connected(), "手表已断开");
        self.route()?;
        self.main
            .as_mut()
            .unwrap_or(&mut self.auxiliary)
            .execute(action, args, file)
    }
}
