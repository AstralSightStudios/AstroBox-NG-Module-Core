use std::{
    fs::File,
    io::{Error, ErrorKind, Result},
    pin::Pin,
    task::{Context, Poll},
    time::{SystemTime, UNIX_EPOCH},
};

use pcap_file::pcap::{PcapPacket, PcapWriter};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;
use tokio_util::sync::PollSender;

use crate::tools::{hex_stream_to_bytes, to_hex_string};

use super::meter::BandwidthMeter;

pub struct MiWearTunDevice {
    pub rx: mpsc::Receiver<Vec<u8>>,
    pub tx_send: PollSender<Vec<u8>>,
    pub capture: Option<PcapWriter<File>>,
    pub meter: BandwidthMeter,
}

impl AsyncRead for MiWearTunDevice {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<Result<()>> {
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(packet)) => {
                if packet.len() > buf.remaining() {
                    log::warn!(
                        "[MiWearTunDevice] incoming packet truncated ({} > {})",
                        packet.len(),
                        buf.remaining()
                    );
                    buf.put_slice(&packet[..buf.remaining()]);
                } else {
                    buf.put_slice(&packet);
                }
                self.meter.add_read(packet.len());
                if let Some(capture) = self.capture.as_mut() {
                    let mut ethernet = hex_stream_to_bytes("000000000000a5a5a5a5a5a50800").unwrap();
                    ethernet.extend_from_slice(&packet);
                    if let Ok(packet) = PcapPacket::new(
                        SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .unwrap_or_default(),
                        ethernet.len() as u32,
                        ethernet,
                    ) {
                        if let Err(err) = capture.write_packet(&packet) {
                            log::warn!("[MiWearTunDevice] failed to capture inbound packet: {err}");
                        }
                    }
                }
                #[cfg(debug_assertions)]
                log::debug!(
                    "[MiWearTunDevice] read {} bytes {}",
                    packet.len(),
                    to_hex_string(&packet)
                );
                Poll::Ready(Ok(()))
            }
            Poll::Ready(None) => Poll::Ready(Err(Error::new(
                ErrorKind::BrokenPipe,
                "network ingress channel closed",
            ))),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for MiWearTunDevice {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize>> {
        // 先占到出口通道的位置再记账：Pending 时协议栈会带着同一包再来一次，
        // 以前每次进来都先计流量、写抓包，背压时同一包会被记好几遍。
        match self.tx_send.poll_reserve(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(_)) => {
                return Poll::Ready(Err(Error::new(
                    ErrorKind::BrokenPipe,
                    "network egress channel closed",
                )));
            }
            Poll::Pending => return Poll::Pending,
        }

        let outbound = buf.to_vec();
        #[cfg(debug_assertions)]
        log::debug!(
            "[MiWearTunDevice] write {} bytes {}",
            outbound.len(),
            to_hex_string(&outbound)
        );
        self.meter.add_written(outbound.len());
        if let Some(capture) = self.capture.as_mut() {
            let mut ethernet = hex_stream_to_bytes("a5a5a5a5a5a50000000000000800").unwrap();
            ethernet.extend_from_slice(buf);
            if let Ok(packet) = PcapPacket::new(
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default(),
                ethernet.len() as u32,
                ethernet,
            ) {
                if let Err(err) = capture.write_packet(&packet) {
                    log::warn!("[MiWearTunDevice] failed to capture outbound packet: {err}");
                }
            }
        }
        if self.tx_send.send_item(outbound).is_err() {
            return Poll::Ready(Err(Error::new(
                ErrorKind::BrokenPipe,
                "network egress channel closed",
            )));
        }
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<()>> {
        Poll::Ready(Ok(()))
    }
}
