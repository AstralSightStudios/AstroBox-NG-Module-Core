use super::*;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha512;
use std::sync::atomic::{AtomicUsize, Ordering};

struct TestHost;
impl Host for TestHost {
    fn mas(&self) -> Result<Box<dyn Mas>> {
        unreachable!()
    }
    fn progress(&self, _: usize, _: usize) {
        unreachable!()
    }
}

fn proof(parts: &[&[u8]]) -> [u8; 8] {
    let mut h = Hmac::<Sha512>::new_from_slice(&[9; 16]).unwrap();
    for part in parts {
        h.update(part);
    }
    h.finalize().into_bytes()[..8].try_into().unwrap()
}

#[derive(PartialEq, Clone, Copy)]
enum Device {
    Single,
    Dual,
    Main,
    MissingDm,
    BadProof,
}
struct DeviceWire {
    device: Device,
    opens: Arc<AtomicUsize>,
    input: VecDeque<Vec<u8>>,
    stamp: [u8; 8],
    channel: [u8; 2],
}
impl DeviceWire {
    fn new(device: Device, opens: Arc<AtomicUsize>) -> Self {
        let mut wire = Self {
            device,
            opens,
            input: Default::default(),
            stamp: [0; 8],
            channel: [0; 2],
        };
        let mut probe = vec![3, 0, 1];
        probe.extend([b'X'; 36]);
        wire.reply(&probe);
        wire
    }
    fn reply(&mut self, body: &[u8]) {
        let len = (body.len() as u16).to_be_bytes();
        self.input.push_back(vec![len[0]]);
        self.input.push_back([&len[1..], body].concat());
    }
    fn respond_to_auth(&mut self, data: &[u8]) {
        assert_eq!(data.len(), 38);
        assert_eq!(&data[26..], b"LOCAL1ALIAS1");
        self.stamp.copy_from_slice(&data[10..18]);
        self.stamp.reverse();
        assert_eq!(data[18..26], proof(&[&data[2..10], &self.stamp]));
        let mut reply = vec![17, 1, 0];
        reply.extend(b"SERVER01");
        reply.extend(12345u64.to_be_bytes());
        reply.extend(proof(&[&data[2..10], b"SERVER01", &12345u64.to_le_bytes()]));
        if self.device == Device::BadProof {
            reply[19] ^= 1;
        }
        self.reply(&reply);
    }
}
impl Wire for DeviceWire {
    fn send(&mut self, frame: &[u8]) -> Result<()> {
        assert_eq!(
            u16::from_be_bytes([frame[0], frame[1]]) as usize,
            frame.len() - 2
        );
        match &frame[2..] {
            // 端点协商中，手表提出的分片上限为 1024 字节，协商值为 980 字节。
            [4, 0, 1, 3] => {
                let mut offer = vec![1, 0, 0];
                offer.extend([b'Y'; 36]);
                offer.extend([16, 2, 2, 4, 0, 12, 1, 0, 0, 0, 0]);
                self.reply(&offer);
            }
            [2, 0, 1, rest @ ..] => {
                assert_eq!(rest[36], 0);
                assert!(rest.windows(3).any(|w| w == [2, 3, 212]));
            }
            // 认证通过后，手表先发起服务查询。
            request @ [16, 1, ..] => self.respond_to_auth(request),
            [18, 1, 0, mac @ ..] => {
                assert_eq!(mac, proof(&[b"SERVER01", &self.stamp]));
                self.reply(&[0, 8, 1, 3, 0, 0, 0, 0, 0]);
            }
            [0, 8, 2, 3, rest @ ..] => assert!(rest.windows(8).any(|w| w == b"AstroBox")),
            [0, 8, 1, 3, 0, 0, 0, 0, count, urns @ ..] => {
                let services = std::str::from_utf8(urns)?
                    .split_terminator(';')
                    .collect::<std::collections::BTreeSet<_>>();
                assert_eq!(*count as usize, services.len());
                assert_eq!(
                    services,
                    std::collections::BTreeSet::from([
                        "wear:devicemanager",
                        "system:filetransfer",
                        "wear:launcher",
                        "wear:launcher.ft",
                        "wear:sensordatacollect.msg",
                        "wear:glyphix_sdk",
                        "wear:watchappservice",
                        "wear:watchappservice_file",
                    ])
                );
                if self.device == Device::MissingDm {
                    self.reply(&[0, 8, 2, 3, 0, 0, 0, 0, 0, 0]);
                } else {
                    self.reply(b"\0\x08\x02\x03\0\0\0\0\0\x01Watch;;\0\x01\0\x09wear:devicemanager;\x01\0\0\0\x0a");
                }
            }
            // 后续设备管理消息沿用建连请求中的通道号。
            [0, 4, 1, 0, 9, 0, 1, body @ ..] => {
                let offset = b"wear:devicemanager;".len();
                assert_eq!(&body[..offset], b"wear:devicemanager;");
                let sid = u16::from_be_bytes(body[offset + 2..offset + 4].try_into()?);
                self.channel = (sid << 2).to_be_bytes();
                let mut opened = b"\0\x04\x02\0\x01\0\x09wear:devicemanager;\0\0\x01".to_vec();
                opened.extend(sid.to_be_bytes());
                self.reply(&opened);
            }
            // 双通道模式由命令 35 的工作模式字段指定。
            [a, b, 0, 35, 16, 1, 32, 1, 40, 1] => {
                assert_eq!(self.channel, [*a, *b]);
                self.reply(&[
                    *a,
                    *b,
                    0,
                    35,
                    8,
                    u8::from(self.device == Device::Dual),
                    16,
                    1,
                ]);
            }
            // 两个通道使用不同的电量值标识响应来源。
            [a, b, 0, 8, ..] => {
                assert_eq!(self.channel, [*a, *b]);
                self.reply(&[
                    *a,
                    *b,
                    0,
                    8,
                    8,
                    if self.device == Device::Main { 72 } else { 29 },
                    24,
                    1,
                ]);
            }
            _ => panic!("意外的握手消息"),
        }
        Ok(())
    }
    fn connected(&self) -> bool {
        true
    }
    fn receive(&mut self, _: Duration) -> Result<Option<Vec<u8>>> {
        Ok(self.input.pop_front())
    }
    fn authenticated(&mut self) -> Result<()> {
        self.opens.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    fn secondary(&self) -> Result<Option<Box<dyn Wire>>> {
        assert!(matches!(self.device, Device::Dual | Device::MissingDm));
        Ok(Some(Box::new(Self::new(Device::Main, self.opens.clone()))))
    }
}

fn connect(device: Device, opens: Arc<AtomicUsize>) -> Result<Node> {
    Node::connect(
        Box::new(DeviceWire::new(device, opens)),
        Bond {
            local: *b"LOCAL1",
            remote: *b"WATCH1",
            alias: *b"ALIAS1",
            key: Zeroizing::new([9; 16]),
        },
        Arc::new(TestHost),
    )
}

#[test]
fn handshake_selects_one_or_two_bearers() {
    for (device, expected, links) in [
        (Device::Single, 29, 1),
        (Device::Dual, 72, 2),
        (Device::MissingDm, 72, 2),
    ] {
        let opens = Arc::new(AtomicUsize::new(0));
        let mut node = connect(device, opens.clone()).unwrap();
        assert_eq!(opens.load(Ordering::SeqCst), links);
        let result = node
            .execute("battery", serde_json::json!({}), None)
            .unwrap();
        assert_eq!(result["percent"], expected);
        assert_eq!(result["charging"], true);
    }
}

#[test]
fn invalid_proof_never_authenticates_or_switches_bearers() {
    let opens = Arc::new(AtomicUsize::new(0));
    assert!(connect(Device::BadProof, opens.clone()).is_err());
    assert_eq!(opens.load(Ordering::SeqCst), 0);
}

#[test]
fn single_offer_changes_mtu_and_rejects_truncation() {
    let mut offer = vec![1, 0, 1];
    offer.extend([0; 36]);
    offer.extend([0, 2, 2, 0, 99, 12, 20]);
    for cut in 0..offer.len() {
        assert!(endpoint_answer(&offer[..cut], 14).is_err());
    }
    let (_, max, wait) = endpoint_answer(&offer, 14).unwrap();
    assert_eq!((max, wait), (99, Some(false)));
}
