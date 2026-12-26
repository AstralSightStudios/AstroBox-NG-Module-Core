//! OAF 接收缓存、密钥和消息计数器的有效期为一次蓝牙连接。
use super::{Bond, Wire, random};
use aes_gcm::{
    Aes128Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use anyhow::{Context, Result, anyhow, bail, ensure};
use hmac::{Hmac, KeyInit as HmacKeyInit, Mac};
use sha2::Sha512;
use std::{
    collections::{HashMap, VecDeque},
    time::{Instant, SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

type Proof = Hmac<Sha512>;

fn mac(key: &[u8], parts: &[&[u8]]) -> Proof {
    let mut h = <Proof as HmacKeyInit>::new_from_slice(key).expect("HMAC key");
    for part in parts {
        h.update(part);
    }
    h
}

#[derive(Default)]
struct Cipher {
    challenges: [u8; 16],
    tx: u64,
    rx: u64,
}

impl Cipher {
    fn process(&self, key: &[u8], count: u64, data: &[u8], outgoing: bool) -> Result<Vec<u8>> {
        let secret = Zeroizing::new(<[u8; 64]>::from(
            mac(key, &[&self.challenges, &count.to_be_bytes()])
                .finalize()
                .into_bytes(),
        ));
        let aes = Aes128Gcm::new_from_slice(&secret[..16]).expect("AES-128");
        let nonce = Nonce::from_slice(&secret[16..28]);
        let payload = Payload {
            msg: data,
            aad: &secret[28..48],
        };
        if outgoing {
            aes.encrypt(nonce, payload)
        } else {
            aes.decrypt(nonce, payload)
        }
        .map_err(|_| anyhow!("OAF 消息认证失败"))
    }
    fn seal(&mut self, key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
        ensure!(self.tx < i64::MAX as u64, "OAF 发送计数已耗尽");
        self.tx += 1;
        let mut out = vec![4];
        out.extend(self.tx.to_be_bytes());
        out.extend(self.process(key, self.tx, data, true)?);
        Ok(out)
    }
    fn unseal(&mut self, key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
        ensure!(data.len() >= 24, "OAF 密文不完整");
        let n = u64::from_be_bytes(data[..8].try_into()?);
        ensure!(n > self.rx && n <= i64::MAX as u64, "OAF 消息序号无效");
        let out = self.process(key, n, &data[8..], false)?;
        self.rx = n;
        Ok(out)
    }
}

pub(super) struct Link {
    pub wire: Box<dyn Wire>,
    buffer: VecDeque<u8>,
    fragments: HashMap<u16, Vec<u8>>,
    pub mtu: usize,
    cipher: Cipher,
}

impl Link {
    pub fn new(wire: Box<dyn Wire>) -> Self {
        Self {
            wire,
            buffer: VecDeque::new(),
            fragments: HashMap::new(),
            mtu: 980,
            cipher: Cipher::default(),
        }
    }
    pub fn frame(&mut self, data: &[u8]) -> Result<()> {
        ensure!(!data.is_empty(), "OAF 空帧");
        let mut frame = Vec::with_capacity(data.len() + 2);
        frame.extend(u16::try_from(data.len())?.to_be_bytes());
        frame.extend(data);
        self.wire.send(&frame)
    }
    fn read(&mut self, deadline: Instant) -> Result<Option<Vec<u8>>> {
        loop {
            if self.buffer.len() >= 2 {
                let n = u16::from_be_bytes([self.buffer[0], self.buffer[1]]) as usize;
                ensure!(n > 0, "OAF 空帧");
                if self.buffer.len() >= n + 2 {
                    return Ok(Some(self.buffer.drain(..n + 2).skip(2).collect()));
                }
            }
            let Some(left) = deadline.checked_duration_since(Instant::now()) else {
                return Ok(None);
            };
            let Some(input) = self.wire.receive(left)? else {
                return Ok(None);
            };
            ensure!(
                !input.is_empty() && input.len() + self.buffer.len() <= 262144,
                "OAF 输入缓冲区异常"
            );
            self.buffer.extend(input);
        }
    }
    pub fn require(&mut self, deadline: Instant) -> Result<Vec<u8>> {
        self.read(deadline)?.context("等待手表完成 OAF 握手超时")
    }
    pub fn authenticate(&mut self, bond: &Bond, deadline: Instant) -> Result<()> {
        let client = random::<8>()?;
        let time = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        let le = time.to_le_bytes();
        let key = bond.key.as_slice();
        let mut request = vec![16, 1];
        request.extend(client);
        request.extend(time.to_be_bytes());
        request.extend(&mac(key, &[&client, &le]).finalize().into_bytes()[..8]);
        request.extend(bond.local);
        request.extend(bond.alias);
        self.frame(&request)?;
        let reply = self.require(deadline)?;
        ensure!(
            reply.len() == 27 && reply[..3] == [17, 1, 0],
            "手表拒绝 OAF 认证，检查配对记录后重试"
        );
        let server = &reply[3..11];
        let time = u64::from_be_bytes(reply[11..19].try_into()?);
        mac(key, &[&client, server, &time.to_le_bytes()])
            .verify_truncated_left(&reply[19..])
            .map_err(|_| anyhow!("手表的 OAF 认证凭据不匹配"))?;
        self.cipher.challenges[..8].copy_from_slice(&client);
        self.cipher.challenges[8..].copy_from_slice(server);
        let mut confirm = vec![18, 1, 0];
        confirm.extend(&mac(key, &[server, &le]).finalize().into_bytes()[..8]);
        self.frame(&confirm)
    }

    pub fn seal(&mut self, key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
        self.cipher.seal(key, data)
    }
    pub fn unseal(&mut self, key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
        self.cipher.unseal(key, data)
    }

    pub fn send(&mut self, sid: u16, data: &[u8]) -> Result<()> {
        ensure!(
            sid <= 1023 && (1..=131072).contains(&data.len()),
            "AFP 消息长度或通道无效"
        );
        let pieces = data.chunks(self.mtu);
        let last = pieces.len() - 1;
        for (i, piece) in pieces.enumerate() {
            let kind = if last == 0 {
                0
            } else if i == 0 {
                1
            } else if i == last {
                3
            } else {
                2
            };
            let mut frame = ((sid << 2) | kind).to_be_bytes().to_vec();
            frame.extend(piece);
            self.frame(&frame)?;
        }
        Ok(())
    }

    pub fn next(&mut self, deadline: Instant) -> Result<Option<(u16, Vec<u8>)>> {
        while Instant::now() < deadline {
            let Some(frame) = self.read(deadline)? else {
                return Ok(None);
            };
            ensure!(
                frame.len() >= 3 && frame.len() <= self.mtu + 2 && frame[0] < 32,
                "AFP 帧无效"
            );
            let header = u16::from_be_bytes([frame[0], frame[1]]);
            // AFP 控制帧不参与业务消息重组。
            if header & 0x1000 != 0 {
                ensure!(
                    header & 3 == 0
                        && match frame[2] {
                            0 | 1 => frame.len() == 5,
                            2 => frame.len() >= 4 && frame.len() == 4 + 4 * frame[3] as usize,
                            _ => false,
                        },
                    "AFP 控制帧无效"
                );
                continue;
            }
            // 同一通道仅允许一条未完成的分片消息。
            let sid = header >> 2;
            let kind = header & 3;
            let body = &frame[2..];
            if kind <= 1 {
                ensure!(!self.fragments.contains_key(&sid), "AFP 分片被打断");
                if kind == 0 {
                    return Ok(Some((sid, body.to_vec())));
                }
                ensure!(self.fragments.len() < 32, "AFP 分片过多");
                self.fragments.insert(sid, body.to_vec());
                continue;
            }
            let Some(part) = self.fragments.get_mut(&sid) else {
                bail!("缺少 AFP 首片")
            };
            ensure!(part.len() + body.len() <= 131072, "AFP 消息过大");
            part.extend(body);
            if kind == 3 {
                return Ok(Some((sid, self.fragments.remove(&sid).unwrap())));
            }
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    #[test]
    fn authenticated_envelope_and_replay() {
        let mut c = Cipher::default();
        let key = [5; 16];
        let mut sealed = c.seal(&key, b"abc").unwrap();
        sealed[10] ^= 1;
        assert!(c.unseal(&key, &sealed[1..]).is_err());
        sealed[10] ^= 1;
        assert_eq!(c.unseal(&key, &sealed[1..]).unwrap(), b"abc");
        assert!(c.unseal(&key, &sealed[1..]).is_err());
    }

    #[derive(Default)]
    struct Echo(VecDeque<Vec<u8>>);
    impl Wire for Echo {
        fn connected(&self) -> bool {
            true
        }
        fn send(&mut self, b: &[u8]) -> Result<()> {
            self.0.push_back(b[..1].to_vec());
            self.0.push_back(b[1..].to_vec());
            Ok(())
        }
        fn receive(&mut self, _: Duration) -> Result<Option<Vec<u8>>> {
            Ok(self.0.pop_front())
        }
    }
    #[test]
    fn split_stream_and_interleaved_sessions() {
        let mut link = Link::new(Box::new(Echo::default()));
        link.mtu = 8;
        link.frame(&[0, 13, 1, 2]).unwrap();
        link.send(1023, &[3; 25]).unwrap();
        link.frame(&[0, 15, 4, 5]).unwrap();
        let deadline = Instant::now() + Duration::from_secs(1);
        assert_eq!(link.next(deadline).unwrap(), Some((1023, vec![3; 25])));
        assert_eq!(link.next(deadline).unwrap(), Some((3, vec![1, 2, 4, 5])));
        link.frame(&[0, 15, 4, 5]).unwrap();
        assert!(link.next(deadline).is_err());
    }
}
