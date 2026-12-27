use super::{Session, random};
use anyhow::{Context, Result, bail, ensure};
use std::collections::{BTreeMap, HashMap, HashSet};

const PROFILES: &[(u16, &str)] = &[
    (1, "wear:devicemanager"),
    (103, "system:filetransfer"),
    (3, "system:filetransfer"),
    (13, "wear:launcher"),
    (26, "wear:sensordatacollect.msg"),
    (112, "wear:launcher.ft"),
    (102, "wear:glyphix_sdk"),
    (267, "wear:watchappservice"),
    (272, "wear:watchappservice_file"),
];

fn urn(id: u16) -> Result<&'static str> {
    PROFILES
        .iter()
        .find(|p| p.0 == id)
        .map(|p| p.1)
        .context("未知 OAF 服务")
}

struct Cursor<'a>(&'a [u8]);
impl<'a> Cursor<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(len).context("OAF 协商数据不完整")?;
        self.0 = rest;
        Ok(head)
    }
    fn byte(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn word(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into()?))
    }
    fn text(&mut self) -> Result<&'a str> {
        let end = self
            .0
            .iter()
            .take(129)
            .position(|b| *b == b';')
            .context("OAF 字符串无效")?;
        Ok(std::str::from_utf8(&self.take(end + 1)?[..end])?)
    }
    fn end(&self) -> Result<()> {
        ensure!(self.0.is_empty(), "OAF 协商数据长度异常");
        Ok(())
    }
}
fn text(out: &mut Vec<u8>, value: &str) {
    out.extend(value.as_bytes());
    out.push(b';')
}

fn peer_id() -> Result<String> {
    let mut id = random::<16>()?;
    id[6] = id[6] & 15 | 64;
    id[8] = id[8] & 63 | 128;
    let id = hex::encode(id);
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &id[..8],
        &id[8..12],
        &id[12..16],
        &id[16..20],
        &id[20..]
    ))
}

pub fn endpoint_answer(packet: &[u8], profiles: usize) -> Result<(Vec<u8>, usize, Option<bool>)> {
    // 缓存查询沿用请求版本，分片大小由后续特性协商确定。
    let mut mtu = 980;
    let mut r = Cursor(packet);
    let kind = r.byte()?;
    let version = r.word()?;
    r.take(36)?;
    if kind == 3 {
        r.end()?;
        return Ok((vec![4, packet[1], packet[2], 3], mtu, None));
    }
    ensure!(kind == 1, "OAF 端点协商消息无效");
    r.byte()?;
    // 手表提出的传输参数超出本地上限时，响应携带协商后的上限。
    let mut features = BTreeMap::new();
    let mut wait = false;
    let mut seen = HashSet::new();
    for _ in 0..r.byte()? {
        let key = r.byte()?;
        ensure!(seen.insert(key), "OAF 端点特性重复");
        match key {
            1 => {
                if u32::from_be_bytes(r.take(4)?.try_into()?) > 131072 {
                    features.insert(1, 131072u32.to_be_bytes().to_vec());
                }
            }
            2..=5 => {
                let limit = [0, 0, 980, 1022, 10000, 10][key as usize];
                let n = r.word()?;
                if key == 2 {
                    ensure!(n >= 8, "手表分片大小无效");
                    mtu = n.min(limit) as usize;
                }
                if n > limit {
                    features.insert(key, limit.to_be_bytes().to_vec());
                }
            }
            6..=8 => {
                let n = r.byte()?;
                r.take(n as usize)?;
            }
            10 | 13 => {
                r.byte()?;
            }
            11 => {
                if r.byte()? == 1 {
                    features.insert(11, vec![0]);
                }
            }
            // 手表声明的服务数不超过本地服务数时，由手表先查询服务。
            12 => wait = r.byte()? as usize <= profiles,
            14 => {
                r.take(6)?;
            }
            _ => bail!("无法识别 OAF 端点特性 {key}"),
        }
    }
    // 协议版本 0 的特性表末尾可带四个填充字节。
    if version == 0 && r.0 == [0; 4] {
        r.take(4)?;
    }
    r.end()?;
    // 本地端点在每轮协商中公布设备名和服务数。
    features.insert(8, b"\x08AstroBox".to_vec());
    features.insert(10, vec![8]);
    features.insert(12, vec![u8::try_from(profiles)?]);
    features.insert(13, vec![0]);
    let mut response = vec![2, 0, 1];
    response.extend(peer_id()?.bytes());
    response.extend([0, features.len() as u8]);
    for (k, v) in features {
        response.push(k);
        response.extend(v);
    }
    Ok((response, mtu, Some(wait)))
}

impl Session {
    pub(super) fn endpoint(&mut self, packet: &[u8]) -> Result<Option<bool>> {
        let (answer, mtu, wait) = endpoint_answer(packet, PROFILES.len())?;
        self.link.mtu = mtu;
        self.link.frame(&answer)?;
        Ok(wait)
    }

    pub(super) fn discover(&mut self) -> Result<()> {
        // 文件发送与接收共用 URN，服务角色区分传输方向。
        let mut req = vec![1, 3, 0, 0, 0, 0, 0];
        let mut names = HashSet::new();
        for &(_, name) in PROFILES {
            if names.insert(name) {
                text(&mut req, name);
            }
        }
        req[6] = names.len() as u8;
        self.link.send(2, &req)
    }
    pub(super) fn discovery(&mut self, packet: &[u8]) -> Result<()> {
        let mut r = Cursor(packet);
        let kind = r.byte()?;
        let query = r.byte()?;
        if matches!(query, 2 | 3) {
            r.take(4)?;
        }
        if kind == 2 {
            ensure!(self.agents.is_empty(), "OAF 服务已协商");
            self.agents = agents(r)?;
            return Ok(());
        }
        ensure!(kind == 1, "OAF 服务发现消息无效");
        let mut requested = HashSet::new();
        for _ in 0..r.byte()? {
            requested.insert(r.text()?);
        }
        r.end()?;
        let local: Vec<_> = PROFILES
            .iter()
            .copied()
            .filter(|(_, u)| requested.is_empty() || requested.contains(u))
            .collect();
        let mut out = vec![2, query];
        if matches!(query, 2 | 3) {
            out.extend([0; 4]);
        }
        out.extend([0, u8::from(!local.is_empty())]);
        if !local.is_empty() {
            out.extend(b"AstroBox;;");
            out.extend((local.len() as u16).to_be_bytes());
            for (id, name) in local {
                out.extend(id.to_be_bytes());
                text(&mut out, name);
                out.extend([1, 0]);
                out.extend(match id {
                    3 => [20, 0, 30],
                    103 => [21, 0, 30],
                    _ => [1, 0, 10],
                });
            }
        }
        self.link.send(2, &out)
    }

    pub(super) fn request_open(&mut self, service: u16) -> Result<Vec<u16>> {
        let peer = self
            .agents
            .get(&service)
            .with_context(|| format!("手表未提供服务 {service}"))?;
        let count: u16 = if matches!(service, 3 | 103) { 6 } else { 1 };
        let mut req = vec![1];
        req.extend(peer.to_be_bytes());
        req.extend(service.to_be_bytes());
        text(&mut req, urn(service)?);
        req.extend(count.to_be_bytes());
        let mut ids = Vec::new();
        let mut sid = u16::from_be_bytes(random()?) % 992 + 32;
        while ids.len() < count as usize {
            if !self.channels.values().any(|list| list.contains(&sid)) {
                ids.push(sid);
                req.extend(sid.to_be_bytes());
            }
            sid = if sid == 1023 { 32 } else { sid + 1 };
        }
        for i in 0..count {
            req.extend(
                (if matches!(service, 3 | 103) {
                    100 + i
                } else {
                    1
                })
                .to_be_bytes(),
            );
        }
        for i in 0..count {
            req.extend([4, u8::from(i == 0)]);
        }
        req.resize(req.len() + ids.len(), 0);
        self.link.send(1, &req)?;
        Ok(ids)
    }

    pub(super) fn control(&mut self, packet: &[u8], pending: Option<(u16, &[u16])>) -> Result<()> {
        if packet.len() == 8 && packet.starts_with(&[8, 0, 0, 0, 0]) {
            return Ok(());
        }
        let mut r = Cursor(packet);
        let kind = r.byte()?;
        let service = r.word()?;
        let peer = r.word()?;
        let name = r.text()?;
        // 手表主动建立文件接收通道时，服务 103 的对端标识随请求下发。
        let incoming_file = kind == 1 && service == 103;
        ensure!(
            (incoming_file || self.agents.get(&service) == Some(&peer)) && name == urn(service)?,
            "OAF 通道与手表服务不匹配"
        );
        // 通道确认仅对本次发起的服务请求生效。
        let expected = pending.filter(|(s, _)| *s == service).map(|p| p.1);
        if kind == 2 {
            if expected.is_none() {
                return Ok(());
            }
            ensure!(r.byte()? == 0, "手表拒绝打开服务 {service}");
        } else {
            ensure!(kind == 1, "OAF 控制消息无效");
        }
        // 文件服务共用一条控制通道，另有一至五条数据通道。
        let count = r.word()?;
        ensure!(
            if matches!(service, 3 | 103) {
                (2..=6).contains(&count)
            } else {
                count == 1
            },
            "OAF 通道数量无效"
        );
        let mut ids = Vec::new();
        for _ in 0..count {
            let sid = r.word()?;
            ensure!(
                (3..=1023).contains(&sid) && !ids.contains(&sid),
                "OAF 通道号无效"
            );
            ids.push(sid);
        }
        if kind == 1 {
            for i in 0..count {
                let port = r.word()?;
                ensure!(
                    incoming_file || port == if service == 3 { 100 + i } else { 1 },
                    "OAF 服务通道无效"
                );
            }
            // 手表发起的文件传输允许省略通道保留字段。
            if incoming_file {
                ensure!(r.0.len() <= count as usize * 3 + 1, "文件选项长度无效");
                r.take(r.0.len())?;
            } else {
                r.take(count as usize * 3)?;
            }
            // 普通服务在建连期间或已连接时沿用原通道。
            if !matches!(service, 3 | 103)
                && (expected.is_some() || self.channels.contains_key(&service))
            {
                return Ok(());
            }
        } else {
            ensure!(
                expected.is_some_and(|list| list.starts_with(&ids)),
                "OAF 确认通道不匹配"
            );
        }
        if r.0 == [0] {
            r.byte()?;
        }
        r.end()?;
        // 通道号在已分配和待确认的服务之间互斥。
        for sid in &ids {
            ensure!(
                !self
                    .channels
                    .iter()
                    .any(|(s, list)| *s != service && list.contains(sid))
                    && !pending.is_some_and(|(s, list)| s != service && list.contains(sid)),
                "OAF 通道冲突"
            );
        }
        // 手表发起的建连请求按原通道顺序应答。
        if kind == 1 {
            let mut reply = vec![2];
            reply.extend(peer.to_be_bytes());
            reply.extend(service.to_be_bytes());
            text(&mut reply, name);
            reply.push(0);
            reply.extend(count.to_be_bytes());
            for sid in &ids {
                reply.extend(sid.to_be_bytes());
            }
            self.link.send(1, &reply)?;
        }
        if incoming_file {
            self.agents.insert(service, peer);
        }
        self.channels.insert(service, ids);
        Ok(())
    }
}

fn agents(mut r: Cursor) -> Result<HashMap<u16, u16>> {
    let mut map = HashMap::new();
    for _ in 0..r.word()? {
        r.text()?;
        r.text()?;
        for _ in 0..r.word()? {
            let id = r.word()?;
            if r.0.first() == Some(&b'=') {
                r.take(17)?;
                continue;
            }
            let name = r.text()?;
            let version = r.word()?;
            let role = r.byte()? & 3;
            r.word()?;
            if version != 0 && version >> 8 != 1 {
                continue;
            }
            if let Some(&(service, _)) = PROFILES
                .iter()
                .find(|(s, u)| *u == name && role == u8::from(*s == 3))
            {
                ensure!(
                    map.insert(service, id).is_none_or(|prev| prev == id),
                    "OAF 服务标识冲突"
                );
            }
        }
    }
    r.end()?;
    if !map.contains_key(&1) {
        return Err(super::MissingDeviceManager.into());
    }
    Ok(map)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn file_role_and_duplicate_agent() {
        let mut group = b"\0\x01watch;;\0\x03".to_vec();
        for (name, id, role) in [
            ("wear:devicemanager", 7, 0),
            ("system:filetransfer", 6, 0),
            ("system:filetransfer", 8, 1),
        ] {
            group.extend([0, id]);
            text(&mut group, name);
            group.extend([1, 0, role, 0, 10]);
        }
        let map = agents(Cursor(&group)).unwrap();
        assert_eq!(map[&103], 6);
        assert_eq!(map[&3], 8);
        assert_eq!(map[&1], 7);
        for i in 0..group.len() {
            assert!(agents(Cursor(&group[..i])).is_err());
        }
        group[10] = 4;
        group.extend(b"\0\x09wear:devicemanager;\x01\0\0\0\x0a");
        assert!(agents(Cursor(&group)).is_err());
    }
}
