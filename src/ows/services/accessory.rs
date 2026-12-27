//! 表盘和应用各自按请求标识匹配应答，安装状态由手表另行通知。
use super::*;
use anyhow::bail;
use std::collections::HashSet;

#[cfg(test)]
mod scenario;

const APP: u16 = 267;
const FACE: u16 = 13;
const RESPONSE: Duration = Duration::from_secs(15);
const INSTALL: Duration = Duration::from_secs(20 * 60);

fn message(cmd: u16, anchor: &str, ack: bool, body: Option<(u32, Vec<u8>)>) -> Vec<u8> {
    let mut header = [bytes(1, anchor), number(2, cmd as u64)].concat();
    if ack {
        header.extend(number(3, 1))
    }
    header.extend(number(4, 1));
    let mut data = bytes(1, header);
    if let Some((tag, content)) = body {
        data.extend(bytes(tag, content))
    }
    data
}

fn remaining(deadline: Instant) -> Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .context("手表服务应答超时")
}

#[derive(Default)]
struct Pages {
    total: Option<usize>,
    ids: HashSet<String>,
    items: Vec<Value>,
}
impl Pages {
    fn append(&mut self, page: Fields<'_>) -> Result<bool> {
        let total = usize::try_from(page.int(1)?)?;
        let count = usize::try_from(page.int(2)?)?;
        ensure!(
            total <= 8192
                && *self.total.get_or_insert(total) == total
                && count <= total.saturating_sub(self.items.len())
                && (count > 0 || total == 0),
            "手表应用分页数量异常"
        );
        let previous = self.items.len();
        for app in page.repeated(4) {
            let app = app?;
            let id = app.text(1)?;
            ensure!(
                !id.is_empty() && self.ids.insert(id.into()),
                "手表应用包名重复或为空"
            );
            self.items.push(json!({"id":id,"version":app.text(2)?}));
        }
        ensure!(self.items.len() - previous == count, "手表应用列表不完整");
        Ok(self.items.len() == total)
    }
}

impl Session {
    fn start_app_request(&mut self, cmd: u16, body: Option<Vec<u8>>) -> Result<String> {
        let mut id = random::<16>()?;
        id[6] = (id[6] & 0x0f) | 0x40;
        id[8] = (id[8] & 0x3f) | 0x80;
        let anchor = hex::encode(id);
        self.send(
            APP,
            cmd,
            &message(cmd, &anchor, false, body.map(|b| (2, b))),
        )?;
        Ok(anchor)
    }

    fn await_app(&mut self, cmd: u16, anchor: &str, deadline: Instant) -> Result<Vec<u8>> {
        loop {
            let packet = self.wait(remaining(deadline)?, |p| p.service == APP && p.cmd == cmd)?;
            let header = Fields::parse(&packet.data)?.nested(1)?;
            if header.int(2)? == u64::from(cmd) && header.text(1)? == anchor {
                return Ok(packet.data);
            }
        }
    }

    pub(super) fn app_list(&mut self) -> Result<Value> {
        let anchor = self.start_app_request(3, None)?;
        let deadline = Instant::now() + RESPONSE;
        let mut pages = Pages::default();
        loop {
            let raw = self.await_app(3, &anchor, deadline)?;
            let page = Fields::parse(&raw)?.nested(2)?.nested(3)?;
            if pages.append(page)? {
                return Ok(json!({"items":pages.items}));
            }
        }
    }

    pub(super) fn install_app(
        &mut self,
        data: &[u8],
        icon: Option<&[u8]>,
        bundle_size: usize,
    ) -> Result<Value> {
        let id = package::signed_app(data)?;
        // 安装预检使用原安装文件的大小，程序和图标分别传输。
        let anchor = self.start_app_request(10, Some(bytes(16, number(1, bundle_size as u64))))?;
        let response = self.await_app(10, &anchor, Instant::now() + RESPONSE)?;
        let code = Fields::parse(&response)?.nested(2)?.nested(17)?.int(1)?;
        ensure!(code == 0, "应用安装预检未通过 ({code})");

        let deadline = Instant::now() + INSTALL;
        if let Some(icon) = icon {
            self.upload(
                272,
                &format!("icon_{id}"),
                "appstore_uri_icon",
                icon,
                deadline,
            )?;
        }
        self.discard(APP, 5);
        self.upload(
            272,
            &format!("pkg_{id}"),
            "appstore_uri_package",
            data,
            deadline,
        )?;
        // 安装状态按包名匹配，状态码 31 和 32 分别表示失败和成功。
        loop {
            let packet = self.wait(remaining(deadline)?, |p| p.service == APP && p.cmd == 5)?;
            let event = Fields::parse(&packet.data)?;
            if event.nested(1)?.int(2)? != 5 {
                continue;
            }
            let status = event.nested(2)?.nested(5)?;
            if status.nested(1)?.text(1)? != id {
                continue;
            }
            match status.int(2)? {
                32 => return Ok(json!({"id":id})),
                31 => bail!("手表安装应用失败 ({})", status.int(3)?),
                _ => continue,
            }
        }
    }

    pub(in super::super) fn ack_face_notification(&mut self, packet: &Packet) -> Result<()> {
        let header = Fields::parse(&packet.data)?.nested(1)?;
        ensure!(
            packet.service == FACE && header.int(2)? == u64::from(packet.cmd),
            "表盘响应与请求不匹配"
        );
        if header.int(3)? == 0 && (packet.cmd != 22 || !header.text(1)?.is_empty()) {
            self.send(
                FACE,
                packet.cmd,
                &message(packet.cmd, header.text(1)?, true, None),
            )?;
        }
        Ok(())
    }

    fn face_request(&mut self, cmd: u16, reply: u16, body: Vec<u8>) -> Result<Vec<u8>> {
        let anchor = hex::encode(random::<4>()?);
        self.send(FACE, cmd, &message(cmd, &anchor, false, Some((3, body))))?;
        let deadline = Instant::now() + RESPONSE;
        loop {
            let packet = self.wait(remaining(deadline)?, |p| {
                p.service == FACE && (p.cmd == reply || p.cmd == cmd)
            })?;
            let h = Fields::parse(&packet.data)?.nested(1)?;
            if h.text(1)? != anchor || h.int(2)? != u64::from(packet.cmd) {
                continue;
            }
            let ack = h.int(3)? != 0;
            let error = h.int(6)?;
            if packet.cmd == cmd && ack && error != 0 {
                bail!("手表拒绝了表盘请求 ({error})")
            }
            if packet.cmd != reply || ack != (cmd == reply) {
                continue;
            }
            if !ack {
                self.ack_face_notification(&packet)?
            }
            ensure!(error == 0, "表盘服务出错 ({error})");
            return Ok(packet.data);
        }
    }

    pub(super) fn face_list(&mut self) -> Result<Value> {
        let raw = self.face_request(2, 3, bytes(12, number(1, 1)))?;
        let list = Fields::parse(&raw)?.nested(3)?.nested(5)?;
        let current = list.text(1)?;
        let mut items = Vec::new();
        for item in list.repeated(5) {
            let face = item?;
            let id = face.text(1)?;
            if id.is_empty() || face.int(22)? != 0 {
                continue;
            }
            let name = [face.text(3)?, face.text(4)?, face.text(23)?]
                .into_iter()
                .find(|s| !s.is_empty())
                .unwrap_or(id);
            items.push(json!({"id":id,"name":name,"version":face.text(2)?,
                "current":id==current||face.int(18)?!=0,"hidden":false}));
        }
        Ok(json!({"current":current,"items":items}))
    }

    fn apply_face(&mut self, id: &str, kind: u64) -> Result<()> {
        let face = [bytes(1, id), number(18, u64::from(kind != 2))].concat();
        let action = [number(1, kind), bytes(2, face)].concat();
        self.face_request(4, 4, bytes(2, action))?;
        Ok(())
    }

    pub(super) fn change_face(&mut self, id: &str, delete: bool) -> Result<Value> {
        ensure!(!id.is_empty(), "缺少表盘 ID");
        let list = self.face_list()?;
        let face = list["items"]
            .as_array()
            .and_then(|items| items.iter().find(|face| face["id"] == id))
            .context("找不到可操作的表盘")?;
        ensure!(
            !delete || face["current"] == false,
            "无法删除正在使用的表盘"
        );
        self.apply_face(id, if delete { 2 } else { 0 })?;
        Ok(json!({}))
    }

    pub(super) fn install_face(&mut self, data: &[u8]) -> Result<Value> {
        let (id, package) = package::face(data)?;
        let check = [number(1, data.len() as u64), bytes(3, id)].concat();
        let raw = self.face_request(15, 16, bytes(7, check))?;
        let response = Fields::parse(&raw)?.nested(3)?.nested(8)?;
        let status = response.int(2)?;
        ensure!(
            response.text(1)? == id && status == 1,
            "表盘安装预检未通过 ({status})"
        );

        let deadline = Instant::now() + INSTALL;
        self.discard(FACE, 17);
        self.upload(
            112,
            &format!("{package}.bin"),
            "WF://wf/add",
            data,
            deadline,
        )?;
        loop {
            let packet = self.wait(remaining(deadline)?, |p| p.service == FACE && p.cmd == 17)?;
            let event = Fields::parse(&packet.data)?;
            let h = event.nested(1)?;
            if h.int(2)? != 17 || h.int(3)? != 0 {
                continue;
            }
            self.ack_face_notification(&packet)?;
            let installed = event.nested(3)?.nested(9)?;
            if installed.text(1)? != id {
                continue;
            }
            let error = h.int(6)?;
            ensure!(error == 0, "表盘服务出错 ({error})");
            match installed.int(2)? {
                1 | 2 => continue,
                3 => break,
                code => bail!("手表安装表盘失败 ({code})"),
            }
        }
        self.apply_face(id, 1).context("表盘已安装，自动启用失败")?;
        Ok(json!({"id":id}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn page(id: &str, count: u64) -> Vec<u8> {
        [number(1, 2), number(2, count), bytes(4, bytes(1, id))].concat()
    }
    #[test]
    fn requires_all_application_pages() {
        let mut all = Pages::default();
        assert!(!all.append(Fields::parse(&page("a", 1)).unwrap()).unwrap());
        assert!(all.append(Fields::parse(&page("b", 1)).unwrap()).unwrap());
        let mut duplicate = Pages::default();
        duplicate
            .append(Fields::parse(&page("a", 1)).unwrap())
            .unwrap();
        assert!(
            duplicate
                .append(Fields::parse(&page("a", 1)).unwrap())
                .is_err()
        );
        assert!(
            Pages::default()
                .append(Fields::parse(&page("a", 2)).unwrap())
                .is_err()
        );
    }
    #[test]
    fn ack_keeps_anchor_and_has_no_body() {
        let raw = message(17, "1234abcd", true, None);
        let root = Fields::parse(&raw).unwrap();
        let h = root.nested(1).unwrap();
        assert_eq!(h.text(1).unwrap(), "1234abcd");
        assert_eq!(h.int(2).unwrap(), 17);
        assert_eq!(h.int(3).unwrap(), 1);
        assert!(root.nested(3).is_err());
    }
}
