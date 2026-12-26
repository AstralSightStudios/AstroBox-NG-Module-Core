//! 截图按手表分配的传输标识和通道接收。
use super::*;
use crate::ows::Node;
use anyhow::bail;
use md5::{Digest, Md5};

const IMAGE_LIMIT: usize = 8 << 20;

fn valid_digest(text: &str) -> bool {
    text.is_empty() || (text.len() == 32 && text.bytes().all(|b| b.is_ascii_hexdigit()))
}

struct Incoming {
    service: u16,
    channel: usize,
    id: i64,
    name: String,
    size: usize,
    digest: String,
    chunks: usize,
    data: Vec<u8>,
}

impl Incoming {
    fn setup(offer: &Value, service: u16, count: usize) -> Result<Option<Self>> {
        if offer["msgId"] != "filetransfer-setup-req" || offer["fileInfo"] != "watch_screen_shot" {
            return Ok(None);
        }
        let id = offer["transId"].as_i64().context("缺少手表传输 ID")?;
        let name = offer["fileName"]
            .as_str()
            .filter(|s| !s.is_empty() && s.len() <= 1024)
            .context("手表文件名无效")?;
        // 文件端口从 100 开始编号，索引 0 保留给控制消息。
        let port = offer["channelId"]
            .as_u64()
            .or_else(|| offer["channelId"].as_str()?.parse().ok())
            .context("缺少文件通道号")?;
        let channel = usize::try_from(port)?
            .checked_sub(100)
            .context("文件通道号无效")?;
        ensure!((1..count).contains(&channel), "手表文件通道未开启");
        let size = usize::try_from(offer["fileSize"].as_u64().context("缺少手表文件长度")?)?;
        let digest = match &offer["md5"] {
            Value::Null => "",
            Value::String(s) => s.as_str(),
            _ => bail!("手表文件校验码无效"),
        };
        ensure!(valid_digest(digest), "手表文件校验码无效");
        ensure!(
            (1..=IMAGE_LIMIT).contains(&size),
            "手表截图为空或超过 8 MiB"
        );
        Ok(Some(Self {
            service,
            channel,
            id,
            name: name.into(),
            size,
            digest: digest.to_owned(),
            chunks: 0,
            data: Vec::new(),
        }))
    }

    fn control(&self, session: &mut Session, kind: &str, mut args: Value) -> Result<()> {
        args["msgId"] = json!(format!("filetransfer-{kind}"));
        args["fileName"] = json!(self.name);
        args["transId"] = json!(self.id);
        session.send(self.service, 0, &serde_json::to_vec(&args)?)
    }

    fn chunk(&mut self, data: &[u8]) -> Result<()> {
        ensure!(
            data.len() > 1 && data[0] & 1 == 1 && data.len() - 1 <= self.size - self.data.len(),
            "手表文件分片无效或超出声明长度"
        );
        self.data.extend_from_slice(&data[1..]);
        self.chunks += 1;
        Ok(())
    }

    fn verify(&self) -> Result<()> {
        ensure!(self.data.len() == self.size, "手表文件长度不符");
        ensure!(
            self.digest.is_empty()
                || self
                    .digest
                    .eq_ignore_ascii_case(&hex::encode(Md5::digest(&self.data))),
            "手表文件校验失败"
        );
        ensure!(
            self.data.starts_with(b"\xff\xd8\xff") || self.data.starts_with(b"\x89PNG\r\n\x1a\n"),
            "无法识别手表截图格式"
        );
        Ok(())
    }

    fn receive(&mut self, session: &mut Session) -> Result<()> {
        // 截图按累计接收字节数确认。
        self.control(
            session,
            "setup-rsp",
            json!({"result":0,"reason":-1,"flowControlFlag":-1,"maxWindowSize":0}),
        )?;
        let deadline = Instant::now() + Duration::from_secs(20 * 60);
        let mut completing = false;
        loop {
            // 本地校验通过后仅发送一次完成请求，传输以手表确认结束。
            if self.data.len() == self.size && !completing {
                self.verify()?;
                self.control(session, "complete-req", json!({}))?;
                completing = true;
            }
            let timeout = deadline
                .checked_duration_since(Instant::now())
                .context("手表文件接收超时")?
                .min(Duration::from_secs(30));
            let packet = session.wait(timeout, |p| {
                p.service == self.service && (p.channel == 0 || p.channel == self.channel)
            })?;
            // 同一控制通道可交错传输多个任务的事件。
            if packet.channel == 0 {
                let event: Value = serde_json::from_slice(&packet.data)?;
                if event["transId"] != self.id {
                    continue;
                }
                match event["msgId"].as_str() {
                    Some("filetransfer-complete-rsp") => {
                        ensure!(completing && event["result"] == 0, "手表未确认文件接收完成");
                        return Ok(());
                    }
                    Some("filetransfer-cancel-req") => {
                        self.control(session, "cancel-rsp", json!({"result":0,"reason":-1}))?;
                        bail!("手表已取消传输")
                    }
                    Some("filetransfer-error") => bail!("手表文件传输失败 ({})", event["reason"]),
                    Some("filetransfer-appalive-req") => {
                        self.control(session, "appalive-rsp", json!({"result":0,"reason":-1}))?
                    }
                    _ => {}
                }
                continue;
            }
            // 每五片和末片上报一次进度。
            self.chunk(&packet.data)?;
            let done = self.data.len();
            session.progress(done, self.size);
            if self.chunks % 5 == 0 || done == self.size {
                self.control(session, "receive-progress", json!({"progress":done}))?;
            }
        }
    }
}

impl Session {
    fn receive_screenshot(&mut self) -> Result<Vec<u8>> {
        self.open(26)?;
        self.discard(3, 0);
        self.discard(103, 0);
        self.discard(26, 1);
        self.send(26, 3, &[])?;
        self.wait(Duration::from_secs(10), |p| p.service == 26 && p.cmd == 1)?;
        if self.agents.contains_key(&103)
            && !self.inbox.iter().any(|p| p.service == 3 && p.channel == 0)
        {
            self.open(103)?;
        }

        // 手表可通过独立服务 103 或服务 3 的反向通道发送文件。
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let timeout = deadline
                .checked_duration_since(Instant::now())
                .context("等待手表发送文件超时")?;
            let packet = self.wait(timeout, |p| matches!(p.service, 3 | 103) && p.channel == 0)?;
            let event: Value = serde_json::from_slice(&packet.data)?;
            let count = self
                .channels
                .get(&packet.service)
                .context("文件通道已关闭")?
                .len();
            if let Some(mut incoming) = Incoming::setup(&event, packet.service, count)? {
                if let Err(error) = incoming.receive(self) {
                    let _ = incoming.control(self, "cancel-req", json!({"reason":0}));
                    return Err(error);
                }
                return Ok(incoming.data);
            }
        }
    }
}

impl Node {
    pub fn screenshot(&mut self) -> Result<Vec<u8>> {
        ensure!(self.connected(), "手表已断开");
        self.route()?;
        self.main
            .as_mut()
            .unwrap_or(&mut self.auxiliary)
            .receive_screenshot()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ows::{Bond, Host, Mas, Wire};
    use std::{collections::VecDeque, sync::Arc};

    fn offer() -> Value {
        json!({
            "msgId":"filetransfer-setup-req", "fileInfo":"watch_screen_shot",
            "fileName":"capture.jpg", "fileSize":3, "channelId":"101", "transId":7
        })
    }

    #[test]
    fn accepts_only_screenshot_offers_on_open_data_channels() {
        let setup = |event: &Value| Incoming::setup(event, 103, 2);
        let mut event = offer();
        assert!(setup(&event).unwrap().is_some());
        event["fileInfo"] = json!("other");
        assert!(setup(&event).unwrap().is_none());
        event["fileInfo"] = json!("watch_screen_shot");
        for channel in [99, 100, 102] {
            event["channelId"] = json!(channel);
            assert!(setup(&event).is_err());
        }
        event["channelId"] = json!(101);
        for size in [0, IMAGE_LIMIT + 1] {
            event["fileSize"] = json!(size);
            assert!(setup(&event).is_err());
        }
    }

    #[test]
    fn verifies_screenshot_size_format_and_digest() {
        let mut event = offer();
        event["md5"] = json!("invalid");
        assert!(Incoming::setup(&event, 103, 2).is_err());
        event["md5"] = json!(hex::encode(Md5::digest([255u8, 216, 255])));
        let mut stream = Incoming::setup(&event, 103, 2).unwrap().unwrap();
        assert!(stream.chunk(&[0, 1, 2]).is_err());
        assert!(stream.chunk(&[1, 1, 2, 3, 4]).is_err());
        stream.chunk(&[1, 255, 216]).unwrap();
        assert!(stream.verify().is_err());
        stream.chunk(&[1, 255]).unwrap();
        stream.verify().unwrap();
        stream.digest = "0".repeat(32);
        assert!(stream.verify().is_err());
        stream.digest.clear();
        stream.data.fill(0);
        assert!(stream.verify().is_err());
    }

    struct TestHost;
    impl Host for TestHost {
        fn mas(&self) -> Result<Box<dyn Mas>> {
            unreachable!()
        }
        fn progress(&self, done: usize, total: usize) {
            assert!(done <= total);
        }
    }
    struct Peer {
        queue: VecDeque<Vec<u8>>,
    }
    impl Peer {
        fn packet(&mut self, sid: u16, data: &[u8]) {
            let mut packet = ((data.len() + 3) as u16).to_be_bytes().to_vec();
            packet.extend((sid << 2).to_be_bytes());
            packet.push(0);
            packet.extend(data);
            self.queue.push_back(packet);
        }
        fn event(&mut self, data: Value) {
            self.packet(31, &serde_json::to_vec(&data).unwrap())
        }
    }
    impl Wire for Peer {
        fn connected(&self) -> bool {
            true
        }
        fn receive(&mut self, _: Duration) -> Result<Option<Vec<u8>>> {
            Ok(self.queue.pop_front())
        }
        fn send(&mut self, data: &[u8]) -> Result<()> {
            let sid = u16::from_be_bytes([data[2], data[3]]) >> 2;
            let payload = &data[5..];
            if sid == 30 {
                assert_eq!(payload, [3]);
                self.packet(30, &[1]);
                self.event(offer());
                return Ok(());
            }
            assert_eq!(sid, 31);
            let event: Value = serde_json::from_slice(payload)?;
            assert_eq!(event["transId"], 7);
            match event["msgId"].as_str().unwrap() {
                "filetransfer-setup-rsp" => {
                    assert_eq!(event["flowControlFlag"], -1);
                    assert_eq!(event["maxWindowSize"], 0);
                    self.packet(32, &[1, 255, 216, 255]);
                }
                "filetransfer-receive-progress" => assert_eq!(event["progress"], 3),
                // 其他任务的结束事件可能先于本次传输的确认到达。
                "filetransfer-complete-req" => {
                    self.event(
                        json!({"msgId":"filetransfer-complete-rsp","transId":99,"result":1}),
                    );
                    self.event(json!({"msgId":"filetransfer-complete-rsp","transId":7,"result":0}));
                }
                _ => panic!("意外的文件传输命令"),
            }
            Ok(())
        }
    }
    fn node(service: u16) -> Node {
        let wire = Box::new(Peer {
            queue: VecDeque::new(),
        });
        let bond = Bond {
            local: [0; 6],
            remote: [0; 6],
            alias: [0; 6],
            key: Default::default(),
        };
        let mut auxiliary = Session::new(wire, bond, Arc::new(TestHost));
        auxiliary.channels.insert(26, vec![30]);
        auxiliary.channels.insert(service, vec![31, 32]);
        Node {
            auxiliary,
            main: None,
        }
    }
    #[test]
    fn screenshot_reports_progress_and_checks_transaction() {
        for service in [3, 103] {
            let bytes = node(service).screenshot().unwrap();
            assert_eq!(bytes, [255, 216, 255]);
        }
    }
}
