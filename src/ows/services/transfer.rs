//! OAF 通道 100 承载文件控制消息。通道 101 的分片标志占用一个字节的发送额度。
use super::*;
use anyhow::bail;
use md5::{Digest, Md5};

const FILES: u16 = 3;
const MAX_WAIT: Duration = Duration::from_secs(30);

struct Upload<'a> {
    id: u32,
    name: &'a str,
    bytes: &'a [u8],
    offset: usize,
    window: usize,
}

impl Upload<'_> {
    fn control(&self, session: &mut Session, kind: &str, mut fields: Value) -> Result<()> {
        fields["msgId"] = json!(format!("filetransfer-{kind}"));
        fields["transId"] = json!(self.id);
        fields["fileName"] = json!(self.name);
        session.send(FILES, 0, &serde_json::to_vec(&fields)?)
    }

    fn credits(&mut self, event: &Value) -> Result<usize> {
        let credits = match event["msgId"].as_str() {
            Some("filetransfer-setup-rsp") => {
                ensure!(
                    self.window == 0 && event["result"] == 0 && event["flowControlFlag"] == 2,
                    "手表拒绝传输 ({})",
                    event["reason"]
                );
                self.window = usize::try_from(
                    event["maxWindowSize"]
                        .as_u64()
                        .context("缺少传输窗口大小")?,
                )?;
                self.window
            }
            Some("filetransfer-window-size") => {
                usize::try_from(event["windowSize"].as_u64().context("缺少传输额度")?)?
            }
            _ => bail!("手表中断文件传输"),
        };
        ensure!(
            (2..=65535).contains(&self.window) && (1..=self.window).contains(&credits),
            "手表传输窗口无效"
        );
        ensure!(
            credits > 1 || self.offset == self.bytes.len(),
            "手表未提供数据传输额度"
        );
        Ok(credits)
    }

    fn complete(&self, event: &Value) -> Result<()> {
        let returned = event["fileName"].as_str().context("传输完成消息缺少文件名")?;
        ensure!(
            self.offset == self.bytes.len() && (returned.is_empty() || returned == self.name),
            "手表返回的文件长度或名称不符"
        );
        Ok(())
    }

    fn send_data(&mut self, session: &mut Session, deadline: Instant, report: bool) -> Result<()> {
        loop {
            let timeout = deadline
                .checked_duration_since(Instant::now())
                .context("手表文件传输超时")?
                .min(MAX_WAIT);
            let packet = session.wait(timeout, |p| p.service == FILES && p.channel == 0)?;
            let event: Value = serde_json::from_slice(&packet.data)?;
            if event["transId"] != self.id {
                continue;
            }
            match event["msgId"].as_str() {
                Some("filetransfer-receive-progress") => continue,
                Some("filetransfer-complete-req") => {
                    self.complete(&event)?;
                    return self.control(session, "complete-rsp", json!({"result":0,"reason":-1}));
                }
                _ => {}
            }
            let credits = self.credits(&event)?;
            if self.offset == self.bytes.len() {
                continue;
            }
            let end = (self.offset + credits - 1).min(self.bytes.len());
            let mut frame = Vec::with_capacity(1 + end - self.offset);
            frame.push(1);
            frame.extend_from_slice(&self.bytes[self.offset..end]);
            session.send(FILES, 1, &frame)?;
            self.offset = end;
            if report {
                session.progress(end, self.bytes.len())
            }
        }
    }
}

impl Session {
    pub(super) fn upload(
        &mut self,
        container: u16,
        name: &str,
        uri: &str,
        data: &[u8],
        deadline: Instant,
    ) -> Result<()> {
        ensure!(
            !data.is_empty() && !name.is_empty() && !name.contains(['/', '\\', '\0']),
            "无效的手表传输文件"
        );
        self.open(container)?;
        self.open(FILES)?;
        let peer = self
            .agents
            .get(&container)
            .context("手表未声明文件接收服务")?;
        let mut upload = Upload {
            id: u32::from_be_bytes(random()?) % 0x7fff_fffd + 1,
            name,
            bytes: data,
            offset: 0,
            window: 0,
        };
        let setup = json!({
            "filePath":"","fileSize":data.len(),"peerId":peer.to_string(),
            "containerId":container.to_string(),"channelId":"101","fileInfo":uri,
            "md5":hex::encode(Md5::digest(data))
        });
        upload.control(self, "setup-req", setup)?;
        let outcome = upload.send_data(self, deadline, uri != "appstore_uri_icon");
        if outcome.is_err() && upload.window > 0 {
            let _ = upload.control(self, "cancel-req", json!({"reason":0}));
        }
        outcome
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn credits_require_setup_and_cannot_exceed_window() {
        let mut upload = Upload {
            id: 5,
            name: "pkg_test",
            bytes: b"payload",
            offset: 0,
            window: 0,
        };
        let event = |n| json!({"msgId":"filetransfer-window-size","windowSize":n});
        let setup = json!({"msgId":"filetransfer-setup-rsp","result":0,"flowControlFlag":2,"maxWindowSize":10});
        assert!(upload.credits(&event(4)).is_err());
        assert_eq!(upload.credits(&setup).unwrap(), 10);
        assert!(upload.credits(&setup).is_err());
        assert!(upload.credits(&event(11)).is_err());
        assert!(upload.credits(&event(1)).is_err());
        assert_eq!(upload.credits(&event(4)).unwrap(), 4);
        assert!(upload.complete(&json!({"fileName":"pkg_test"})).is_err());
        upload.offset = upload.bytes.len();
        assert!(upload.complete(&json!({"fileName":"wrong"})).is_err());
        assert!(upload.complete(&json!({"fileName":""})).is_ok());
        assert!(upload.complete(&json!({"fileName":"pkg_test"})).is_ok());
    }
}
