//! Glyphix MAS 编解码器的请求序号和应答状态按连接隔离。
use super::{Mas, Session, random};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use std::time::{Duration, Instant};

#[derive(Default)]
pub(super) struct State {
    module: Option<Box<dyn Mas>>,
    token: u32,
    reply: Option<Value>,
    environment: Option<Value>,
}
impl State {
    pub fn ready(&self) -> bool {
        self.module.is_some()
    }
    fn codec(&mut self) -> Result<&mut dyn Mas> {
        match &mut self.module {
            Some(m) => Ok(m.as_mut()),
            None => bail!("Glyphix 模块未加载"),
        }
    }
}

pub(super) fn valid_id(id: &str) -> bool {
    id.len() <= 255
        && id.split('.').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        })
}

fn app_version<'a>(list: &'a Value, id: &str) -> Option<&'a str> {
    list.as_array()?.iter().find(|x| x["id"] == id)?["version"].as_str()
}

impl Session {
    pub(super) fn mas_receive(&mut self, data: &[u8]) -> Result<()> {
        let codec = self.glyph.codec()?;
        let (mut meta, mut output) = codec.run(json!({"op":"receive"}), data)?;
        if meta["needsEntropy"] == true {
            let seed = codec.seed()?;
            (meta, output) = codec.run(json!({"op":"receive","seed":seed}), data)?;
        }
        if let Some(token) = meta.get("token") {
            if token == self.glyph.token {
                self.glyph.reply = Some(meta["result"].take());
            }
            return Ok(());
        }
        if let Some(id) = meta["sdk"].as_i64() {
            let args = json!({"op":"sdk","id":id,"manufacturer":"","model":"","hash":codec.hash()});
            output = codec.run(args, &[])?.1;
        } else if meta.get("http").is_some()
            || meta.get("socket").is_some()
            || meta.get("cover").is_some()
        {
            return Ok(());
        }
        if !output.is_empty() {
            self.send(102, 1, &output)?;
        }
        Ok(())
    }
    fn call(&mut self, op: &str, mut args: Value, body: &[u8]) -> Result<Value> {
        // 同一连接内的请求序号单调递增，重发沿用原序号。
        self.glyph.token = self
            .glyph
            .token
            .checked_add(1)
            .context("Glyphix 请求过多")?;
        self.glyph.reply = None;
        args["op"] = op.into();
        args["token"] = self.glyph.token.into();
        let (meta, data) = self.glyph.codec()?.run(args.clone(), body)?;
        let deadline = Instant::now()
            + Duration::from_secs(match op {
                "inventory" => 20,
                "user_app_install" => 30,
                _ => 10,
            });
        let retry_at = (Instant::now() + Duration::from_secs(10)).min(deadline);
        let retry = meta["retry"] == true;
        // 可重试的请求在首轮等待超时后重发一次。
        let result = (|| {
            self.send(102, 1, &data)?;
            if meta["wait"] == false {
                return Ok(Value::Bool(true));
            }
            let mut retried = false;
            loop {
                if let Some(reply) = self.glyph.reply.take() {
                    ensure!(!reply.is_null(), "Glyphix {op} 返回空结果");
                    return Ok(reply);
                }
                let until = if retry && !retried {
                    retry_at
                } else {
                    deadline
                };
                if !self.pump(until, None)? {
                    ensure!(until < deadline, "Glyphix {op} 超时");
                    args["retry"] = true.into();
                    let (_, packet) = self.glyph.codec()?.run(args.clone(), body)?;
                    self.send(102, 1, &packet)?;
                    retried = true;
                }
            }
        })();
        // 请求异常结束时，MAS 接收该序号的结束通知和超时状态。
        if result.is_err() {
            let finish =
                json!({"op":"finish","token":self.glyph.token,"timeout":Instant::now()>=deadline});
            let _ = self.glyph.codec()?.run(finish, &[]);
        }
        result
    }
    fn status(&mut self, op: &str, args: Value) -> Result<()> {
        let code = self.call(op, args, &[])?;
        ensure!(code == 0, "Glyphix {op} 失败 ({code})");
        Ok(())
    }
    fn init_glyphix(&mut self) -> Result<()> {
        self.open(102)?;
        if !self.glyph.ready() {
            self.glyph.module = Some(self.host.mas()?);
            while let Some(i) = self
                .inbox
                .iter()
                .position(|p| p.service == 102 && p.cmd == 1)
            {
                let packet = self.inbox.remove(i).unwrap();
                self.mas_receive(&packet.data)?;
            }
        }
        if self.glyph.environment.is_none() {
            let env = self.call("_link_up2", json!({"online":false}), &[])?;
            ensure!(env.is_object(), "未收到 Glyphix 运行环境信息");
            self.glyph.environment = Some(env);
        }
        Ok(())
    }
    fn inventory(&mut self) -> Result<Value> {
        let list = self.call("inventory", json!({}), &[])?;
        let items = list.as_array().context("无效的 Glyphix 应用列表")?;
        ensure!(
            items.len() <= 1024
                && items.iter().all(|x| x["id"].as_str().is_some_and(valid_id)
                    && x["name"].is_string()
                    && x["version"].is_string()),
            "Glyphix 应用记录无效"
        );
        Ok(list)
    }
    fn check_unregistered(&mut self, id: &str) -> Result<()> {
        let system = self.execute("apps", json!({}), None)?;
        let entries = system["items"]
            .as_array()
            .context("无法读取系统快应用列表")?;
        ensure!(
            entries.len() < 100 && !entries.iter().any(|e| e["id"] == id),
            "此应用需在手表的「应用管理」中卸载"
        );
        Ok(())
    }
    pub(super) fn glyphix(&mut self, action: &str, args: Value) -> Result<Value> {
        ensure!(
            matches!(action, "glyphixList" | "glyphixLaunch" | "glyphixRemove"),
            "手表不支持此操作"
        );
        self.init_glyphix()?;
        let list = self.inventory()?;
        if action == "glyphixList" {
            return Ok(list);
        }
        let id = args["id"].as_str().context("缺少应用标识")?;
        ensure!(
            valid_id(id) && app_version(&list, id).is_some(),
            "手表上未找到此 Glyphix 应用"
        );
        if action == "glyphixLaunch" {
            self.status("app_launch", json!({"path":id}))?;
        } else {
            self.check_unregistered(id)?;
            self.status("user_app_uninstall", json!({"path":id}))?;
            self.check_unregistered(id)?;
            ensure!(
                app_version(&self.inventory()?, id).is_none(),
                "手表未确认卸载"
            );
            let path = format!("/user/jsapps/{id}.png");
            if path.len() < 128 && self.call("access", json!({"path":path}), &[])? == 0 {
                self.status("remove", json!({"path":path}))?;
            }
        }
        Ok(json!({}))
    }

    fn mas_upload(&mut self, dir: &str, path: &str, bytes: &[u8], report: bool) -> Result<()> {
        let cache = format!("{path}.cache");
        ensure!(cache.len() < 128, "Glyphix 文件名过长");
        let block = self
            .glyph
            .environment
            .as_ref()
            .and_then(|e| e["block"].as_u64())
            .filter(|&v| v > 0)
            .context("Glyphix 分块参数无效")?
            .min(65536) as usize;
        let fd = self
            .call("prefix_open", json!({"directory":dir,"cache":cache}), &[])?
            .as_i64()
            .context("Glyphix 文件描述符无效")?;
        ensure!(fd > 0, "Glyphix 打开文件失败 ({fd})");
        let mut closing = false;
        let result = (|| {
            let mut offset = 0;
            while offset < bytes.len() {
                let chunk = &bytes[offset..(offset + block).min(bytes.len())];
                let written = self
                    .call("write_by_offset", json!({"fd":fd,"offset":offset}), chunk)?
                    .as_u64()
                    .filter(|&n| n > 0 && n <= chunk.len() as u64)
                    .context("Glyphix 写入失败")?;
                offset += written as usize;
                if report {
                    self.progress(offset, bytes.len());
                }
            }
            closing = true;
            self.status("suffix_close", json!({"fd":fd,"cache":cache,"path":path}))
        })();
        if result.is_err() {
            if !closing {
                let _ = self.status("close", json!({"fd":fd}));
            }
            let _ = self.status("remove", json!({"path":cache}));
        }
        result
    }
    pub(super) fn install_glyphix(
        &mut self,
        pkg: &[u8],
        id: &str,
        version: &str,
        icon: Option<&[u8]>,
    ) -> Result<Value> {
        // 安装暂存目录由手表在 MAS 会话中指定。
        self.init_glyphix()?;
        let directory = self
            .glyph
            .environment
            .as_ref()
            .and_then(|e| e["mass"].as_str())
            .context("手表未开放 Glyphix 安装目录")?
            .trim_end_matches('/')
            .to_owned();
        ensure!(
            directory.starts_with('/')
                && directory.len() > 1
                && !directory.contains("..")
                && !directory.contains(['\\', '\0']),
            "手表安装目录无效"
        );
        let path = format!("{directory}/astrobox-{}.pkg", hex::encode(random::<8>()?));
        let icon_path = format!("/user/jsapps/{id}.png");
        let icon = icon
            .map(|data| self.glyph.codec()?.icon(data))
            .transpose()?;
        // 同版本重装时，清单中的旧记录无法证明本次安装成功。
        let previous = self.inventory()?;
        self.mas_upload(&directory, &path, pkg, true)?;
        let mut pending = false;
        let result = (|| {
            // 已有图标在新版本安装成功后更新。
            let mut prepared = false;
            if let Some(bytes) = &icon {
                let code = self.call("access", json!({"path":icon_path}), &[])?;
                ensure!(code == 0 || code == -1, "无法查询应用图标");
                if code == -1 {
                    self.mas_upload("/user/jsapps", &icon_path, bytes, false)?;
                    prepared = true;
                }
            }
            // 手表拒绝安装时仅撤销本次新增的图标。
            pending = true;
            let result = self.call("user_app_install", json!({"path":path}), &[]);
            if let Ok(status) = &result {
                pending = false;
                if status != 0 && prepared {
                    let _ = self.status("remove", json!({"path":icon_path}));
                }
                ensure!(status == 0, "手表拒绝安装 Glyphix 应用 ({status})");
            } else if app_version(&previous, id) == Some(version) {
                result?;
            }
            // 安装结果须与手表应用清单中的包名和版本一致。
            let current = self.inventory()?;
            ensure!(
                app_version(&current, id) == Some(version),
                "手表未确认安装的应用版本"
            );
            pending = false;
            if let Some(bytes) =
                icon.filter(|_| !prepared && app_version(&previous, id) != Some(version))
            {
                self.mas_upload("/user/jsapps", &icon_path, &bytes, false)?;
            }
            Ok(json!({"id":id,"glyphix":true}))
        })();
        // 手表读取安装包期间须保留暂存文件。
        if !pending {
            let _ = self.status("remove", json!({"path":path}));
        }
        result
    }
}

#[cfg(test)]
mod scenario;

#[test]
fn glyphix_names_are_not_paths() {
    for id in ["", "/a", "a//b", "x.z..z", "..", "abc\\xyz", "foo.png\0bar"] {
        assert!(!valid_id(id));
    }
    assert!(valid_id("com.example.my-app_2"));
}
