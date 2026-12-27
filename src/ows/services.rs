mod accessory;
mod center;
mod download;
mod package;
mod proto;
mod transfer;

use super::{Packet, Session, random};
use anyhow::{Context, Result, ensure};
use chrono::Local;
use proto::{Fields, bytes, number};
use serde_json::{Value, json};
use std::time::{Duration, Instant};

impl Session {
    pub fn execute(&mut self, action: &str, args: Value, file: Option<&[u8]>) -> Result<Value> {
        match action {
            "info" => self.device_info(),
            "battery" => self.battery(),
            // 查找命令用空消息表示停止。
            "find" => {
                let enabled = args["enabled"].as_bool().context("缺少查找状态")?;
                self.send(1, 40, if enabled { &[8, 1] } else { &[] })?;
                Ok(json!({}))
            }
            "syncTime" => self.sync_clock(&args),
            "center" | "setCenter" => self.center(action == "setCenter", &args),
            "apps" => self.app_list(),
            // 系统快应用的卸载入口位于手表的应用管理页。
            "manageApps" => {
                let response = self.exchange(
                    1,
                    141,
                    &[bytes(1, "ota"), bytes(2, "ota_app_list")].concat(),
                )?;
                ensure!(
                    Fields::parse(&response)?.int(1)? == 0,
                    "手表拒绝打开应用管理"
                );
                Ok(json!({}))
            }
            "faces" => self.face_list(),
            "switchFace" | "deleteFace" => self.change_face(
                args["id"].as_str().context("缺少表盘 ID")?,
                action == "deleteFace",
            ),
            // 表盘与应用共用 ZIP 外层格式，应用安装协议由包头确定。
            "installFace" | "installApp" => {
                let face = action == "installFace";
                let file = file.context("未选择安装文件")?;
                let bundle = package::unpack(file, face)?;
                if face {
                    self.install_face(&bundle.data)
                } else if bundle.data.starts_with(b"CR\0\0") {
                    // 压缩包内的独立图标优先于应用清单中的图标。
                    let cr = package::glyphix(&bundle.data)?;
                    self.install_glyphix(
                        &bundle.data,
                        cr.id,
                        cr.version,
                        bundle.icon.as_deref().or(cr.icon),
                    )
                } else {
                    self.install_app(&bundle.data, bundle.icon.as_deref(), file.len())
                }
            }
            _ => self.glyphix(action, args),
        }
    }

    fn exchange(&mut self, service: u16, cmd: u16, data: &[u8]) -> Result<Vec<u8>> {
        self.open(service)?;
        self.discard(service, cmd);
        self.send(service, cmd, data)?;
        Ok(self
            .wait(Duration::from_secs(10), |p| {
                p.service == service && p.cmd == cmd
            })?
            .data)
    }

    fn watch_address(&self) -> String {
        self.bond.remote.map(|n| format!("{n:02X}")).join(":")
    }

    fn matches_address(&self, address: &str) -> bool {
        address
            .replace(['-', ':'], "")
            .eq_ignore_ascii_case(&hex::encode(self.bond.remote))
    }

    fn device_info(&mut self) -> Result<Value> {
        let address = self.watch_address();
        let request = [bytes(1, &address), number(12, 0), number(14, u64::MAX)].concat();
        let raw = self.exchange(1, 7, &request)?;
        let msg = Fields::parse(&raw)?;
        // 手表同时提供经典蓝牙和低功耗蓝牙地址时，任一地址匹配即可。
        let bt = msg.text(5)?;
        let ble = msg.text(15)?;
        let model = msg.text(10)?;
        ensure!(
            !model.trim().is_empty()
                && ((bt.is_empty() && ble.is_empty())
                    || self.matches_address(bt)
                    || self.matches_address(ble)),
            "手表信息与当前设备不符"
        );
        let name = [msg.text(11)?, msg.text(17)?]
            .into_iter()
            .find(|s| !s.trim().is_empty())
            .unwrap_or(model);
        Ok(json!({
            "mac": if bt.is_empty() { address.as_str() } else { bt },
            "model": model,
            "name": name,
            "serial": msg.text(9)?,
            "ota": msg.text(21)?,
            "software": msg.text(7)?
        }))
    }

    fn battery(&mut self) -> Result<Value> {
        let raw = self.exchange(1, 8, &bytes(1, self.watch_address()))?;
        let msg = Fields::parse(&raw)?;
        let mac = msg.text(2)?;
        let percent = msg.num(1)?.context("缺少电量信息")?;
        ensure!(
            percent <= 100 && (mac.is_empty() || self.matches_address(mac)),
            "手表电量数据有误"
        );
        Ok(json!({"percent":percent,"charging":msg.num(3)?==Some(1)}))
    }

    fn sync_clock(&mut self, args: &Value) -> Result<Value> {
        let zone = args["zone"].as_str().context("缺少时区信息")?;
        ensure!(
            !zone.is_empty()
                && zone.len() <= 128
                && zone
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"/_+-".contains(&b)),
            "时区名称无效"
        );
        let clock = if args["use24Hour"].as_bool().context("缺少时间格式")? {
            2
        } else {
            1
        };
        let preference = |tag, msg| [number(1, 4), bytes(5, bytes(tag, msg))].concat();
        let time = u32::try_from(Local::now().timestamp())? as u64;
        let raw = self.exchange(1, 5, &preference(1, number(1, time)))?;
        validate_time_reply(&raw, time)?;

        let now = Local::now();
        let current = u32::try_from(now.timestamp())? as u64;
        let offset = now.offset().local_minus_utc() / 60;
        let zigzag = ((offset << 1) ^ (offset >> 31)) as u64;
        let request = [
            number(1, current),
            number(2, time),
            number(3, zigzag),
            number(5, 1),
            bytes(6, zone),
        ]
        .concat();
        let raw = self.exchange(1, 5, &preference(2, request))?;
        let response = Fields::parse(&raw)?;
        ensure!(
            response.int(1)? == current && response.int(3)? == zigzag && response.int(5)? == 1,
            "手表未确认时间和时区"
        );
        self.send(1, 4, &[number(1, clock), number(2, 4)].concat())?;
        Ok(json!({}))
    }
}

fn validate_time_reply(raw: &[u8], time: u64) -> Result<()> {
    let response = Fields::parse(raw)?;
    let kind = response.int(1)?;
    ensure!(
        response.num(2)? == Some(time) && kind <= 1,
        "手表校时应答无效"
    );
    ensure!(
        kind == 0 || response.num(3)?.is_some_and(|old| old.abs_diff(time) < 10),
        "时间偏差过大，手表未允许校时"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn clock_respects_watch_time_tolerance() {
        assert!(validate_time_reply(&[8, 1, 16, 60, 24, 50], 60).is_err());
        assert!(validate_time_reply(&[8, 1, 16, 60], 60).is_err());
        assert!(validate_time_reply(&[8, 1, 16, 60, 24, 51], 60).is_ok());
        assert!(validate_time_reply(&[8, 0, 16, 60], 61).is_err());
    }
}
