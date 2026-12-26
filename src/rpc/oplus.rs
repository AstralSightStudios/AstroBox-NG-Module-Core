//! OPPO Watch S（OWS）的类型化命令入口。

use anyhow::{Result, bail};
use serde::Deserialize;
use serde_json::{Value, json};

use super::Progress;
use crate::ows::{OwsCommand, service};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecuteArgs {
    id: u32,
    command: OwsCommand,
}

pub async fn execute(args: ExecuteArgs, _: Option<Progress>) -> Result<Value> {
    service::run_id(args.id, args.command, None)
        .await?
        .into_json()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstallArgs {
    addr: String,
    path: String,
    res_type: u8,
}

/// 通用安装队列进入 OWS 的入口：16 表盘、64 快应用。
pub async fn install(args: InstallArgs, progress: Option<Progress>) -> Result<Value> {
    let command = match args.res_type {
        16 => OwsCommand::InstallFace,
        64 => OwsCommand::InstallApp,
        other => bail!("OPPO Watch S 不支持安装资源类型 {other}"),
    };
    let file = super::read_file(&args.path).await?;
    super::emit(&progress, json!({ "progress": 0.0f32 }));
    let handle = service::handle_for_addr(&args.addr)
        .await
        .ok_or_else(|| anyhow::anyhow!("手表连接已断开，需重新连接"))?;
    let result = handle.run(command, Some(file)).await?.into_json()?;
    super::emit(&progress, json!({ "progress": 1.0f32 }));
    Ok(result)
}
