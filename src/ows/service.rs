//! OWS 会话生命周期、类型化命令和 ECS 设备注册。
//!
//! 命令先按类型进入会话线程，再交给现有的协议服务实现；平台传输只负责构造
//! [`Wire`]，不再自己持有会话表。

use super::{Bond, Host, Node, Wire};
use crate::device::{Device, DeviceKind};
use crate::ecs::Component;
use anyhow::{Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot};

/// 前端或逻辑层提交给手表的操作。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum OwsCommand {
    Info,
    Battery,
    Find { enabled: bool },
    SyncTime { zone: String, use24_hour: bool },
    Center { quick: bool },
    SetCenter { quick: bool, items: Vec<Value> },
    Apps,
    ManageApps,
    Faces,
    SwitchFace { id: String },
    DeleteFace { id: String },
    InstallFace,
    InstallApp,
    GlyphixList,
    GlyphixLaunch { id: String },
    GlyphixRemove { id: String },
    Screenshot,
}

impl OwsCommand {
    fn legacy(&self) -> (&'static str, Value) {
        match self {
            Self::Info => ("info", json!({})),
            Self::Battery => ("battery", json!({})),
            Self::Find { enabled } => ("find", json!({ "enabled": enabled })),
            Self::SyncTime { zone, use24_hour } => {
                ("syncTime", json!({ "zone": zone, "use24Hour": use24_hour }))
            }
            Self::Center { quick } => ("center", json!({ "quick": quick })),
            Self::SetCenter { quick, items } => {
                ("setCenter", json!({ "quick": quick, "items": items }))
            }
            Self::Apps => ("apps", json!({})),
            Self::ManageApps => ("manageApps", json!({})),
            Self::Faces => ("faces", json!({})),
            Self::SwitchFace { id } => ("switchFace", json!({ "id": id })),
            Self::DeleteFace { id } => ("deleteFace", json!({ "id": id })),
            Self::InstallFace => ("installFace", json!({})),
            Self::InstallApp => ("installApp", json!({})),
            Self::GlyphixList => ("glyphixList", json!({})),
            Self::GlyphixLaunch { id } => ("glyphixLaunch", json!({ "id": id })),
            Self::GlyphixRemove { id } => ("glyphixRemove", json!({ "id": id })),
            Self::Screenshot => ("screenshot", json!({})),
        }
    }
}

/// 命令结果。截图是唯一直接返回二进制数据的操作，其余操作返回 JSON。
pub enum OwsOutput {
    Json(Value),
    Bytes(Vec<u8>),
}

impl OwsOutput {
    pub fn into_json(self) -> Result<Value> {
        match self {
            Self::Json(value) => Ok(value),
            Self::Bytes(_) => bail!("该手表操作不返回 JSON"),
        }
    }

    pub fn into_bytes(self) -> Result<Vec<u8>> {
        match self {
            Self::Bytes(bytes) => Ok(bytes),
            Self::Json(_) => bail!("该手表操作不返回二进制数据"),
        }
    }
}

struct Operation {
    command: OwsCommand,
    file: Option<Vec<u8>>,
    result: oneshot::Sender<Result<OwsOutput>>,
}

/// 一个已认证 OWS 会话的控制句柄。克隆不会创建新会话。
#[derive(Component, Clone)]
pub struct OwsHandle {
    id: u32,
    tx: mpsc::Sender<Operation>,
    alive: Arc<AtomicBool>,
}

impl OwsHandle {
    pub fn id(&self) -> u32 {
        self.id
    }

    pub fn connected(&self) -> bool {
        self.alive.load(Ordering::Acquire)
    }

    /// 发送一条类型化命令并等待时手表回包。
    pub async fn run(&self, command: OwsCommand, file: Option<Vec<u8>>) -> Result<OwsOutput> {
        if !self.connected() {
            bail!("手表连接已断开，需重新连接");
        }
        let (result, rx) = oneshot::channel();
        self.tx
            .send(Operation {
                command,
                file,
                result,
            })
            .await
            .map_err(|_| anyhow!("手表连接已断开，需重新连接"))?;
        rx.await
            .map_err(|_| anyhow!("手表连接已断开，需重新连接"))?
    }
}

/// 会话所属的通道种类与编号，供设备列表和状态查询使用。
#[derive(Component, Clone, Serialize)]
pub struct OwsTransport {
    pub via: String,
    pub id: u32,
}

/// 对外暴露的已连接 OWS 会话信息。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OwsSessionInfo {
    pub id: u32,
    pub via: String,
    pub address: String,
}

static NEXT_SESSION_ID: AtomicU32 = AtomicU32::new(0);

pub fn next_session_id() -> u32 {
    NEXT_SESSION_ID.fetch_add(1, Ordering::Relaxed) + 1
}

/// 建立 OAF 会话、启动后台轮询线程并把设备登记到 ECS。
///
/// `id` 由调用方通过 [`next_session_id`] 取得，并在会话生命周期内保持不变。
pub async fn connect(
    wire: Box<dyn Wire>,
    bond: Bond,
    host: Arc<dyn Host>,
    id: u32,
    address: String,
    name: String,
    via: String,
) -> Result<OwsHandle> {
    let (tx, mut rx) = mpsc::channel(1);
    let alive = Arc::new(AtomicBool::new(true));
    let (ready_tx, ready_rx) = oneshot::channel::<std::result::Result<(), String>>();
    let thread_alive = Arc::clone(&alive);
    let thread_via = via.clone();
    std::thread::Builder::new()
        .name(format!("oplus-{thread_via}"))
        .spawn(move || {
            let node = Node::connect(wire, bond, host).map_err(|error| format!("{error:#}"));
            match node {
                Ok(node) => {
                    if ready_tx.send(Ok(())).is_ok() {
                        worker(node, &mut rx, &thread_alive);
                    }
                }
                Err(error) => {
                    let _ = ready_tx.send(Err(error));
                }
            }
            thread_alive.store(false, Ordering::Release);
        })
        .map_err(|error| anyhow!("无法创建手表会话线程: {error}"))?;

    match ready_rx.await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => return Err(anyhow!(error)),
        Err(_) => return Err(anyhow!("手表会话启动失败")),
    }

    let handle = OwsHandle { id, tx, alive };
    register_device(address, name, via, handle.clone()).await;
    Ok(handle)
}

async fn register_device(address: String, name: String, via: String, handle: OwsHandle) {
    let id = handle.id();
    let replaced = crate::ecs::with_rt_mut(move |rt| {
        let stale = rt
            .device_ids()
            .filter(|key| {
                rt.component_ref::<OwsTransport>(key)
                    .is_some_and(|transport| transport.via == via)
            })
            .cloned()
            .collect::<Vec<_>>();
        let replaced = stale.len();
        for key in stale {
            rt.remove_device(&key);
        }
        let device = Device::new(name, address.clone(), DeviceKind::Oplus);
        rt.spawn_device(
            address,
            (device, handle, OwsTransport { via, id }),
        );
        replaced
    })
    .await;
    if replaced > 0 {
        log::info!("OWS: replaced {replaced} stale session(s)");
    }
}

fn execute(node: &mut Node, command: &OwsCommand, file: Option<&[u8]>) -> Result<OwsOutput> {
    if matches!(command, OwsCommand::Screenshot) {
        return node.screenshot().map(OwsOutput::Bytes);
    }
    let (action, args) = command.legacy();
    node.execute(action, args, file).map(OwsOutput::Json)
}

fn worker(mut node: Node, rx: &mut mpsc::Receiver<Operation>, alive: &AtomicBool) {
    let mut ringing: Option<Instant> = None;
    loop {
        if ringing.is_some_and(|deadline| Instant::now() >= deadline) {
            let _ = node.execute("find", json!({ "enabled": false }), None);
            ringing = None;
        }
        match rx.try_recv() {
            Ok(operation) => {
                let find = matches!(operation.command, OwsCommand::Find { .. });
                let enabled = matches!(operation.command, OwsCommand::Find { enabled: true });
                let result = execute(&mut node, &operation.command, operation.file.as_deref());
                if result.is_ok() && find {
                    ringing = enabled.then(|| Instant::now() + Duration::from_secs(180));
                }
                let _ = operation.result.send(result);
                if !node.connected() {
                    break;
                }
            }
            Err(mpsc::error::TryRecvError::Disconnected) => {
                if ringing.is_some() {
                    let _ = node.execute("find", json!({ "enabled": false }), None);
                }
                break;
            }
            Err(mpsc::error::TryRecvError::Empty) => {
                if let Err(error) = node.poll(Duration::from_millis(40)) {
                    log::warn!(target: "ows", "手表会话已关闭 {error}");
                    break;
                }
            }
        }
    }
    alive.store(false, Ordering::Release);
}

/// 当前 `via` 通道上仍存活的会话。
pub async fn status(via: &str) -> Option<OwsSessionInfo> {
    let via = via.to_string();
    crate::ecs::with_rt_mut(move |rt| {
        rt.device_ids().find_map(|key| {
            let device = rt.component_ref::<Device>(key)?;
            if device.kind() != DeviceKind::Oplus {
                return None;
            }
            let handle = rt.component_ref::<OwsHandle>(key)?;
            if !handle.connected() {
                return None;
            }
            let transport = rt.component_ref::<OwsTransport>(key)?;
            (transport.via == via).then(|| OwsSessionInfo {
                id: handle.id(),
                via: transport.via.clone(),
                address: device.addr().to_string(),
            })
        })
    })
    .await
}

/// 按会话编号查找仍存活的句柄。
pub async fn handle_for_id(id: u32) -> Option<OwsHandle> {
    crate::ecs::with_rt_mut(move |rt| {
        rt.device_ids().find_map(|key| {
            let handle = rt.component_ref::<OwsHandle>(key)?;
            (handle.id() == id && handle.connected()).then(|| handle.clone())
        })
    })
    .await
}

/// 按手表地址查找仍存活的句柄。
pub async fn handle_for_addr(address: &str) -> Option<OwsHandle> {
    let address = address.to_string();
    crate::ecs::with_rt_mut(move |rt| {
        let handle = rt.component_ref::<OwsHandle>(&address)?;
        handle.connected().then(|| handle.clone())
    })
    .await
}

/// 按手表地址发送一条命令。
pub async fn run_addr(address: &str, command: OwsCommand) -> Result<OwsOutput> {
    handle_for_addr(address)
        .await
        .ok_or_else(|| anyhow!("手表连接已断开，需重新连接"))?
        .run(command, None)
        .await
}

/// 按会话编号发送一条命令。
pub async fn run_id(id: u32, command: OwsCommand, file: Option<Vec<u8>>) -> Result<OwsOutput> {
    handle_for_id(id)
        .await
        .ok_or_else(|| anyhow!("手表连接已断开，需重新连接"))?
        .run(command, file)
        .await
}

async fn wait_closed(alive: &AtomicBool, address: &str) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(5);
    while alive.load(Ordering::Acquire) {
        if Instant::now() >= deadline {
            bail!("断开手表连接超时");
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    log::info!(target: "ows", "OWS device {address} disconnected");
    Ok(())
}

/// 断开会话编号对应的设备，等待后台线程释放传输资源。
pub async fn disconnect(id: u32) -> Result<()> {
    let found = crate::ecs::with_rt_mut(move |rt| {
        let key = rt.device_ids().find(|key| {
            rt.component_ref::<OwsHandle>(key)
                .is_some_and(|handle| handle.id() == id)
        })?.clone();
        let alive = Arc::clone(&rt.component_ref::<OwsHandle>(&key)?.alive);
        rt.remove_device(&key);
        Some((key, alive))
    })
    .await
    .ok_or_else(|| anyhow!("手表连接已断开，需重新连接"))?;
    wait_closed(&found.1, &found.0).await
}

/// 断开指定地址的 OWS 设备。
pub async fn disconnect_addr(address: &str) -> Result<()> {
    let address = address.to_string();
    let key = address.clone();
    let found = crate::ecs::with_rt_mut(move |rt| {
        let handle = rt.component_ref::<OwsHandle>(&key)?;
        let alive = Arc::clone(&handle.alive);
        rt.remove_device(&key);
        Some(alive)
    })
    .await
    .ok_or_else(|| anyhow!("手表连接已断开，需重新连接"))?;
    wait_closed(&found, address.as_str()).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_wire_shape_is_camel_case() {
        let command: OwsCommand = serde_json::from_value(serde_json::json!({
            "op": "syncTime",
            "zone": "Asia/Shanghai",
            "use24Hour": true
        }))
        .unwrap();
        let (action, args) = command.legacy();
        assert_eq!(action, "syncTime");
        assert_eq!(args, json!({ "zone": "Asia/Shanghai", "use24Hour": true }));
    }

    #[test]
    fn typed_commands_keep_existing_service_payloads() {
        let items = vec![json!({ "id": 1, "state": 1 })];
        let command = OwsCommand::SetCenter {
            quick: true,
            items: items.clone(),
        };
        let (action, args) = command.legacy();
        assert_eq!(action, "setCenter");
        assert_eq!(args, json!({ "quick": true, "items": items }));

        let command = OwsCommand::GlyphixLaunch { id: "app.id".into() };
        let (action, args) = command.legacy();
        assert_eq!(action, "glyphixLaunch");
        assert_eq!(args, json!({ "id": "app.id" }));
    }

    #[test]
    fn screenshot_uses_the_binary_output_path() {
        let command: OwsCommand = serde_json::from_value(json!({ "op": "screenshot" })).unwrap();
        assert!(matches!(command, OwsCommand::Screenshot));
        assert!(OwsOutput::Json(json!({})).into_bytes().is_err());
        assert!(OwsOutput::Bytes(vec![1]).into_json().is_err());
    }
}
