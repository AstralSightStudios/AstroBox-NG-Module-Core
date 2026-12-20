use std::convert::TryFrom;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use crate::{anyhow_site, bail_site};
use anyhow::{Context, Result};
use pb::xiaomi::protocol::{self, WearPacket};
use tokio::sync::oneshot;

use crate::asyncrt::{Duration, timeout, universal_block_on};
use crate::device::xiaomi::components::{
    info::InfoSystem,
    mass::{SendMassCallbackData, send_source},
    mass_source::MassSource,
    resource::ResourceSystem,
};
use crate::device::xiaomi::config::{InstallConfig, ResConfig};
use crate::device::xiaomi::packet::{self, mass::MassDataType};
use crate::device::xiaomi::system::{L2PbExt, register_xiaomi_system_ext_on_l2packet};
use crate::device::xiaomi::{XiaomiDevice, resutils};
use crate::ecs::{Component, access::with_device_component_mut};
use parking_lot::Mutex;

#[cfg(target_arch = "wasm32")]
type InstallFuture = Pin<Box<dyn Future<Output = Result<()>>>>;

#[cfg(not(target_arch = "wasm32"))]
type InstallFuture = Pin<Box<dyn Future<Output = Result<()>> + Send>>;

#[derive(Component)]
pub struct InstallSystem {
    owner_id: String,
    config: InstallConfig,
}

struct InstallWaiters {
    data_type: MassDataType,
    prepare_tx: Option<oneshot::Sender<Result<PrepareAck>>>,
    result_tx: Option<oneshot::Sender<Result<InstallResultEvent>>>,
}

/// 设备对「准备安装」的答复：状态，外加设备顺带告诉我们的分片长度（有的话）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PrepareAck {
    status: i32,
    expected_slice_length: Option<u32>,
}

impl PrepareAck {
    fn status_only(status: i32) -> Self {
        Self {
            status,
            expected_slice_length: None,
        }
    }
}

/// 表盘的「准备安装」有两种回法：只回一个 `prepare_status`，或回一个带 id 和分片长度的
/// `prepare_reply`。官方 App 两种都认（日志里的 prepareStatus1 / prepareStatus2、3），
/// 以前这里只认前一种，设备用后一种回的时候就要干等 30 秒，最后报「等不到安装准备回复」。
fn watchface_prepare_ack(payload: &protocol::watch_face::Payload) -> Option<PrepareAck> {
    match payload {
        protocol::watch_face::Payload::PrepareStatus(status) => {
            Some(PrepareAck::status_only(*status))
        }
        protocol::watch_face::Payload::PrepareReply(reply) => Some(PrepareAck {
            status: reply.prepare_status,
            expected_slice_length: reply.expected_slice_length,
        }),
        _ => None,
    }
}

enum InstallResultEvent {
    ThirdpartyApp(protocol::app_installer::Result),
    Watchface(protocol::InstallResult),
    Firmware(protocol::prepare_ota::Response),
}

impl Default for InstallSystem {
    fn default() -> Self {
        Self::new(String::new(), InstallConfig::default())
    }
}

impl InstallSystem {
    pub fn new(owner_id: String, config: InstallConfig) -> Self {
        register_xiaomi_system_ext_on_l2packet::<Self>();
        Self { owner_id, config }
    }

    pub fn send_install_request(
        &mut self,
        r#type: MassDataType,
        file_data: Vec<u8>,
        package_name: Option<&str>,
    ) -> Result<InstallFuture> {
        self.send_install_request_with_progress(
            r#type,
            file_data,
            package_name,
            Arc::new(|_| {}),
            None,
        )
    }

    pub fn send_install_request_with_progress(
        &mut self,
        r#type: MassDataType,
        file_data: Vec<u8>,
        package_name: Option<&str>,
        progress_cb: Arc<dyn Fn(SendMassCallbackData) + Send + Sync>,
        watchface_id: Option<&str>,
    ) -> Result<InstallFuture> {
        if crate::device::canopus::package::is_canopus_archive(&file_data) {
            bail_site!("native .canopus packages require Canopus CPC2 staging, never MASS installation");
        }
        let owner = self.owner_id.clone();

        let mut file_data = file_data;

        // 如果提供了新的watchface_id且是表盘类型，先修改文件中的ID（支持 .bin 与 .mwz 压缩包）
        if let (MassDataType::Watchface, Some(new_id)) = (r#type, watchface_id) {
            let res_config =
                with_device_component_mut::<XiaomiDevice, ResConfig, _>(owner.clone(), |dev| {
                    dev.config.res.clone()
                })
                .map_err(|err| anyhow_site!("failed to access resource config: {:?}", err))?;
            resutils::set_watchface_id_vec(&mut file_data, &res_config, new_id)
                .map_err(|err| anyhow_site!("failed to set watchface id: {}", err))?;
        }

        self.start_install(
            r#type,
            file_data,
            None,
            package_name,
            progress_cb,
            watchface_id,
        )
    }

    pub fn send_quick_app_source(
        &mut self,
        source: MassSource,
        progress: Arc<dyn Fn(SendMassCallbackData) + Send + Sync>,
    ) -> Result<InstallFuture> {
        self.start_install(
            MassDataType::ThirdPartyApp,
            Vec::new(),
            Some(source),
            Some("a.b.c"),
            progress,
            None,
        )
    }

    pub fn send_watchface_source(
        &mut self,
        source: MassSource,
        header: Vec<u8>,
        id: &str,
        progress: Arc<dyn Fn(SendMassCallbackData) + Send + Sync>,
    ) -> Result<InstallFuture> {
        self.start_install(
            MassDataType::Watchface,
            header,
            Some(source),
            None,
            progress,
            Some(id),
        )
    }

    fn start_install(
        &mut self,
        r#type: MassDataType,
        file_data: Vec<u8>,
        source: Option<MassSource>,
        package_name: Option<&str>,
        progress_cb: Arc<dyn Fn(SendMassCallbackData) + Send + Sync>,
        watchface_id: Option<&str>,
    ) -> Result<InstallFuture> {
        let owner = self.owner_id.clone();
        let (prepare_tx, prepare_rx) = oneshot::channel::<Result<PrepareAck>>();
        let (result_tx_opt, result_rx_opt) = match r#type {
            MassDataType::NotificationIcon => (None, None),
            MassDataType::Music => {
                return Err(anyhow_site!(
                    "music payloads are not supported by InstallSystem; use MediaSystem instead"
                ));
            }
            _ => {
                let (tx, rx) = oneshot::channel();
                (Some(tx), Some(rx))
            }
        };

        with_device_component_mut::<InstallComponent, _, _>(
            owner.clone(),
            move |comp| -> Result<()> {
                let mut waiters = comp.waiters.lock();
                if waiters.is_some() {
                    bail_site!("install request is already in progress");
                }
                *waiters = Some(InstallWaiters {
                    data_type: r#type,
                    prepare_tx: Some(prepare_tx),
                    result_tx: result_tx_opt,
                });
                Ok(())
            },
        )
        .map_err(|err| anyhow_site!("failed to access install component: {:?}", err))??;

        let req_result: Result<WearPacket> = (|| {
            Ok(match r#type {
                MassDataType::Watchface => {
                    let res_config = with_device_component_mut::<XiaomiDevice, ResConfig, _>(
                        owner.clone(),
                        |dev| dev.config.res.clone(),
                    )
                    .map_err(|err| anyhow_site!("failed to access resource config: {:?}", err))?;
                    let id = resolve_watchface_install_id(&file_data, &res_config, watchface_id)?;
                    let version_code = resutils::get_watchface_version_code(&file_data);
                    log::info!("[Install] watchface {id} package version_code={version_code:?}");
                    build_watchface_install_request(
                        &id,
                        source.as_ref().map_or(file_data.len(), |s| s.len),
                        version_code.unwrap_or(FALLBACK_WATCHFACE_VERSION_CODE),
                    )
                }
                MassDataType::Firmare => build_firmware_install_request(
                    "99.99.99".to_string(),
                    &crate::tools::calc_md5(&file_data),
                    "AstroBox Firmware Update".to_string(),
                ),
                MassDataType::NotificationIcon => {
                    let pkg =
                        package_name.context("package_name is required for notification icon")?;
                    build_notification_icon_request(pkg)
                }
                MassDataType::Music => {
                    bail_site!("music payloads are not supported by InstallSystem")
                }
                MassDataType::WatchfaceImage => {
                    bail_site!(
                        "watchface background images are not installed via InstallSystem; use device::watchface::transfer_watchface_image"
                    )
                }
                MassDataType::WatchfaceFont => {
                    bail_site!(
                        "watchface literal fonts are not installed via InstallSystem; use device::watchface::transfer_watchface_font"
                    )
                }
                MassDataType::ThirdPartyApp => {
                    let pkg =
                        package_name.context("package_name is required for third-party app")?;
                    build_thirdparty_app_install_request(
                        pkg,
                        114514,
                        source.as_ref().map_or(file_data.len(), |s| s.len),
                    )
                }
            })
        })();

        let req = match req_result {
            Ok(req) => req,
            Err(err) => {
                let owner_for_cleanup = owner.clone();
                universal_block_on(|| clear_install_waiters(owner_for_cleanup.clone()));
                return Err(err);
            }
        };

        if let Err(err) =
            with_device_component_mut::<XiaomiDevice, (), _>(owner.clone(), move |dev| {
                packet::cipher::enqueue_pb_packet(
                    dev,
                    req,
                    "InstallSystem::send_install_request_with_progress",
                );
            })
        {
            let owner_for_cleanup = owner.clone();
            universal_block_on(|| clear_install_waiters(owner_for_cleanup.clone()));
            return Err(anyhow_site!("failed to enqueue install request: {:?}", err));
        }

        let owner_for_future = owner.clone();
        let progress_cb_future = progress_cb.clone();
        let prepare_timeout = Duration::from_secs(self.config.prepare_timeout_secs);
        let result_timeout = Duration::from_secs(self.config.result_timeout_secs);

        let fut = async move {
            let result = async {
                let prepare = timeout(prepare_timeout, prepare_rx)
                    .await
                    .map_err(|_| anyhow_site!("timed out waiting for install prepare response"))?
                    .map_err(|_| anyhow_site!("prepare response channel closed unexpectedly"))??;
                let prepare_status = prepare.status;
                log::info!(
                    "[Install] prepare answered: type={} status={} expected_slice_length={:?}",
                    u8::from(r#type),
                    prepare_status,
                    prepare.expected_slice_length
                );

                let prepare_enum = protocol::PrepareStatus::try_from(prepare_status)
                    .map_err(|_| anyhow_site!("unknown prepare status: {prepare_status}"))?;

                if prepare_enum != protocol::PrepareStatus::Ready {
                    bail_site!("install prepare failed with status: {:?}", prepare_enum);
                }

                send_source(
                    owner_for_future.clone(),
                    source.unwrap_or_else(|| MassSource::bytes(file_data)),
                    r#type,
                    prepare.expected_slice_length.map(|len| len as usize),
                    move |d| (progress_cb_future)(d),
                )
                .await
                .context("failed to send MASS payload")?;

                if let Some(result_rx) = result_rx_opt {
                    let event = match timeout(result_timeout, result_rx).await {
                        Ok(Ok(Ok(event))) => event,
                        Ok(Ok(Err(err))) if matches!(r#type, MassDataType::Firmare) => {
                            log::info!(
                                "[Install] firmware payload sent; link dropped before the install result ({err:#}), the device may be rebooting"
                            );
                            return Ok(());
                        }
                        Ok(Ok(Err(err))) => return Err(err),
                        Ok(Err(_)) if matches!(r#type, MassDataType::Firmare) => {
                            log::info!(
                                "[Install] firmware payload sent; install result message missing because the device may be rebooting"
                            );
                            return Ok(());
                        }
                        Ok(Err(_)) => {
                            return Err(anyhow_site!("install result message missing"));
                        }
                        Err(_) => {
                            return Err(anyhow_site!("timed out waiting for install result"));
                        }
                    };
                    handle_install_result(r#type, event)?;
                    refresh_post_install_state(owner_for_future.clone(), r#type).await;
                }

                Ok(())
            }
            .await;

            clear_install_waiters(owner_for_future).await;
            result
        };

        Ok(Box::pin(fut))
    }
}

impl L2PbExt for InstallSystem {
    fn on_pb_packet(&mut self, payload: protocol::WearPacket) {
        let owner = self.owner_id.clone();
        let _ = with_device_component_mut::<InstallComponent, _, _>(owner, move |comp| {
            let mut waiters_guard = comp.waiters.lock();
            if let Some(waiters) = waiters_guard.as_mut() {
                match payload.payload {
                    Some(protocol::wear_packet::Payload::WatchFace(wf)) => {
                        if let MassDataType::Watchface = waiters.data_type {
                            match wf.payload {
                                Some(protocol::watch_face::Payload::InstallResult(result)) => {
                                    if let Some(tx) = waiters.result_tx.take() {
                                        let _ = tx.send(Ok(InstallResultEvent::Watchface(result)));
                                    }
                                }
                                Some(other) => {
                                    if let Some(ack) = watchface_prepare_ack(&other) {
                                        if let Some(tx) = waiters.prepare_tx.take() {
                                            let _ = tx.send(Ok(ack));
                                        }
                                    }
                                }
                                None => {}
                            }
                        }
                    }
                    Some(protocol::wear_packet::Payload::ThirdpartyApp(ta)) => {
                        if let MassDataType::ThirdPartyApp = waiters.data_type {
                            match ta.payload {
                                Some(protocol::thirdparty_app::Payload::InstallResponse(resp)) => {
                                    if let Some(tx) = waiters.prepare_tx.take() {
                                        let _ = tx.send(Ok(PrepareAck {
                                            status: resp.prepare_status,
                                            expected_slice_length: resp.expected_slice_length,
                                        }));
                                    }
                                }
                                Some(protocol::thirdparty_app::Payload::InstallResult(result)) => {
                                    if let Some(tx) = waiters.result_tx.take() {
                                        let _ = tx.send(Ok(InstallResultEvent::ThirdpartyApp(result)));
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                    Some(protocol::wear_packet::Payload::System(sys)) => {
                        if let MassDataType::Firmare = waiters.data_type {
                            if let Some(protocol::system::Payload::PrepareOtaResponse(resp)) =
                                sys.payload
                            {
                                if let Some(tx) = waiters.prepare_tx.take() {
                                    let _ = tx.send(Ok(PrepareAck {
                                        status: resp.prepare_status,
                                        expected_slice_length: resp.expected_slice_length,
                                    }));
                                } else if let Some(tx) = waiters.result_tx.take() {
                                    let _ = tx.send(Ok(InstallResultEvent::Firmware(resp)));
                                }
                            }
                        }
                    }
                    Some(protocol::wear_packet::Payload::Notification(nc)) => {
                        if let MassDataType::NotificationIcon = waiters.data_type {
                            if let Some(protocol::notification::Payload::AppIconResponse(resp)) =
                                nc.payload
                            {
                                if let Some(tx) = waiters.prepare_tx.take() {
                                    let _ = tx.send(Ok(PrepareAck {
                                        status: resp.prepare_status,
                                        expected_slice_length: resp.expected_slice_length,
                                    }));
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        });
    }
}

async fn clear_install_waiters(owner: String) {
    let _ = crate::ecs::with_rt_mut({
        let owner = owner.clone();
        move |rt| {
            let _ = rt.with_device_mut(&owner, |world, entity| {
                if let Some(comp) = world.get_mut::<InstallComponent>(entity) {
                    *comp.waiters.lock() = None;
                }
            });
        }
    })
    .await;
}

async fn refresh_quick_app_list(owner: String) {
    let _ = crate::ecs::with_rt_mut({
        move |rt| {
            let _ = rt.with_device_mut(&owner, |world, entity| {
                if let Some(mut system) = world.get_mut::<ResourceSystem>(entity) {
                    let _ = system.request_quick_app_list();
                }
            });
        }
    })
    .await;
}

async fn refresh_watchface_list(owner: String) {
    let _ = crate::ecs::with_rt_mut({
        move |rt| {
            let _ = rt.with_device_mut(&owner, |world, entity| {
                if let Some(mut system) = world.get_mut::<ResourceSystem>(entity) {
                    let _ = system.request_watchface_list();
                }
            });
        }
    })
    .await;
}

async fn refresh_storage_info(owner: String) {
    let _ = crate::ecs::with_rt_mut({
        move |rt| {
            let _ = rt.with_device_mut(&owner, |world, entity| {
                if let Some(mut system) = world.get_mut::<InfoSystem>(entity) {
                    let _ = system.request_device_storage();
                }
            });
        }
    })
    .await;
}

async fn refresh_post_install_state(owner: String, data_type: MassDataType) {
    match data_type {
        MassDataType::Watchface => {
            refresh_watchface_list(owner.clone()).await;
            refresh_storage_info(owner).await;
        }
        MassDataType::ThirdPartyApp => {
            refresh_quick_app_list(owner.clone()).await;
            refresh_storage_info(owner).await;
        }
        MassDataType::Firmare
        | MassDataType::NotificationIcon
        | MassDataType::Music
        | MassDataType::WatchfaceImage
        | MassDataType::WatchfaceFont => {}
    }
}

fn handle_install_result(r#type: MassDataType, event: InstallResultEvent) -> Result<()> {
    match (r#type, event) {
        (MassDataType::ThirdPartyApp, InstallResultEvent::ThirdpartyApp(result)) => {
            use protocol::app_installer::result::Code;
            let code = Code::try_from(result.code)
                .map_err(|_| anyhow_site!("unknown third-party install code: {}", result.code))?;
            match code {
                Code::InstallSuccess => Ok(()),
                Code::InstallFailed | Code::VerifyFailed => {
                    bail_site!("third-party app install failed: {:?}", code)
                }
            }
        }
        (MassDataType::Watchface, InstallResultEvent::Watchface(result)) => {
            use protocol::install_result::Code;
            let code = Code::try_from(result.code)
                .map_err(|_| anyhow_site!("unknown watchface install code: {}", result.code))?;
            match code {
                Code::InstallSuccess | Code::InstallUsed => Ok(()),
                Code::InstallFailed | Code::VerifyFailed => {
                    bail_site!("watchface install failed: {:?}", code)
                }
            }
        }
        (MassDataType::Firmare, InstallResultEvent::Firmware(resp)) => {
            let status = protocol::PrepareStatus::try_from(resp.prepare_status).map_err(|_| {
                anyhow_site!("unknown firmware prepare status: {}", resp.prepare_status)
            })?;
            if status != protocol::PrepareStatus::Ready {
                bail_site!("firmware install reported status: {:?}", status);
            }
            Ok(())
        }
        (MassDataType::Music, _) => {
            bail_site!("music payloads are not supported by InstallSystem")
        }
        (unexpected_type, unexpected_event) => {
            bail_site!(
                "mismatched install result (type={} event={})",
                u8::from(unexpected_type),
                match unexpected_event {
                    InstallResultEvent::ThirdpartyApp(_) => "thirdparty",
                    InstallResultEvent::Watchface(_) => "watchface",
                    InstallResultEvent::Firmware(_) => "firmware",
                }
            )
        }
    }
}

#[derive(Component, serde::Serialize)]
pub struct InstallComponent {
    #[serde(skip_serializing)]
    waiters: Mutex<Option<InstallWaiters>>,
}

impl InstallComponent {
    pub fn new() -> Self {
        Self {
            waiters: Mutex::new(None),
        }
    }

    /// 链路中止时让正在等 Prepare/安装结果的请求立刻带着真实原因失败，而不是干等到超时。
    pub fn fail_waiters(&self, err: &anyhow::Error) {
        if let Some(waiters) = self.waiters.lock().as_mut() {
            let msg = format!("{err:#}");
            if let Some(tx) = waiters.prepare_tx.take() {
                let _ = tx.send(Err(anyhow::anyhow!("{msg}")));
            }
            if let Some(tx) = waiters.result_tx.take() {
                let _ = tx.send(Err(anyhow::anyhow!("{msg}")));
            }
        }
    }
}

fn resolve_watchface_install_id(
    data: &[u8],
    config: &ResConfig,
    explicit_id: Option<&str>,
) -> Result<String> {
    match explicit_id {
        Some(id) => Ok(id.to_owned()),
        None => resutils::get_watchface_id(data, config).context("invalid watchface id"),
    }
}

/// 读不出表盘包版本时报给手环的版本号：1.0.0（官方表盘工具的默认版本）。
const FALLBACK_WATCHFACE_VERSION_CODE: u32 = 0x01_00_00;

/// `version_code` 必须是表盘包自己的版本（见 [`resutils::get_watchface_version_code`]）：
/// 手环只拿它和已装同 ID 表盘的版本比大小，严格更大才允许原地覆盖。以前这里写死 1.0.0，
/// 而绝大多数表盘装上后在手环上记的也是 1.0.0 及以上，于是任何同 ID 的更新都被判成
/// DOWNGRADE，只能先卸载再装。
pub fn build_watchface_install_request(
    id: &str,
    package_size: usize,
    version_code: u32,
) -> protocol::WearPacket {
    let prepare_info = protocol::PrepareInfo {
        id: id.to_string(),
        size: package_size as u32,
        version_code: Some(u64::from(version_code)),
        support_compress_mode: None,
        verification: None,
    };

    let pkt_payload = protocol::WatchFace {
        payload: Some(protocol::watch_face::Payload::PrepareInfo(prepare_info)),
    };

    protocol::WearPacket {
        r#type: protocol::wear_packet::Type::WatchFace as i32,
        id: protocol::watch_face::WatchFaceId::PrepareInstallWatchFace as u32,
        payload: Some(protocol::wear_packet::Payload::WatchFace(pkt_payload)),
    }
}

pub fn build_thirdparty_app_install_request(
    package_name: &str,
    version_code: u32,
    package_size: usize,
) -> protocol::WearPacket {
    let install_req = protocol::app_installer::Request {
        package_name: package_name.to_string(),
        version_code,
        package_size: package_size as u32,
    };

    let pkt_payload = protocol::ThirdpartyApp {
        payload: Some(protocol::thirdparty_app::Payload::InstallRequest(
            install_req,
        )),
    };

    protocol::WearPacket {
        r#type: protocol::wear_packet::Type::ThirdpartyApp as i32,
        id: protocol::thirdparty_app::ThirdpartyAppId::PrepareInstallApp as u32,
        payload: Some(protocol::wear_packet::Payload::ThirdpartyApp(pkt_payload)),
    }
}

pub fn build_firmware_install_request(
    firmware_version: String,
    file_md5: &Vec<u8>,
    change_log: String,
) -> protocol::WearPacket {
    let install_req = protocol::prepare_ota::Request {
        force: true,
        r#type: protocol::prepare_ota::Type::All as i32,
        firmware_version,
        file_md5: crate::tools::to_hex_string(file_md5),
        change_log,
        file_url: "".to_owned(),
        file_size: None,
    };

    let pkt_payload = protocol::System {
        payload: Some(protocol::system::Payload::PrepareOtaRequest(install_req)),
    };

    protocol::WearPacket {
        r#type: protocol::wear_packet::Type::System as i32,
        id: protocol::system::SystemId::PrepareOta as u32,
        payload: Some(protocol::wear_packet::Payload::System(pkt_payload)),
    }
}

pub fn build_notification_icon_request(package_name: &str) -> protocol::WearPacket {
    let nc_req = protocol::prepare_app_icon::Request {
        package_name: package_name.to_string(),
        support_compress_mode: None,
    };

    let pkt_payload = protocol::Notification {
        payload: Some(protocol::notification::Payload::AppIconRequest(nc_req)),
    };

    protocol::WearPacket {
        r#type: protocol::wear_packet::Type::Notification as i32,
        id: protocol::notification::NotificationId::PrepareAppIcon as u32,
        payload: Some(protocol::wear_packet::Payload::Notification(pkt_payload)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_watchface_install_id_is_used_verbatim() {
        let config = ResConfig {
            watchface_id_offset: 10,
            watchface_id_field_len: 24,
        };
        let id = "任意/id 🔥";

        assert_eq!(
            resolve_watchface_install_id(&[], &config, Some(id)).unwrap(),
            id
        );
    }

    #[test]
    fn watchface_prepare_status_and_prepare_reply_both_answer_the_prepare() {
        let ready = protocol::PrepareStatus::Ready as i32;
        assert_eq!(
            watchface_prepare_ack(&protocol::watch_face::Payload::PrepareStatus(ready)),
            Some(PrepareAck::status_only(ready))
        );

        let reply = protocol::watch_face::Payload::PrepareReply(protocol::PrepareReply {
            id: "167210065".to_string(),
            prepare_status: ready,
            select_compress_mode: None,
            expected_slice_length: Some(4096),
        });
        assert_eq!(
            watchface_prepare_ack(&reply),
            Some(PrepareAck {
                status: ready,
                expected_slice_length: Some(4096),
            })
        );

        let busy = protocol::PrepareStatus::Busy as i32;
        let busy_reply = protocol::watch_face::Payload::PrepareReply(protocol::PrepareReply {
            id: "167210065".to_string(),
            prepare_status: busy,
            select_compress_mode: None,
            expected_slice_length: None,
        });
        assert_eq!(
            watchface_prepare_ack(&busy_reply),
            Some(PrepareAck::status_only(busy))
        );

        // 别的表盘消息不能被当成准备回复（比如安装结果、列表）。
        assert_eq!(
            watchface_prepare_ack(&protocol::watch_face::Payload::Success(true)),
            None
        );
    }

    #[test]
    fn watchface_install_request_reports_the_package_version() {
        // 1.2.3 的表盘包：手环拿这个值和已装同 ID 表盘的版本比，必须原样带上，不能写死。
        let pkt = build_watchface_install_request("abcdefghijkl", 4096, 0x01_02_03);
        let Some(protocol::wear_packet::Payload::WatchFace(protocol::WatchFace {
            payload: Some(protocol::watch_face::Payload::PrepareInfo(info)),
        })) = pkt.payload
        else {
            panic!("install request is not a watch face PrepareInfo");
        };
        assert_eq!(info.id, "abcdefghijkl");
        assert_eq!(info.size, 4096);
        assert_eq!(info.version_code, Some(0x01_02_03));
    }

    #[test]
    fn watchface_prepare_reply_survives_the_wire_roundtrip() {
        // 设备发来的是编码后的 WearPacket：编码、解码一遍后仍要认得出是准备回复。
        use prost::Message;
        let ready = protocol::PrepareStatus::Ready as i32;
        let pkt = protocol::WearPacket {
            r#type: protocol::wear_packet::Type::WatchFace as i32,
            id: protocol::watch_face::WatchFaceId::PrepareInstallWatchFace as u32,
            payload: Some(protocol::wear_packet::Payload::WatchFace(protocol::WatchFace {
                payload: Some(protocol::watch_face::Payload::PrepareReply(
                    protocol::PrepareReply {
                        id: "abc".to_string(),
                        prepare_status: ready,
                        select_compress_mode: None,
                        expected_slice_length: Some(2048),
                    },
                )),
            })),
        };
        let decoded = protocol::WearPacket::decode(pkt.encode_to_vec().as_slice()).unwrap();
        let Some(protocol::wear_packet::Payload::WatchFace(wf)) = decoded.payload else {
            panic!("decoded packet lost its watch face payload");
        };
        let ack = wf.payload.as_ref().and_then(watchface_prepare_ack);
        assert_eq!(
            ack,
            Some(PrepareAck {
                status: ready,
                expected_slice_length: Some(2048),
            })
        );
    }
}
