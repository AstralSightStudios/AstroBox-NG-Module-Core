use crate::crypto::aesccm::aes128_ccm_encrypt;
use crate::device::xiaomi::XiaomiDevice;
use crate::device::xiaomi::packet::v2::layer2::L2Packet;
use crate::device::xiaomi::system::{L2PbExt, register_xiaomi_system_ext_on_l2packet};
use crate::device::xiaomi::r#type::ConnectType;
use crate::ecs::Component;
use crate::ecs::access::with_device_component_mut;
use crate::{anyhow_site, bail_site};
use anyhow::Context;
use hmac::{Hmac, KeyInit, Mac};
use parking_lot::Mutex;
use pb::xiaomi::protocol::WearPacket;
use prost::Message;
use sha2::Sha256;
use tokio::sync::oneshot;
#[cfg(test)]
use std::time::Duration;

/// 认证途中 L1 会话被重置（设备主动重开会话、重传超限、发送失败）的话，在途的认证包会被
/// SAR 整批丢掉，设备再也不会回。最多重发几次第一步，再不行就让认证直接失败。
const MAX_AUTH_RESTARTS: u8 = 2;

/// 前端按这段文字识别「AuthKey 不对」（web `isAuthHmacMismatchError`），别改。
const AUTH_HMAC_MISMATCH: &str = "Auth HMAC mismatch";

#[derive(Component)]
pub struct AuthSystem {
    owner_id: String,
    auth_wait: Mutex<Option<oneshot::Sender<anyhow::Result<()>>>>,
    /// 本次认证已经因为会话重置重发过几次第一步
    restarts: u8,
    /// 重发第一步后，设备对上一轮 nonce 的迟到回包还可能到达，按新 nonce 校验必然对不上。
    /// 每重发一次放过一个这样的回包，不能把它当成 AuthKey 错误。
    stale_replies_allowed: u8,
}

impl Default for AuthSystem {
    fn default() -> Self {
        Self::new(String::new())
    }
}

impl AuthSystem {
    pub fn new(owner_id: String) -> Self {
        register_xiaomi_system_ext_on_l2packet::<Self>();
        Self {
            owner_id,
            auth_wait: Mutex::new(None),
            restarts: 0,
            stale_replies_allowed: 0,
        }
    }

    pub fn prepare_auth(&mut self) -> anyhow::Result<oneshot::Receiver<anyhow::Result<()>>> {
        if self.auth_wait.lock().is_some() {
            bail_site!("auth flow already in progress");
        }

        let (tx, rx) = oneshot::channel::<anyhow::Result<()>>();
        *self.auth_wait.lock() = Some(tx);
        self.restarts = 0;
        self.stale_replies_allowed = 0;

        if let Err(err) = self.send_step_1() {
            self.auth_wait.lock().take();
            return Err(err);
        }

        Ok(rx)
    }

    /// L1 会话被重置、在途数据全部作废时由 [`crate::device::xiaomi::fail_all_device_slots`] 调用。
    /// 正在认证就换个新 nonce 从第一步重来（设备那边会话也清空了，旧的半截认证不会再有回包）；
    /// 重来次数用完、或者重发本身失败，就把这次的错误交给认证等待方。
    pub fn on_link_reset(&mut self, err: &anyhow::Error) {
        let waiting = self
            .auth_wait
            .lock()
            .as_ref()
            .is_some_and(|waiter| !waiter.is_closed());
        if !waiting {
            return;
        }
        if self.restarts < MAX_AUTH_RESTARTS {
            self.restarts += 1;
            log::warn!(
                "[XiaomiDevice.Auth] L1 session reset during authentication ({err:#}); restarting authentication ({}/{})",
                self.restarts,
                MAX_AUTH_RESTARTS
            );
            match self.send_step_1() {
                Ok(()) => {
                    self.stale_replies_allowed = self.stale_replies_allowed.saturating_add(1);
                    return;
                }
                Err(send_err) => {
                    log::warn!("[XiaomiDevice.Auth] failed to restart authentication: {send_err:?}");
                }
            }
        }
        if let Some(waiter) = self.auth_wait.lock().take() {
            let _ = waiter.send(Err(anyhow_site!(
                "Authentication interrupted by an L1 session reset: {err:#}"
            )));
        }
    }

    /// 生成新的手机 nonce、清掉上一轮的会话密钥，发出认证第一步（AuthAppVerify）。
    fn send_step_1(&self) -> anyhow::Result<()> {
        let nonce = crate::tools::generate_random_bytes(16);

        let nonce_clone = nonce.clone();
        with_device_component_mut::<AuthComponent, _, _>(self.owner_id.clone(), move |comp| {
            comp.is_authed = false;
            comp.enc_key.clear();
            comp.dec_key.clear();
            comp.enc_nonce.clear();
            comp.dec_nonce.clear();
            comp.random_bytes = nonce_clone;
        })
        .map_err(|err| anyhow_site!("failed to update auth component nonce: {err:?}"))?;

        let app_device_id = with_device_component_mut::<AuthComponent, _, _>(
            self.owner_id.clone(), |comp| comp.app_device_id.clone(),
        ).map_err(|err| anyhow_site!("failed to read app device ID: {err:?}"))?;
        with_device_component_mut::<XiaomiDevice, _, _>(self.owner_id.clone(), move |dev| {
            let mut packet = build_auth_step_1(&nonce);
            if let Some(pb::xiaomi::protocol::wear_packet::Payload::Account(account)) = &mut packet.payload {
                if let Some(pb::xiaomi::protocol::account::Payload::AuthAppVerify(verify)) = &mut account.payload {
                    verify.app_device_id = app_device_id;
                }
            }
            dev.sar.lock().enqueue(L2Packet::pb_write(packet).to_bytes());
        })
        .map_err(|err| anyhow_site!("failed to send auth step 1 packet: {err:?}"))?;

        Ok(())
    }

    pub async fn start_auth(&mut self) -> anyhow::Result<()> {
        let rx = self.prepare_auth()?;
        let result = rx.await.context("Auth await response not received")?;
        result
    }

    /// 我们没在认证，设备却回了认证报文：同一条链路上有别的 App 刚认证过，设备的会话密钥
    /// 已经换成它的。还没认证完的连接交给认证流程自己报错，这里只管已经连上的。
    fn on_unsolicited_auth_reply(&self) {
        let authed = with_device_component_mut::<AuthComponent, _, _>(
            self.owner_id.clone(),
            |comp| comp.is_authed,
        )
        .unwrap_or(false);
        if !authed {
            return;
        }
        let _ = with_device_component_mut::<XiaomiDevice, _, _>(self.owner_id.clone(), |dev| {
            dev.sar
                .lock()
                .report_shared_link("an authentication reply to a login we never started");
        });
    }
}

fn is_device_auth_reply(packet: &WearPacket) -> bool {
    matches!(
        &packet.payload,
        Some(pb::xiaomi::protocol::wear_packet::Payload::Account(pb::xiaomi::protocol::Account {
            payload: Some(
                pb::xiaomi::protocol::account::Payload::AuthDeviceVerify(_)
                    | pb::xiaomi::protocol::account::Payload::AuthDeviceConfirm(_)
            ),
            ..
        }))
    )
}

impl L2PbExt for AuthSystem {
    fn on_pb_packet(&mut self, payload: WearPacket) {
        if !self.auth_wait.lock().as_ref().is_some_and(|waiter| !waiter.is_closed()) {
            if is_device_auth_reply(&payload) {
                self.on_unsolicited_auth_reply();
            }
            return;
        }
        let packet_id = payload.id;
        #[cfg(not(target_os = "espidf"))]
        log::trace!("on_pb_packet: {}", serde_json::to_string(&payload).unwrap());
        if let Some(pkt) = payload.payload {
            match pkt {
                pb::xiaomi::protocol::wear_packet::Payload::Account(acc) => {
                    if let Some(acc_payload) = acc.payload {
                        match acc_payload {
                            pb::xiaomi::protocol::account::Payload::AuthDeviceVerify(
                                verify_pkt,
                            ) => match build_auth_step_2(&self.owner_id, &verify_pkt) {
                                Ok(verify_ret) => {
                                    if let Err(err) = with_device_component_mut::<XiaomiDevice, _, _>(
                                        self.owner_id.clone(),
                                        move |dev| {
                                            dev.sar
                                                .lock()
                                                .enqueue(L2Packet::pb_write(verify_ret).to_bytes());
                                        },
                                    ) {
                                        let anyhow_err = anyhow_site!(
                                            "failed to enqueue auth confirm packet: {err:?}"
                                        );
                                        log::error!("{anyhow_err:?}");
                                        if let Some(waiter) = self.auth_wait.lock().take() {
                                            let _ = waiter.send(Err(anyhow_err));
                                        }
                                    }
                                }
                                Err(err)
                                    if self.stale_replies_allowed > 0
                                        && format!("{err:#}").contains(AUTH_HMAC_MISMATCH) =>
                                {
                                    self.stale_replies_allowed -= 1;
                                    log::warn!(
                                        "Ignoring a device verify that does not match the current nonce; it most likely answers the step 1 sent before the session reset"
                                    );
                                }
                                Err(err) => {
                                    log::warn!("Auth device verify failed: {err:?}");
                                    if let Some(waiter) = self.auth_wait.lock().take() {
                                        let _ = waiter.send(Err(err));
                                    }
                                }
                            },
                            pb::xiaomi::protocol::account::Payload::AuthDeviceConfirm(confirm) => {
                                let result = with_device_component_mut::<AuthComponent, _, _>(
                                    self.owner_id.clone(),
                                    move |comp| comp.confirm(confirm.confirm_result),
                                )
                                .map_err(|err| anyhow_site!("failed to finish auth: {err:?}"))
                                .and_then(|result| result);
                                if let Some(waiter) = self.auth_wait.lock().take() {
                                    let _ = waiter.send(result);
                                }
                            }
                            pb::xiaomi::protocol::account::Payload::ErrorCode(code)
                                if packet_id == pb::xiaomi::protocol::account::AccountId::AuthVerify as u32
                                    || packet_id == pb::xiaomi::protocol::account::AccountId::AuthConfirm as u32 =>
                            {
                                if let Some(waiter) = self.auth_wait.lock().take() {
                                    let _ = waiter.send(Err(anyhow_site!(
                                        "Device rejected authentication: account error {code}"
                                    )));
                                }
                            }
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

#[derive(Component, serde::Serialize)]
pub struct AuthComponent {
    pub authkey: String,
    pub app_device_id: Option<String>,
    pub is_authed: bool,
    pub random_bytes: Vec<u8>,
    pub enc_key: Vec<u8>,
    pub dec_key: Vec<u8>,
    pub enc_nonce: Vec<u8>,
    pub dec_nonce: Vec<u8>,
}

impl AuthComponent {
    fn confirm(&mut self, accepted: bool) -> anyhow::Result<()> {
        self.is_authed = false;
        if !accepted {
            bail_site!("Device rejected authentication confirmation");
        }
        if self.enc_key.len() != 16 || self.dec_key.len() != 16
            || self.enc_nonce.len() != 4 || self.dec_nonce.len() != 4
        {
            bail_site!("Authentication confirmation arrived before device verification");
        }
        self.is_authed = true;
        Ok(())
    }

    pub fn new(authkey: String) -> Self {
        Self {
            authkey,
            app_device_id: None,
            is_authed: false,
            random_bytes: vec![],
            enc_key: vec![],
            dec_key: vec![],
            enc_nonce: vec![],
            dec_nonce: vec![],
        }
    }
}

fn build_auth_step_1(nonce: &[u8]) -> pb::xiaomi::protocol::WearPacket {
    let account_payload = pb::xiaomi::protocol::auth::AppVerify {
        app_random: nonce.to_vec(),
        app_device_id: None,
        check_dynamic_code: None,
    };

    let pkt_payload = pb::xiaomi::protocol::Account {
        payload: Some(pb::xiaomi::protocol::account::Payload::AuthAppVerify(
            account_payload,
        )),
    };

    let pkt = pb::xiaomi::protocol::WearPacket {
        r#type: pb::xiaomi::protocol::wear_packet::Type::Account as i32,
        id: pb::xiaomi::protocol::account::AccountId::AuthVerify as u32,
        payload: Some(pb::xiaomi::protocol::wear_packet::Payload::Account(
            pkt_payload,
        )),
    };

    pkt
}

fn build_auth_step_2(
    owner_id: &str,
    device_verify: &pb::xiaomi::protocol::auth::DeviceVerify,
) -> anyhow::Result<pb::xiaomi::protocol::WearPacket> {
    let w_random = device_verify.device_random.clone();
    let w_sign = device_verify.device_sign.clone();

    if w_random.len() != 16 || w_sign.len() != 32 {
        return Err(anyhow_site!("nonce/hmac length mismatch"));
    }

    let authkey =
        with_device_component_mut::<AuthComponent, String, _>(owner_id.to_string(), |comp| {
            comp.authkey.clone()
        })
        .map_err(|err| anyhow_site!("failed to read auth key: {err:?}"))?;

    let (force_android, connect_type) =
        with_device_component_mut::<XiaomiDevice, (bool, crate::device::xiaomi::ConnectType), _>(
            owner_id.to_string(),
            |dev| (dev.force_android, dev.connect_type),
        )
        .map_err(|err| anyhow_site!("failed to read device connection type: {err:?}"))?;

    let p_random_vec =
        with_device_component_mut::<AuthComponent, Vec<u8>, _>(owner_id.to_string(), |comp| {
            comp.random_bytes.clone()
        })
        .map_err(|err| anyhow_site!("failed to read random bytes: {err:?}"))?;
    if p_random_vec.len() != 16 {
        return Err(anyhow_site!("phone nonce length mismatch"));
    }

    let block64 = kdf_miwear(
        &string_to_u8_16(&authkey).ok_or_else(|| anyhow_site!("invalid authkey hex len"))?,
        (&p_random_vec[..]).try_into().unwrap(), // &[u8;16]
        (&w_random[..]).try_into().unwrap(),     // &[u8;16]
    );

    let dec_key: Vec<u8> = block64[0..16].to_vec();
    let enc_key: Vec<u8> = block64[16..32].to_vec();
    let dec_nonce: Vec<u8> = block64[32..36].to_vec();
    let enc_nonce: Vec<u8> = block64[36..40].to_vec();

    use hmac::Mac as _;
    let mut mac = Hmac::<Sha256>::new_from_slice(&dec_key).unwrap();
    mac.update(&w_random);
    mac.update(&p_random_vec);
    let expect = mac.finalize().into_bytes();
    if w_sign.as_slice() != &expect[..] {
        return Err(anyhow_site!("{AUTH_HMAC_MISMATCH}, This usually means your AuthKey is wrong."));
    }

    // encryptedSigns (HMAC) ---
    let mut mac2 = Hmac::<Sha256>::new_from_slice(&enc_key).unwrap();
    mac2.update(&p_random_vec);
    mac2.update(&w_random);
    let encrypted_signs = mac2.finalize().into_bytes().to_vec(); // 32 B

    // 设备类型
    let mut device_type = pb::xiaomi::protocol::companion_device::DeviceType::Android as i32;
    if connect_type == ConnectType::BLE && !force_android {
        device_type = pb::xiaomi::protocol::companion_device::DeviceType::Ios as i32;
    }

    let proto_companion_device = pb::xiaomi::protocol::CompanionDevice {
        device_type,
        system_version: None,
        device_name: "AstroBox".to_string(),
        app_capability: Some(0xffff_ffff),
        region: None,
        server_prefix: None,
    };

    let companion_device = proto_companion_device.encode_to_vec();

    // 构造 12B nonce：4B enc_nonce + 8B counter(全0)
    let mut pkt_nonce = Vec::with_capacity(12);
    pkt_nonce.extend_from_slice(&enc_nonce);
    pkt_nonce.extend_from_slice(&0u32.to_le_bytes()); // counterHi
    pkt_nonce.extend_from_slice(&0u32.to_le_bytes()); // counterLo

    let enc_key_arr: &[u8; 16] = (&enc_key[..]).try_into().unwrap();
    let nonce_arr: &[u8; 12] = (&pkt_nonce[..]).try_into().unwrap();

    let encrypted_device_info = aes128_ccm_encrypt(enc_key_arr, nonce_arr, &[], &companion_device);

    let account_payload = pb::xiaomi::protocol::auth::AppConfirm {
        app_sign: encrypted_signs,
        encrypt_companion_device: encrypted_device_info,
    };

    let pkt_payload = pb::xiaomi::protocol::Account {
        payload: Some(pb::xiaomi::protocol::account::Payload::AuthAppConfirm(
            account_payload,
        )),
    };

    let pkt = pb::xiaomi::protocol::WearPacket {
        r#type: pb::xiaomi::protocol::wear_packet::Type::Account as i32,
        id: pb::xiaomi::protocol::account::AccountId::AuthConfirm as u32,
        payload: Some(pb::xiaomi::protocol::wear_packet::Payload::Account(
            pkt_payload,
        )),
    };

    let enc_key_to_set = enc_key;
    let dec_key_to_set = dec_key;
    let enc_nonce_to_set = enc_nonce;
    let dec_nonce_to_set = dec_nonce;

    with_device_component_mut::<AuthComponent, (), _>(owner_id.to_string(), move |comp| {
        comp.enc_key = enc_key_to_set;
        comp.dec_key = dec_key_to_set;
        comp.enc_nonce = enc_nonce_to_set;
        comp.dec_nonce = dec_nonce_to_set;
    })
    .map_err(|err| anyhow_site!("failed to update auth keys: {err:?}"))?;

    Ok(pkt)
}

fn string_to_u8_16(s: &String) -> Option<[u8; 16]> {
    if s.len() != 32 {
        return None;
    }

    let mut result = [0u8; 16];
    for i in 0..16 {
        let byte_str = &s[i * 2..i * 2 + 2];
        match u8::from_str_radix(byte_str, 16) {
            Ok(val) => result[i] = val,
            Err(_) => return None,
        }
    }
    Some(result)
}

fn kdf_miwear(secret_key: &[u8; 16], phone_nonce: &[u8; 16], watch_nonce: &[u8; 16]) -> [u8; 64] {
    type HmacSha256 = Hmac<Sha256>;

    // 1) hmac_key = HMAC(init_key, secret_key)
    let mut init_key = [0u8; 32];
    init_key[..16].copy_from_slice(phone_nonce);
    init_key[16..].copy_from_slice(watch_nonce);

    let mut mac = HmacSha256::new_from_slice(&init_key).expect("HMAC key length fixed");
    mac.update(secret_key);
    let hmac_key = mac.finalize().into_bytes(); // 32 B

    // 2) expand to 64 B
    let mut okm = [0u8; 64];
    let tag = b"miwear-auth";
    let mut offset = 0;
    let mut prev: Vec<u8> = Vec::new();
    for counter in 1u8..=3 {
        // 3*32 >= 64
        let mut mac = HmacSha256::new_from_slice(&hmac_key).unwrap();
        mac.update(&prev);
        mac.update(tag);
        mac.update(&[counter]);
        prev = mac.finalize().into_bytes().to_vec();
        let end = (offset + 32).min(64);
        okm[offset..end].copy_from_slice(&prev[..end - offset]);
        offset = end;
    }
    okm
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ensure_test_ecs() {
        static INIT: std::sync::Once = std::sync::Once::new();
        INIT.call_once(|| crate::ecs::init_runtime_default());
    }

    async fn spawn_auth_device(addr: &'static str) {
        let handle = tokio::runtime::Handle::current();
        crate::ecs::with_rt_mut(move |rt| {
            let dev = XiaomiDevice::new(
                handle,
                "test".into(),
                addr.into(),
                String::new(),
                2,
                ConnectType::SPP,
                false,
                crate::device::xiaomi::config::XiaomiDeviceConfig::default(),
                |_frames| async { Ok::<(), crate::device::xiaomi::SendError>(()) },
            );
            rt.spawn_device(
                addr.into(),
                (
                    dev,
                    AuthComponent::new("00112233445566778899aabbccddeeff".into()),
                    AuthSystem::new(addr.into()),
                ),
            );
        })
        .await;
    }

    async fn current_nonce(addr: &'static str) -> Vec<u8> {
        crate::ecs::with_rt_mut(move |rt| {
            rt.component_ref::<AuthComponent>(addr)
                .map(|comp| comp.random_bytes.clone())
                .unwrap()
        })
        .await
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn session_reset_during_auth_restarts_with_a_fresh_nonce_then_gives_up() {
        ensure_test_ecs();
        let addr = "auth-link-reset-test";
        spawn_auth_device(addr).await;

        let mut rx = crate::ecs::with_rt_mut(move |rt| {
            rt.with_device_mut(addr, |world, entity| {
                world.get_mut::<AuthSystem>(entity).unwrap().prepare_auth()
            })
            .unwrap()
        })
        .await
        .unwrap();

        let mut nonce = current_nonce(addr).await;
        for _ in 0..MAX_AUTH_RESTARTS {
            crate::device::xiaomi::fail_all_device_slots(addr, anyhow::anyhow!("session reset")).await;
            let next = current_nonce(addr).await;
            assert_ne!(next, nonce, "each restart sends step 1 again with a new nonce");
            nonce = next;
            assert!(
                tokio::time::timeout(Duration::from_millis(50), &mut rx).await.is_err(),
                "the waiter keeps waiting while restarts remain"
            );
        }

        crate::device::xiaomi::fail_all_device_slots(addr, anyhow::anyhow!("session reset")).await;
        let result = tokio::time::timeout(Duration::from_secs(1), rx)
            .await
            .expect("the waiter is failed once restarts run out")
            .expect("the sender is not dropped");
        let err = result.expect_err("authentication fails");
        assert!(format!("{err:#}").contains("L1 session reset"));

        crate::ecs::with_rt_mut(move |rt| rt.remove_device(addr)).await;
    }

    #[test]
    fn auth_failure_text_still_matches_the_frontend_check() {
        // web `isAuthHmacMismatchError` 用 /auth[\s_-]*hmac[\s_-]*mismatch/i 识别
        assert!(AUTH_HMAC_MISMATCH.eq_ignore_ascii_case("auth hmac mismatch"));
    }

    fn verified_auth() -> AuthComponent {
        let mut auth = AuthComponent::new(String::new());
        auth.enc_key = vec![1; 16];
        auth.dec_key = vec![2; 16];
        auth.enc_nonce = vec![3; 4];
        auth.dec_nonce = vec![4; 4];
        auth
    }

    #[test]
    fn rejected_confirmation_does_not_mark_connected() {
        let mut auth = verified_auth();
        assert!(auth.confirm(false).is_err());
        assert!(!auth.is_authed);
    }

    #[test]
    fn confirmation_requires_verified_session_keys() {
        let mut auth = AuthComponent::new(String::new());
        assert!(auth.confirm(true).is_err());
        assert!(!auth.is_authed);
    }

    #[test]
    fn only_device_auth_replies_count_as_someone_elses_login() {
        let account = |payload| WearPacket {
            r#type: pb::xiaomi::protocol::wear_packet::Type::Account as i32,
            id: pb::xiaomi::protocol::account::AccountId::AuthVerify as u32,
            payload: Some(pb::xiaomi::protocol::wear_packet::Payload::Account(
                pb::xiaomi::protocol::Account { payload: Some(payload) },
            )),
        };
        use pb::xiaomi::protocol::account::Payload;
        assert!(is_device_auth_reply(&account(Payload::AuthDeviceVerify(Default::default()))));
        assert!(is_device_auth_reply(&account(Payload::AuthDeviceConfirm(Default::default()))));
        // 我们自己发出去的认证报文、以及认证错误码都不算
        assert!(!is_device_auth_reply(&build_auth_step_1(&[0; 16])));
        assert!(!is_device_auth_reply(&account(Payload::ErrorCode(1))));
    }

    #[test]
    fn accepted_confirmation_only_authenticates_its_device() {
        let mut first = verified_auth();
        let mut second = verified_auth();
        first.confirm(true).unwrap();
        assert!(second.confirm(false).is_err());
        assert!(first.is_authed);
        assert!(!second.is_authed);
    }
}
