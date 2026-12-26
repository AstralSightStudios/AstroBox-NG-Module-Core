use crate::{
    anyhow_site, bail_site,
    device::{
        Device, DeviceKind, vivo::components::sync::SyncSystem as VivoSyncSystem,
        xiaomi::components::sync::SyncSystem as XiaomiSyncSystem,
    },
    models::sync::TimeSyncProps,
    ows::{OwsCommand, service as ows},
};

pub async fn sync_time(addr: String, props: TimeSyncProps) -> anyhow::Result<()> {
    match device_kind(&addr).await? {
        DeviceKind::Xiaomi => {
            with_xiaomi_sync_system(addr, move |sys| {
                sys.sync_time(props);
                Ok(())
            })
            .await
        }
        DeviceKind::Vivo => with_vivo_sync_system(addr, move |sys| sys.sync_time(props)).await,
        DeviceKind::Oplus => {
            let use24_hour = !props.is_12_hour_format;
            let zone = props.timezone.id;
            ows::run_addr(
                &addr,
                OwsCommand::SyncTime { zone, use24_hour },
            )
            .await?
            .into_json()?;
            Ok(())
        }
    }
}

pub async fn set_language(addr: String, locale: String) -> anyhow::Result<()> {
    match device_kind(&addr).await? {
        DeviceKind::Xiaomi => {
            with_xiaomi_sync_system(addr, move |sys| {
                sys.set_language(locale);
                Ok(())
            })
            .await
        }
        DeviceKind::Vivo => with_vivo_sync_system(addr, move |sys| sys.set_language(locale)).await,
        DeviceKind::Oplus => bail_site!("OWS 暂不支持语言同步"),
    }
}

async fn device_kind(addr: &str) -> anyhow::Result<DeviceKind> {
    let addr_owned = addr.to_string();
    crate::ecs::with_rt_mut(move |rt| {
        rt.component_ref::<Device>(&addr_owned)
            .map(|device| device.kind())
            .ok_or_else(|| anyhow_site!("Device not found"))
    })
    .await
}

async fn with_xiaomi_sync_system<F, R>(addr: String, f: F) -> anyhow::Result<R>
where
    F: FnOnce(&mut XiaomiSyncSystem) -> anyhow::Result<R> + Send + 'static,
    R: Send + 'static,
{
    crate::ecs::with_rt_mut(move |rt| {
        rt.with_device_mut(&addr, |world, entity| {
            let mut system = world
                .get_mut::<XiaomiSyncSystem>(entity)
                .ok_or_else(|| anyhow_site!("Xiaomi sync system not found"))?;
            f(&mut system)
        })
        .ok_or_else(|| anyhow_site!("Device not found"))?
    })
    .await
}

async fn with_vivo_sync_system<F, R>(addr: String, f: F) -> anyhow::Result<R>
where
    F: FnOnce(&mut VivoSyncSystem) -> anyhow::Result<R> + Send + 'static,
    R: Send + 'static,
{
    crate::ecs::with_rt_mut(move |rt| {
        rt.with_device_mut(&addr, |world, entity| {
            let mut system = world
                .get_mut::<VivoSyncSystem>(entity)
                .ok_or_else(|| anyhow_site!("Vivo sync system not found"))?;
            f(&mut system)
        })
        .ok_or_else(|| anyhow_site!("Device not found"))?
    })
    .await
}
