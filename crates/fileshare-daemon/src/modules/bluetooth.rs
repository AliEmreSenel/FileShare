use crate::{
    config::DaemonConfigHandler,
    module::{Module, Setup},
};
use async_trait::async_trait;
use fileshare_bluetooth::{
    ble::BleDiscovery,
    opp::{self, Settings, Switch},
};
use fileshare_core::Result;
use fileshare_ipc::{
    module::{Capability, Kind, Manifest},
    ConfigHandler,
};

/// File transfer with any device over Object Push, and finding and reaching
/// FileShare devices over Bluetooth LE (crate `fileshare-bluetooth`). Both
/// follow the configuration while running (`bluetooth.receive`,
/// `discovery.bluetooth`), so the switches need no restart.
pub struct Bluetooth;

#[async_trait]
impl Module for Bluetooth {
    fn about(&self) -> Manifest {
        Manifest::built_in(
            "bluetooth",
            Kind::Transfer,
            "Bluetooth",
            "Files to and from any phone or computer, with its \"Send via Bluetooth\". Finds and connects FileShare devices too.",
            &[Capability::Send, Capability::Receive, Capability::Connect, Capability::Discover],
        )
    }
    async fn register(&self, setup: &mut Setup) -> Result<()> {
        let ble = fileshare_bluetooth::beacon();
        let new = |b| BleDiscovery::new(setup.identity.clone(), b, setup.circle.clone());
        let ble = ble.map(new);
        if let Some(ble) = ble.clone() {
            setup.discovery(ble.clone());
            setup.transport(ble.transport());
            let cfg = setup.config.clone();
            let on = move || cfg.read().unwrap().discovery.bluetooth;
            setup.run(move |_, shut| ble.run(on, shut));
        }
        let cfg = setup.config.clone();
        let settings = move || {
            let c = cfg.read().unwrap();
            Settings {
                receive: c.bluetooth.receive,
                discover: c.discovery.bluetooth,
                download_dir: c.resolve_dirs().1,
            }
        };
        let handler = DaemonConfigHandler::new(setup.config.clone(), setup.config_path.clone());
        let set = move |switch, on: bool| {
            let key = match switch {
                Switch::Receive => "bluetooth.receive",
                Switch::Discover => "discovery.bluetooth",
            };
            handler.set(key, on.into()).map(|_| ())
        };
        let radio = fileshare_bluetooth::radio().await;
        let bluetooth = opp::Bluetooth::new(radio, ble, settings, set);
        let running = bluetooth.clone();
        setup.run(move |_, shut| running.run(shut));
        setup.guest(bluetooth);
        Ok(())
    }
}
