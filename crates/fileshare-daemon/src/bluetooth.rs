//! Bluetooth (crate `fileshare-bluetooth`): file transfer with any device
//! over Object Push, and finding FileShare devices over Bluetooth LE. Both
//! follow the configuration while running (`bluetooth.receive`,
//! `discovery.bluetooth`), so the switches need no restart.

use crate::config::DaemonConfig;
use fileshare_bluetooth::{
    ble::BleDiscovery,
    opp::{Opp, Settings},
    Bluetooth,
};
use fileshare_core::Identity;
use std::sync::{Arc, RwLock};
use tokio::sync::watch;

/// The LE discovery backend, registered with the node before it starts.
pub fn discovery(identity: &Identity) -> Option<Arc<BleDiscovery>> {
    fileshare_bluetooth::beacon().map(|b| BleDiscovery::new(identity.clone(), b))
}

/// Start what runs in the background, and return the transfer bridge (when
/// this platform can send files over Bluetooth) and the `bluetooth.*` IPC.
pub async fn start(
    cfg: Arc<RwLock<DaemonConfig>>,
    ble: Option<Arc<BleDiscovery>>,
    shut: watch::Receiver<bool>,
) -> (Option<Arc<Opp>>, Arc<Bluetooth>) {
    if let Some(ble) = &ble {
        let cfg = cfg.clone();
        tokio::spawn(ble.clone().run(
            move || cfg.read().unwrap().discovery.bluetooth,
            shut.clone(),
        ));
    }
    let opp = fileshare_bluetooth::radio().await.map(|radio| {
        let cfg = cfg.clone();
        Opp::new(radio, move || {
            let c = cfg.read().unwrap();
            Settings {
                receive: c.bluetooth.receive,
                download_dir: c.resolve_dirs().1,
            }
        })
    });
    if let Some(opp) = &opp {
        tokio::spawn(opp.clone().run(shut));
    }
    let methods = Arc::new(Bluetooth {
        opp: opp.clone(),
        ble,
    });
    (opp, methods)
}
