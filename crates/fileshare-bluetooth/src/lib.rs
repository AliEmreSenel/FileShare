//! Bluetooth for FileShare.
//!
//! - [`opp`]: file transfer with any device that does "Send via Bluetooth"
//!   (OBEX Object Push), shown like FileShare's own transfers.
//! - [`ble`]: finding FileShare devices nearby over Bluetooth LE, as a
//!   discovery backend.
//! - [`link`]: sending to them over Bluetooth LE, as a transport.
//!
//! Platforms: BlueZ over D-Bus on Linux (both), WinRT on Windows (both),
//! Core Bluetooth on Apple platforms (LE only: iOS has no Object Push) and
//! the app's Kotlin on Android (LE only; files go through the system's own
//! Bluetooth sharing). See docs/INTEROP-AIRDROP-BLUETOOTH.md.

pub mod ble;
pub mod link;
pub mod obex;
pub mod opp;

#[cfg(target_os = "android")]
pub mod android;
#[cfg(target_vendor = "apple")]
mod apple;
#[cfg(target_os = "linux")]
mod l2cap;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(windows)]
mod windows;

use async_trait::async_trait;
use fileshare_ipc::{IpcError, MethodHandler, Result};
use serde::{Deserialize, Serialize};
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::mpsc,
};

/// The Bluetooth Object Push service class.
pub const OPP_UUID: &str = "00001105-0000-1000-8000-00805f9b34fb";

/// A connected byte stream (an RFCOMM socket).
pub trait Link: AsyncRead + AsyncWrite + Unpin + Send + 'static {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> Link for T {}
pub type BoxLink = Box<dyn Link>;

/// Keeps something running; dropping it stops it.
pub type Listening = Box<dyn std::any::Any + Send + Sync>;

/// Another device opened an Object Push connection to us.
pub struct Incoming {
    pub address: String,
    pub name: Option<String>,
    pub link: BoxLink,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Adapter {
    pub name: Option<String>,
    pub address: Option<String>,
    pub powered: bool,
}

/// A device files can be sent to.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Device {
    /// `AA:BB:CC:DD:EE:FF`; send to `bluetooth://` and this.
    pub address: String,
    pub name: Option<String>,
    pub paired: bool,
    /// What it is, from its device class: `phone`, `computer`, ...
    pub kind: Option<String>,
}

/// A [`Device`] as `bluetooth.devices` lists it.
#[derive(Serialize)]
struct Listed {
    #[serde(flatten)]
    device: Device,
    /// It runs FileShare and is nearby: sent to this, files go over Wi-Fi or
    /// the internet instead, faster and from any distance.
    peer: Option<fileshare_core::PeerId>,
}

/// The platform's Bluetooth Classic, as Object Push needs it.
#[async_trait]
pub trait Radio: Send + Sync + 'static {
    async fn adapter(&self) -> std::io::Result<Adapter>;
    /// Devices that take files: paired ones, plus those found while
    /// scanning for `scan`.
    async fn devices(&self, scan: Option<Duration>) -> std::io::Result<Vec<Device>>;
    /// Open an Object Push connection to `address`.
    async fn connect(&self, address: &str) -> std::io::Result<BoxLink>;
    /// Take Object Push connections, handing each to `incoming`, until the
    /// guard is dropped.
    async fn listen(&self, incoming: mpsc::Sender<Incoming>) -> std::io::Result<Listening>;
}

/// This platform's Bluetooth Classic, when it has one FileShare can drive.
pub async fn radio() -> Option<Arc<dyn Radio>> {
    #[cfg(target_os = "linux")]
    return linux::Bluez::radio().await;
    #[cfg(windows)]
    return Some(Arc::new(windows::WinRadio));
    #[allow(unreachable_code)]
    None
}

/// This platform's Bluetooth LE, when FileShare can advertise and scan.
pub fn beacon() -> Option<Arc<dyn ble::Beacon>> {
    #[cfg(target_os = "linux")]
    return Some(Arc::new(linux::BluezBeacon));
    #[cfg(windows)]
    return Some(Arc::new(windows::WinBeacon));
    #[cfg(target_vendor = "apple")]
    return Some(Arc::new(apple::CoreBluetooth));
    #[cfg(target_os = "android")]
    return Some(Arc::new(android::AndroidBeacon));
    #[allow(unreachable_code)]
    None
}

/// Hand files to the system's Bluetooth sharing (Android).
#[cfg(target_os = "android")]
async fn share(paths: Vec<std::path::PathBuf>) -> Result<()> {
    tokio::task::spawn_blocking(move || android::share(&paths))
        .await
        .map_err(|e| IpcError::Protocol(e.to_string()))?
        .map_err(|e| IpcError::Protocol(e.to_string()))
}

#[cfg(not(target_os = "android"))]
async fn share(_paths: Vec<std::path::PathBuf>) -> Result<()> {
    Err(IpcError::Protocol(
        "There's no system Bluetooth sharing to hand files to here.".into(),
    ))
}

/// What `bluetooth.status` reports.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    /// The adapter, when there is one.
    pub adapter: Option<Adapter>,
    /// This device can send files to others over Bluetooth (Linux, Windows).
    pub files: bool,
    /// Files can be handed to the system's Bluetooth sharing instead
    /// (`bluetooth.share`; Android).
    pub system_share: bool,
    /// Taking files sent over Bluetooth now.
    pub receiving: bool,
    pub receive_problem: Option<String>,
    /// Finding FileShare devices over Bluetooth LE works here.
    pub discovery: bool,
    /// Visible to and looking for them now.
    pub discovering: bool,
    pub discovery_problem: Option<String>,
}

/// The `bluetooth.*` IPC methods.
pub struct Bluetooth {
    pub opp: Option<Arc<opp::Opp>>,
    pub ble: Option<Arc<ble::BleDiscovery>>,
}

#[derive(Deserialize, Default)]
struct DevicesParams {
    #[serde(default)]
    scan: bool,
}

#[derive(Deserialize)]
struct ShareParams {
    paths: Vec<std::path::PathBuf>,
}

fn params<T: serde::de::DeserializeOwned + Default>(params: serde_json::Value) -> Result<T> {
    if params.is_null() {
        return Ok(T::default());
    }
    serde_json::from_value(params).map_err(|e| IpcError::InvalidParams(e.to_string()))
}

impl Bluetooth {
    pub async fn status(&self) -> Status {
        let mut s = Status {
            files: self.opp.is_some(),
            system_share: cfg!(target_os = "android"),
            discovery: self.ble.is_some(),
            ..Status::default()
        };
        if let Some(opp) = &self.opp {
            s.adapter = opp.radio().adapter().await.ok();
            (s.receiving, s.receive_problem) = opp.receiving();
        }
        if let Some(ble) = &self.ble {
            (s.discovering, s.discovery_problem) = ble.state();
        }
        s
    }
}

#[async_trait]
impl MethodHandler for Bluetooth {
    async fn call(&self, method: &str, params: serde_json::Value) -> Result<serde_json::Value> {
        match method {
            "bluetooth.status" => Ok(serde_json::to_value(self.status().await)?),
            "bluetooth.devices" => {
                let p: DevicesParams = self::params(params)?;
                let opp = self.opp.as_ref().ok_or_else(|| {
                    IpcError::Protocol("Sending files over Bluetooth isn't possible here.".into())
                })?;
                let scan = p.scan.then_some(Duration::from_secs(8));
                let devices = opp
                    .radio()
                    .devices(scan)
                    .await
                    .map_err(|e| IpcError::Protocol(e.to_string()))?;
                opp.learn_names(&devices);
                let listed = devices.into_iter().map(|device| Listed {
                    peer: (self.ble.as_ref()).and_then(|b| b.peer_at(&device.address)),
                    device,
                });
                Ok(serde_json::to_value(listed.collect::<Vec<_>>())?)
            }
            "bluetooth.share" => {
                let p: ShareParams = serde_json::from_value(params)
                    .map_err(|e| IpcError::InvalidParams(e.to_string()))?;
                share(p.paths).await?;
                Ok(serde_json::Value::Null)
            }
            other => Err(IpcError::Rpc {
                code: fileshare_ipc::codes::METHOD_NOT_FOUND,
                message: format!("unknown method {other:?}"),
            }),
        }
    }
}
