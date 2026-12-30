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
mod module;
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Adapter {
    pub name: Option<String>,
    pub address: Option<String>,
    pub powered: bool,
}

/// A device files can be sent to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Device {
    /// `AA:BB:CC:DD:EE:FF`; send to `bluetooth://` and this.
    pub address: String,
    pub name: Option<String>,
    pub paired: bool,
    /// What it is, from its device class: `phone`, `computer`, ...
    pub kind: Option<String>,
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
    /// The system's Bluetooth service that runs now. Another one knows nothing
    /// of who listened to the last.
    async fn service(&self) -> Option<String> {
        None
    }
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

/// Advertise `data` under `company`'s ID over Bluetooth LE, and nothing
/// else, for as long as what's returned is kept.
pub async fn advertise(
    company: u16,
    data: Vec<u8>,
    interval_ms: u32,
) -> std::io::Result<Listening> {
    #[cfg(target_os = "linux")]
    return linux::advertise(company, data, interval_ms).await;
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (company, data, interval_ms);
        Err(std::io::ErrorKind::Unsupported.into())
    }
}
