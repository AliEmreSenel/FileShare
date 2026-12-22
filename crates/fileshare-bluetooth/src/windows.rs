//! WinRT: RFCOMM Object Push (sending, and receiving through our own
//! service record next to Windows' own), and Bluetooth LE through a GATT
//! service provider and an advertisement watcher.

use crate::{
    ble::{Beacon, Health, Running, Shared, RECORD_UUID, SERVICE_UUID},
    Adapter, BoxLink, Device, Incoming, Listening, Radio,
};
use async_trait::async_trait;
use std::{io, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::mpsc,
};
use windows::{
    core::{Ref, GUID},
    Devices::{
        Bluetooth::{
            Advertisement::{
                BluetoothLEAdvertisementReceivedEventArgs, BluetoothLEAdvertisementWatcher,
                BluetoothLEAdvertisementWatcherStatus, BluetoothLEScanningMode,
            },
            BluetoothAdapter, BluetoothAddressType, BluetoothCacheMode, BluetoothDevice,
            BluetoothError, BluetoothLEDevice, BluetoothMajorClass,
            GenericAttributeProfile::{
                GattCharacteristicProperties, GattCommunicationStatus, GattLocalCharacteristic,
                GattLocalCharacteristicParameters, GattProtectionLevel, GattReadRequestedEventArgs,
                GattServiceProvider, GattServiceProviderAdvertisingParameters,
            },
            Rfcomm::{RfcommDeviceService, RfcommServiceId, RfcommServiceProvider},
        },
        Enumeration::DeviceInformation,
        Radios::RadioState,
    },
    Foundation::TypedEventHandler,
    Networking::Sockets::{
        SocketProtectionLevel, StreamSocket, StreamSocketListener,
        StreamSocketListenerConnectionReceivedEventArgs,
    },
    Storage::Streams::{DataReader, DataWriter, IBuffer, InputStreamOptions},
};

/// WinRT needs a COM apartment: join the process-wide MTA, so tokio's
/// threads can use it.
fn mta() {
    static MTA: std::sync::Once = std::sync::Once::new();
    MTA.call_once(|| unsafe {
        let _ = windows::Win32::System::Com::CoIncrementMTAUsage();
    });
}

fn err(e: windows::core::Error) -> io::Error {
    io::Error::other(e.message())
}

fn guid(uuid: &str) -> GUID {
    GUID::from_u128(u128::from_str_radix(&uuid.replace('-', ""), 16).expect("a UUID"))
}

fn format_address(a: u64) -> String {
    let b = a.to_be_bytes();
    format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        b[2], b[3], b[4], b[5], b[6], b[7]
    )
}

fn parse_address(s: &str) -> io::Result<u64> {
    u64::from_str_radix(&s.replace(':', ""), 16)
        .map_err(|_| io::Error::other(format!("not a Bluetooth address: {s}")))
}

fn buffer(data: &[u8]) -> windows::core::Result<IBuffer> {
    let w = DataWriter::new()?;
    w.WriteBytes(data)?;
    w.DetachBuffer()
}

fn bytes(buf: &IBuffer) -> windows::core::Result<Vec<u8>> {
    let r = DataReader::FromBuffer(buf)?;
    let mut out = vec![0u8; buf.Length()? as usize];
    r.ReadBytes(&mut out)?;
    Ok(out)
}

fn kind(d: &BluetoothDevice) -> Option<String> {
    let major = d.ClassOfDevice().ok()?.MajorClass().ok()?;
    Some(
        match major {
            BluetoothMajorClass::Phone => "phone",
            BluetoothMajorClass::Computer => "computer",
            _ => return None,
        }
        .to_string(),
    )
}

/// A connected RFCOMM socket as a tokio stream: two tasks pump bytes
/// between it and one end of an in-memory pipe.
fn socket_link(socket: StreamSocket) -> io::Result<BoxLink> {
    let (ours, theirs) = tokio::io::duplex(64 * 1024);
    let (mut from_app, mut to_app) = tokio::io::split(theirs);
    let reader = DataReader::CreateDataReader(&socket.InputStream().map_err(err)?).map_err(err)?;
    reader
        .SetInputStreamOptions(InputStreamOptions::Partial)
        .map_err(err)?;
    let writer = DataWriter::CreateDataWriter(&socket.OutputStream().map_err(err)?).map_err(err)?;
    let keep = socket.clone();
    tokio::spawn(async move {
        loop {
            let n = match reader.LoadAsync(16 * 1024) {
                Ok(op) => op.await.unwrap_or(0),
                Err(_) => 0,
            };
            if n == 0 {
                break;
            }
            let mut buf = vec![0u8; n as usize];
            if reader.ReadBytes(&mut buf).is_err() || to_app.write_all(&buf).await.is_err() {
                break;
            }
        }
        let _ = to_app.shutdown().await;
    });
    tokio::spawn(async move {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            let n = from_app.read(&mut buf).await.unwrap_or(0);
            if n == 0 {
                break;
            }
            let sent = match (writer.WriteBytes(&buf[..n]), writer.StoreAsync()) {
                (Ok(()), Ok(op)) => op.await.is_ok(),
                _ => false,
            };
            if !sent {
                break;
            }
        }
        let _ = keep.Close();
    });
    Ok(Box::new(ours))
}

pub struct WinRadio;

#[async_trait]
impl Radio for WinRadio {
    async fn adapter(&self) -> io::Result<Adapter> {
        mta();
        let adapter = BluetoothAdapter::GetDefaultAsync()
            .map_err(err)?
            .await
            .map_err(|_| io::Error::other("There's no Bluetooth adapter"))?;
        let radio = adapter.GetRadioAsync().map_err(err)?.await.map_err(err)?;
        Ok(Adapter {
            name: radio.Name().ok().map(|n| n.to_string()),
            address: adapter.BluetoothAddress().ok().map(format_address),
            powered: radio.State().map_err(err)? == RadioState::On,
        })
    }

    async fn devices(&self, scan: Option<Duration>) -> io::Result<Vec<Device>> {
        mta();
        let mut out: Vec<Device> = Vec::new();
        // Paired devices that offer Object Push.
        let opp = RfcommServiceId::ObexObjectPush().map_err(err)?;
        let selector = RfcommDeviceService::GetDeviceSelector(&opp).map_err(err)?;
        let found = DeviceInformation::FindAllAsyncAqsFilter(&selector)
            .map_err(err)?
            .await
            .map_err(err)?;
        for i in 0..found.Size().map_err(err)? {
            let Ok(info) = found.GetAt(i) else { continue };
            let Ok(op) = RfcommDeviceService::FromIdAsync(&info.Id().map_err(err)?) else {
                continue;
            };
            let Ok(service) = op.await else { continue };
            let Ok(device) = service.Device() else {
                continue;
            };
            let address = format_address(device.BluetoothAddress().map_err(err)?);
            if out.iter().any(|d| d.address == address) {
                continue;
            }
            out.push(Device {
                address,
                name: device.Name().ok().map(|n| n.to_string()),
                paired: true,
                kind: kind(&device),
            });
        }
        // Unpaired phones and computers in range: an inquiry takes a while.
        if scan.is_some() {
            let selector =
                BluetoothDevice::GetDeviceSelectorFromPairingState(false).map_err(err)?;
            let found = DeviceInformation::FindAllAsyncAqsFilter(&selector)
                .map_err(err)?
                .await
                .map_err(err)?;
            for i in 0..found.Size().map_err(err)? {
                let Ok(info) = found.GetAt(i) else { continue };
                let Ok(op) = BluetoothDevice::FromIdAsync(&info.Id().map_err(err)?) else {
                    continue;
                };
                let Ok(device) = op.await else { continue };
                let Some(k) = kind(&device) else { continue };
                let address = format_address(device.BluetoothAddress().map_err(err)?);
                if !out.iter().any(|d| d.address == address) {
                    out.push(Device {
                        address,
                        name: device.Name().ok().map(|n| n.to_string()),
                        paired: false,
                        kind: Some(k),
                    });
                }
            }
        }
        Ok(out)
    }

    async fn connect(&self, address: &str) -> io::Result<BoxLink> {
        mta();
        let device = BluetoothDevice::FromBluetoothAddressAsync(parse_address(address)?)
            .map_err(err)?
            .await
            .map_err(|_| io::Error::other("That device isn't in range"))?;
        let result = device
            .GetRfcommServicesForIdWithCacheModeAsync(
                &RfcommServiceId::ObexObjectPush().map_err(err)?,
                BluetoothCacheMode::Uncached,
            )
            .map_err(err)?
            .await
            .map_err(err)?;
        // The collection isn't Send: take the service out before awaiting.
        let service = result
            .Services()
            .and_then(|s| s.GetAt(0))
            .map_err(|_| io::Error::other("That device doesn't take files over Bluetooth"))?;
        let socket = StreamSocket::new().map_err(err)?;
        socket
            .ConnectWithProtectionLevelAsync(
                &service.ConnectionHostName().map_err(err)?,
                &service.ConnectionServiceName().map_err(err)?,
                SocketProtectionLevel::BluetoothEncryptionAllowNullAuthentication,
            )
            .map_err(err)?
            .await
            .map_err(err)?;
        socket_link(socket)
    }

    async fn listen(&self, incoming: mpsc::Sender<Incoming>) -> io::Result<Listening> {
        mta();
        let provider =
            RfcommServiceProvider::CreateAsync(&RfcommServiceId::ObexObjectPush().map_err(err)?)
                .map_err(err)?
                .await
                .map_err(err)?;
        let listener = StreamSocketListener::new().map_err(err)?;
        let handle = tokio::runtime::Handle::current();
        listener
            .ConnectionReceived(&TypedEventHandler::new(
                move |_: Ref<StreamSocketListener>,
                      args: Ref<StreamSocketListenerConnectionReceivedEventArgs>| {
                    let socket = args.ok()?.Socket()?;
                    // The remote host name is the address in brackets.
                    let raw = socket
                        .Information()?
                        .RemoteHostName()?
                        .RawName()?
                        .to_string();
                    let address = raw.trim_matches(['(', ')']).to_ascii_uppercase();
                    let incoming = incoming.clone();
                    handle.spawn(async move {
                        let name = match parse_address(&address) {
                            Ok(a) => match BluetoothDevice::FromBluetoothAddressAsync(a) {
                                Ok(op) => op
                                    .await
                                    .ok()
                                    .and_then(|d| d.Name().ok())
                                    .map(|n| n.to_string()),
                                Err(_) => None,
                            },
                            Err(_) => None,
                        };
                        if let Ok(link) = socket_link(socket) {
                            let _ = incoming
                                .send(Incoming {
                                    address,
                                    name,
                                    link,
                                })
                                .await;
                        }
                    });
                    Ok(())
                },
            ))
            .map_err(err)?;
        listener
            .BindServiceNameWithProtectionLevelAsync(
                &provider.ServiceId().map_err(err)?.AsString().map_err(err)?,
                SocketProtectionLevel::BluetoothEncryptionAllowNullAuthentication,
            )
            .map_err(err)?
            .await
            .map_err(err)?;
        // Object Push records name the service and list the formats taken
        // (0xFF: any).
        let sdp = provider.SdpRawAttributes().map_err(err)?;
        let name = b"FileShare";
        let mut service_name = vec![0x25, name.len() as u8];
        service_name.extend_from_slice(name);
        sdp.Insert(0x0100, &buffer(&service_name).map_err(err)?)
            .map_err(err)?;
        sdp.Insert(0x0303, &buffer(&[0x35, 0x02, 0x08, 0xFF]).map_err(err)?)
            .map_err(err)?;
        provider
            .StartAdvertisingWithRadioDiscoverability(&listener, true)
            .map_err(err)?;
        Ok(Box::new(Listener(provider, listener)))
    }
}

struct Listener(RfcommServiceProvider, StreamSocketListener);

impl Drop for Listener {
    fn drop(&mut self) {
        let _ = self.0.StopAdvertising();
        let _ = self.1.Close();
    }
}

// ---- Bluetooth LE ---------------------------------------------------------

pub struct WinBeacon;

struct BeaconGuard {
    provider: GattServiceProvider,
    watcher: BluetoothLEAdvertisementWatcher,
    _record: GattLocalCharacteristic,
}

impl Running for BeaconGuard {
    fn health(&self) -> Health {
        // Turning Bluetooth off aborts the watcher.
        match self.watcher.Status() {
            Ok(
                BluetoothLEAdvertisementWatcherStatus::Created
                | BluetoothLEAdvertisementWatcherStatus::Started,
            ) => Health::Working,
            _ => Health::Stopped,
        }
    }
}

impl Drop for BeaconGuard {
    fn drop(&mut self) {
        let _ = self.provider.StopAdvertising();
        let _ = self.watcher.Stop();
    }
}

#[async_trait]
impl Beacon for WinBeacon {
    async fn start(&self, shared: Arc<Shared>) -> io::Result<Box<dyn Running>> {
        mta();
        let made = GattServiceProvider::CreateAsync(guid(SERVICE_UUID))
            .map_err(err)?
            .await
            .map_err(err)?;
        match made.Error().map_err(err)? {
            BluetoothError::Success => {}
            BluetoothError::RadioNotAvailable => {
                return Err(io::Error::other("Bluetooth is off"));
            }
            _ => {
                return Err(io::Error::other(
                    "This Bluetooth adapter can't be found by other devices (no peripheral role)",
                ))
            }
        }
        let provider = made.ServiceProvider().map_err(err)?;
        let params = GattLocalCharacteristicParameters::new().map_err(err)?;
        params
            .SetCharacteristicProperties(GattCharacteristicProperties::Read)
            .map_err(err)?;
        params
            .SetReadProtectionLevel(GattProtectionLevel::Plain)
            .map_err(err)?;
        let record = provider
            .Service()
            .map_err(err)?
            .CreateCharacteristicAsync(guid(RECORD_UUID), &params)
            .map_err(err)?
            .await
            .map_err(err)?
            .Characteristic()
            .map_err(err)?;
        let served = shared.clone();
        record
            .ReadRequested(&TypedEventHandler::new(
                move |_: Ref<GattLocalCharacteristic>, args: Ref<GattReadRequestedEventArgs>| {
                    let args = args.ok()?;
                    let deferral = args.GetDeferral()?;
                    let request = args.GetRequestAsync()?.join()?;
                    let value = served.served().unwrap_or_default();
                    let offset = (request.Offset()? as usize).min(value.len());
                    request.RespondWithValue(&buffer(&value[offset..])?)?;
                    deferral.Complete()
                },
            ))
            .map_err(err)?;
        let adv = GattServiceProviderAdvertisingParameters::new().map_err(err)?;
        adv.SetIsConnectable(true).map_err(err)?;
        adv.SetIsDiscoverable(true).map_err(err)?;
        provider.StartAdvertisingWithParameters(&adv).map_err(err)?;

        let watcher = BluetoothLEAdvertisementWatcher::new().map_err(err)?;
        watcher
            .SetScanningMode(BluetoothLEScanningMode::Active)
            .map_err(err)?;
        watcher
            .AdvertisementFilter()
            .map_err(err)?
            .Advertisement()
            .map_err(err)?
            .ServiceUuids()
            .map_err(err)?
            .Append(guid(SERVICE_UUID))
            .map_err(err)?;
        let handle = tokio::runtime::Handle::current();
        let reads = Arc::new(tokio::sync::Semaphore::new(1));
        watcher
            .Received(&TypedEventHandler::new(
                move |_: Ref<BluetoothLEAdvertisementWatcher>,
                      args: Ref<BluetoothLEAdvertisementReceivedEventArgs>| {
                    let args = args.ok()?;
                    let (address, kind) = (args.BluetoothAddress()?, args.BluetoothAddressType()?);
                    let from = format_address(address);
                    if !shared.should_read(&from) {
                        return Ok(());
                    }
                    let (shared, reads) = (shared.clone(), reads.clone());
                    handle.spawn(async move {
                        // One connection at a time.
                        let _one = reads.acquire().await;
                        match read_record(address, kind).await {
                            Ok(value) => {
                                shared.found(&from, &value);
                            }
                            Err(e) => {
                                tracing::debug!(error = %e, "couldn't read a FileShare record")
                            }
                        }
                    });
                    Ok(())
                },
            ))
            .map_err(err)?;
        watcher.Start().map_err(err)?;
        Ok(Box::new(BeaconGuard {
            provider,
            watcher,
            _record: record,
        }))
    }
}

async fn read_record(address: u64, kind: BluetoothAddressType) -> windows::core::Result<Vec<u8>> {
    // Phones advertise from random addresses: the type has to come along.
    let device =
        BluetoothLEDevice::FromBluetoothAddressWithBluetoothAddressTypeAsync(address, kind)?
            .await?;
    let read = async {
        // The collections aren't Send: take the first item before awaiting.
        let service = device
            .GetGattServicesForUuidWithCacheModeAsync(
                guid(SERVICE_UUID),
                BluetoothCacheMode::Uncached,
            )?
            .await?
            .Services()?
            .GetAt(0)?;
        let read = async {
            let record = service
                .GetCharacteristicsForUuidWithCacheModeAsync(
                    guid(RECORD_UUID),
                    BluetoothCacheMode::Uncached,
                )?
                .await?
                .Characteristics()?
                .GetAt(0)?;
            let result = record
                .ReadValueWithCacheModeAsync(BluetoothCacheMode::Uncached)?
                .await?;
            if result.Status()? != GattCommunicationStatus::Success {
                return Err(windows::core::Error::from_hresult(windows::core::HRESULT(
                    0x8000FFFFu32 as i32,
                )));
            }
            bytes(&result.Value()?)
        };
        let value = read.await;
        let _ = service.Close();
        value
    };
    let value = read.await;
    let _ = device.Close();
    value
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_and_uuids() {
        assert_eq!(format_address(0x0000_AABB_CCDD_EE0F), "AA:BB:CC:DD:EE:0F");
        assert_eq!(
            parse_address("AA:BB:CC:DD:EE:0F").unwrap(),
            0xAABB_CCDD_EE0F
        );
        assert_eq!(
            format!("{:?}", guid(SERVICE_UUID)).to_ascii_lowercase(),
            SERVICE_UUID
        );
    }
}
