//! BlueZ over D-Bus.
//!
//! Object Push: FileShare registers its own client and server profiles
//! (`ProfileManager1`); bluetoothd does the SDP and RFCOMM and hands over
//! connected sockets, and this crate speaks OBEX on them. That works with
//! or without BlueZ's own `obexd`. LE: a GATT application and an
//! advertisement (`GattManager1`, `LEAdvertisingManager1`), and discovery
//! filtered to FileShare's service now and then. Registrations end with the
//! D-Bus connection that made them, so each guard owns its own connection.
//!
//! Not `AdvertisementMonitorManager1`: the kernel then scans without pause,
//! which leaves open links a third of their speed or cuts them, and may keep
//! a monitor whose owner is long gone.

use crate::{
    ble::{Beacon, Health, Running, Shared, MAX_VALUE, RECORD_UUID, SERVICE_UUID},
    l2cap,
    link::Opened,
    Adapter, BoxLink, Device, Incoming, Listening, Radio, OPP_UUID,
};
use async_trait::async_trait;
use std::{
    collections::{HashMap, HashSet},
    io,
    os::fd::{AsRawFd, OwnedFd},
    pin::Pin,
    sync::{Arc, Mutex},
    task::{ready, Context, Poll},
    time::Duration,
};
use tokio::{
    io::{unix::AsyncFd, AsyncRead, AsyncWrite, ReadBuf},
    sync::{mpsc, oneshot},
};
use zbus::{
    fdo::ObjectManagerProxy,
    interface, proxy,
    zvariant::{ObjectPath, OwnedObjectPath, OwnedValue, Value},
    Connection,
};

const CLIENT_PATH: &str = "/org/fileshare/opp/client";
const SERVER_PATH: &str = "/org/fileshare/opp/server";
const GATT_ROOT: &str = "/org/fileshare/ble";
const GATT_SERVICE: &str = "/org/fileshare/ble/service0";
const GATT_RECORD: &str = "/org/fileshare/ble/service0/char0";
const ADVERT_PATH: &str = "/org/fileshare/ble/advert0";
/// Look around for `LOOK_FOR` ticks out of this many, or of the second while
/// a link is open: the radio does one or the other.
const LOOK_EVERY: u32 = 10;
const LOOK_EVERY_LINKED: u32 = 100;
const LOOK_FOR: u32 = 2;
const TICK: Duration = Duration::from_secs(3);

#[proxy(interface = "org.bluez.Adapter1", default_service = "org.bluez")]
trait Adapter1 {
    fn start_discovery(&self) -> zbus::Result<()>;
    fn stop_discovery(&self) -> zbus::Result<()>;
    fn set_discovery_filter(&self, filter: HashMap<&str, Value<'_>>) -> zbus::Result<()>;
    #[zbus(property)]
    fn address(&self) -> zbus::Result<String>;
    #[zbus(property)]
    fn alias(&self) -> zbus::Result<String>;
    #[zbus(property)]
    fn powered(&self) -> zbus::Result<bool>;
}

#[proxy(interface = "org.bluez.Device1", default_service = "org.bluez")]
trait Device1 {
    fn connect(&self) -> zbus::Result<()>;
    fn disconnect(&self) -> zbus::Result<()>;
    fn connect_profile(&self, uuid: &str) -> zbus::Result<()>;
    #[zbus(property)]
    fn address_type(&self) -> zbus::Result<String>;
    #[zbus(property)]
    fn alias(&self) -> zbus::Result<String>;
    #[zbus(property)]
    fn connected(&self) -> zbus::Result<bool>;
    #[zbus(property)]
    fn services_resolved(&self) -> zbus::Result<bool>;
}

#[proxy(
    interface = "org.bluez.GattCharacteristic1",
    default_service = "org.bluez"
)]
trait GattCharacteristic1 {
    fn read_value(&self, options: HashMap<&str, Value<'_>>) -> zbus::Result<Vec<u8>>;
}

#[proxy(
    interface = "org.bluez.ProfileManager1",
    default_service = "org.bluez",
    default_path = "/org/bluez"
)]
trait ProfileManager1 {
    fn register_profile(
        &self,
        profile: &ObjectPath<'_>,
        uuid: &str,
        options: HashMap<&str, Value<'_>>,
    ) -> zbus::Result<()>;
}

#[proxy(interface = "org.bluez.GattManager1", default_service = "org.bluez")]
trait GattManager1 {
    fn register_application(
        &self,
        application: &ObjectPath<'_>,
        options: HashMap<&str, Value<'_>>,
    ) -> zbus::Result<()>;
}

#[proxy(
    interface = "org.bluez.LEAdvertisingManager1",
    default_service = "org.bluez"
)]
trait LEAdvertisingManager1 {
    fn register_advertisement(
        &self,
        advertisement: &ObjectPath<'_>,
        options: HashMap<&str, Value<'_>>,
    ) -> zbus::Result<()>;
}

fn err(e: zbus::Error) -> io::Error {
    // BlueZ's own messages ("Not Powered", "Operation already in progress")
    // are clearer than the D-Bus error names around them.
    match e {
        zbus::Error::MethodError(name, Some(msg), _) => io::Error::other(format!(
            "{msg} ({})",
            name.trim_start_matches("org.bluez.Error.")
        )),
        e => io::Error::other(e.to_string()),
    }
}

/// `/org/bluez/hci0/dev_AA_BB_CC_DD_EE_FF` → `AA:BB:CC:DD:EE:FF`.
fn address_of(path: &str) -> Option<String> {
    let last = path.rsplit('/').next()?.strip_prefix("dev_")?;
    (last.len() == 17).then(|| last.replace('_', ":"))
}

fn prop<T: TryFrom<OwnedValue>>(props: &HashMap<String, OwnedValue>, name: &str) -> Option<T> {
    props
        .get(name)
        .and_then(|v| v.try_clone().ok())
        .and_then(|v| T::try_from(v).ok())
}

/// The first adapter BlueZ knows, and every object it manages.
async fn objects(conn: &Connection) -> io::Result<(OwnedObjectPath, zbus::fdo::ManagedObjects)> {
    let om = ObjectManagerProxy::builder(conn)
        .destination("org.bluez")
        .map_err(err)?
        .path("/")
        .map_err(err)?
        .build()
        .await
        .map_err(err)?;
    let all = om
        .get_managed_objects()
        .await
        .map_err(|_| io::Error::other("Bluetooth isn't available (bluetoothd isn't running)"))?;
    let mut adapters: Vec<_> = all
        .iter()
        .filter(|(_, ifaces)| ifaces.keys().any(|i| i.as_str() == "org.bluez.Adapter1"))
        .map(|(p, _)| p.clone())
        .collect();
    adapters.sort_by(|a, b| a.as_str().cmp(b.as_str()));
    let adapter = adapters
        .into_iter()
        .next()
        .ok_or_else(|| io::Error::other("There's no Bluetooth adapter"))?;
    Ok((adapter, all))
}

async fn adapter_proxy<'a>(
    conn: &'a Connection,
    path: &'a OwnedObjectPath,
) -> io::Result<Adapter1Proxy<'a>> {
    Adapter1Proxy::builder(conn)
        .path(path.as_ref())
        .map_err(err)?
        .build()
        .await
        .map_err(err)
}

async fn powered_adapter(
    conn: &Connection,
) -> io::Result<(OwnedObjectPath, zbus::fdo::ManagedObjects)> {
    let (path, all) = objects(conn).await?;
    if !adapter_proxy(conn, &path)
        .await?
        .powered()
        .await
        .unwrap_or(false)
    {
        return Err(io::Error::other("Bluetooth is off"));
    }
    Ok((path, all))
}

pub struct Bluez {
    conn: Connection,
    /// Object Push connections we asked for, by device path.
    pending: Arc<Mutex<HashMap<String, oneshot::Sender<OwnedFd>>>>,
    /// The service that knows us as one to send files.
    client_registered: tokio::sync::Mutex<Option<String>>,
}

impl Bluez {
    pub async fn radio() -> Option<Arc<dyn Radio>> {
        let conn = Connection::system().await.ok()?;
        Some(Arc::new(Self {
            conn,
            pending: Arc::default(),
            client_registered: Default::default(),
        }))
    }

    async fn register_client(&self) -> io::Result<()> {
        let mut registered = self.client_registered.lock().await;
        let now = self.service().await;
        if now.is_some() && *registered == now {
            return Ok(());
        }
        let profile = Profile {
            to: ProfileTarget::Client(self.pending.clone()),
        };
        // It may be there from the last time.
        self.conn
            .object_server()
            .at(CLIENT_PATH, profile)
            .await
            .map_err(err)?;
        let opts = HashMap::from([
            ("Name", Value::from("FileShare")),
            ("Role", Value::from("client")),
        ]);
        ProfileManager1Proxy::new(&self.conn)
            .await
            .map_err(err)?
            .register_profile(&ObjectPath::try_from(CLIENT_PATH).unwrap(), OPP_UUID, opts)
            .await
            .map_err(err)?;
        *registered = now;
        Ok(())
    }
}

/// Who runs Bluetooth now. It's another one after a restart.
async fn service(conn: &Connection) -> Option<String> {
    let bus = zbus::fdo::DBusProxy::new(conn).await.ok()?;
    let owner = bus.get_name_owner("org.bluez".try_into().unwrap()).await;
    owner.ok().map(|o| o.to_string())
}

#[async_trait]
impl Radio for Bluez {
    async fn adapter(&self) -> io::Result<Adapter> {
        let (path, _) = objects(&self.conn).await?;
        let a = adapter_proxy(&self.conn, &path).await?;
        Ok(Adapter {
            name: a.alias().await.ok(),
            address: a.address().await.ok(),
            powered: a.powered().await.unwrap_or(false),
        })
    }

    async fn service(&self) -> Option<String> {
        service(&self.conn).await
    }

    async fn devices(&self, scan: Option<Duration>) -> io::Result<Vec<Device>> {
        let (adapter, mut all) = powered_adapter(&self.conn).await?;
        if let Some(wait) = scan {
            let a = adapter_proxy(&self.conn, &adapter).await?;
            let _ = a
                .set_discovery_filter(HashMap::from([("Transport", Value::from("bredr"))]))
                .await;
            a.start_discovery().await.map_err(err)?;
            tokio::time::sleep(wait).await;
            let _ = a.stop_discovery().await;
            all = objects(&self.conn).await?.1;
        }
        let prefix = format!("{}/", adapter.as_str());
        let mut out = Vec::new();
        for (path, ifaces) in &all {
            if !path.as_str().starts_with(&prefix) {
                continue;
            }
            let Some(props) = ifaces
                .iter()
                .find(|(i, _)| i.as_str() == "org.bluez.Device1")
                .map(|(_, p)| p)
            else {
                continue;
            };
            let Some(address) = prop::<String>(props, "Address") else {
                continue;
            };
            let uuids: Vec<String> = prop(props, "UUIDs").unwrap_or_default();
            let kind: Option<String> = prop(props, "Icon");
            // Say they take files, or might: phones and computers that
            // haven't said what they offer yet.
            let takes = uuids.iter().any(|u| u.eq_ignore_ascii_case(OPP_UUID))
                || (uuids.is_empty()
                    && kind
                        .as_deref()
                        .is_some_and(|k| k.starts_with("phone") || k.starts_with("computer")));
            if !takes {
                continue;
            }
            out.push(Device {
                address,
                name: prop(props, "Alias").or_else(|| prop(props, "Name")),
                paired: prop(props, "Paired").unwrap_or(false),
                kind: kind.map(|k| k.split('-').next().unwrap_or(&k).to_string()),
            });
        }
        out.sort_by(|a, b| b.paired.cmp(&a.paired).then(a.name.cmp(&b.name)));
        Ok(out)
    }

    async fn connect(&self, address: &str) -> io::Result<BoxLink> {
        let (adapter, _) = powered_adapter(&self.conn).await?;
        self.register_client().await?;
        let path = format!("{}/dev_{}", adapter.as_str(), address.replace(':', "_"));
        let (tx, rx) = oneshot::channel();
        self.pending.lock().unwrap().insert(path.clone(), tx);
        let device = Device1Proxy::builder(&self.conn)
            .path(path.as_str())
            .map_err(err)?
            .build()
            .await
            .map_err(err)?;
        let asked = device.connect_profile(OPP_UUID).await;
        let fd = match asked {
            Ok(()) => tokio::time::timeout(Duration::from_secs(30), rx).await,
            Err(e) => {
                self.pending.lock().unwrap().remove(&path);
                return Err(err(e));
            }
        };
        self.pending.lock().unwrap().remove(&path);
        match fd {
            Ok(Ok(fd)) => Ok(Box::new(FdLink::new(fd)?)),
            _ => Err(io::Error::other("the device didn't open a connection")),
        }
    }

    async fn listen(&self, incoming: mpsc::Sender<Incoming>) -> io::Result<Listening> {
        powered_adapter(&self.conn).await?;
        // Its own connection: the profile goes away with it.
        let conn = Connection::system().await.map_err(err)?;
        let profile = Profile {
            to: ProfileTarget::Server(incoming, conn.clone()),
        };
        conn.object_server()
            .at(SERVER_PATH, profile)
            .await
            .map_err(err)?;
        let opts = HashMap::from([
            ("Name", Value::from("FileShare")),
            ("Role", Value::from("server")),
            ("RequireAuthentication", Value::from(false)),
            ("RequireAuthorization", Value::from(false)),
        ]);
        ProfileManager1Proxy::new(&conn)
            .await
            .map_err(err)?
            .register_profile(&ObjectPath::try_from(SERVER_PATH).unwrap(), OPP_UUID, opts)
            .await
            .map_err(err)?;
        Ok(Box::new(conn))
    }
}

enum ProfileTarget {
    Client(Arc<Mutex<HashMap<String, oneshot::Sender<OwnedFd>>>>),
    Server(mpsc::Sender<Incoming>, Connection),
}

/// `org.bluez.Profile1`: bluetoothd hands us connected sockets here.
struct Profile {
    to: ProfileTarget,
}

#[interface(name = "org.bluez.Profile1")]
impl Profile {
    async fn new_connection(
        &self,
        device: OwnedObjectPath,
        fd: zbus::zvariant::OwnedFd,
        _properties: HashMap<String, OwnedValue>,
    ) -> zbus::fdo::Result<()> {
        let fd: OwnedFd = fd.into();
        match &self.to {
            ProfileTarget::Client(pending) => {
                if let Some(tx) = pending.lock().unwrap().remove(device.as_str()) {
                    let _ = tx.send(fd);
                }
            }
            ProfileTarget::Server(tx, conn) => {
                let address = address_of(device.as_str())
                    .ok_or_else(|| zbus::fdo::Error::InvalidArgs("not a device".into()))?;
                let name = match Device1Proxy::builder(conn).path(device.as_str()) {
                    Ok(b) => match b.build().await {
                        Ok(d) => d.alias().await.ok(),
                        Err(_) => None,
                    },
                    Err(_) => None,
                };
                let link = FdLink::new(fd).map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?;
                let _ = tx
                    .send(Incoming {
                        address,
                        name,
                        link: Box::new(link),
                    })
                    .await;
            }
        }
        Ok(())
    }

    async fn request_disconnection(&self, _device: OwnedObjectPath) {}

    async fn release(&self) {}
}

/// A connected Bluetooth socket bluetoothd passed us.
struct FdLink(AsyncFd<OwnedFd>);

impl FdLink {
    fn new(fd: OwnedFd) -> io::Result<Self> {
        let raw = fd.as_raw_fd();
        // SAFETY: `raw` is a valid descriptor we own (through `fd`).
        unsafe {
            let flags = libc::fcntl(raw, libc::F_GETFL);
            if flags < 0 || libc::fcntl(raw, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        // SAFETY: an `OwnedFd` stays open, and the same descriptor, for as
        // long as the `AsyncFd` owns it.
        Ok(Self(unsafe { AsyncFd::register(fd) }?))
    }
}

impl AsyncRead for FdLink {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match ready!(l2cap::poll_recv(&self.0, cx, buf.initialize_unfilled())) {
            Ok(n) => buf.advance(n),
            // The other side going away reads as the end of the stream.
            Err(e) if e.raw_os_error() == Some(libc::ECONNRESET) => {}
            Err(e) => return Poll::Ready(Err(e)),
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for FdLink {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        l2cap::poll_send(&self.0, cx, data)
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // SAFETY: a valid socket; shutting down twice is harmless.
        unsafe { libc::shutdown(self.0.get_ref().as_raw_fd(), libc::SHUT_WR) };
        Poll::Ready(Ok(()))
    }
}

// ---- Bluetooth LE ---------------------------------------------------------

pub struct BluezBeacon;

/// `org.bluez.GattService1`: FileShare's service.
struct GattService;

#[interface(name = "org.bluez.GattService1")]
impl GattService {
    #[zbus(property, name = "UUID")]
    fn uuid(&self) -> String {
        SERVICE_UUID.into()
    }
    #[zbus(property)]
    fn primary(&self) -> bool {
        true
    }
}

/// `org.bluez.GattCharacteristic1`: our signed record, read-only.
struct RecordCharacteristic(Arc<Shared>, mpsc::UnboundedSender<Seen>);

#[interface(name = "org.bluez.GattCharacteristic1")]
impl RecordCharacteristic {
    fn read_value(&self, options: HashMap<String, OwnedValue>) -> Vec<u8> {
        let value = self.0.served().unwrap_or_default();
        let offset = options
            .get("offset")
            .and_then(|v| u16::try_from(v).ok())
            .unwrap_or(0) as usize;
        let reader = options.get("device").and_then(|v| v.try_clone().ok());
        if let Some(Ok(device)) = reader.map(OwnedObjectPath::try_from) {
            let _ = self.1.send(Seen::Reader(device));
        }
        value.get(offset..).unwrap_or_default().to_vec()
    }
    #[zbus(property, name = "UUID")]
    fn uuid(&self) -> String {
        RECORD_UUID.into()
    }
    #[zbus(property)]
    fn service(&self) -> OwnedObjectPath {
        ObjectPath::try_from(GATT_SERVICE).unwrap().into()
    }
    #[zbus(property)]
    fn flags(&self) -> Vec<String> {
        vec!["read".into()]
    }
}

/// `org.bluez.LEAdvertisement1`: say FileShare is here.
struct Advertisement(mpsc::UnboundedSender<Seen>);

#[interface(name = "org.bluez.LEAdvertisement1")]
impl Advertisement {
    fn release(&self) {
        let _ = self.0.send(Seen::Released);
    }
    #[zbus(property, name = "Type")]
    fn kind(&self) -> String {
        "peripheral".into()
    }
    #[zbus(property, name = "ServiceUUIDs")]
    fn service_uuids(&self) -> Vec<String> {
        vec![SERVICE_UUID.into()]
    }
}

/// A manufacturer's data and nothing else.
struct ManufacturerData {
    company: u16,
    data: Vec<u8>,
    interval_ms: u32,
}

#[interface(name = "org.bluez.LEAdvertisement1")]
impl ManufacturerData {
    fn release(&self) {}
    #[zbus(property, name = "Type")]
    fn kind(&self) -> String {
        "peripheral".into()
    }
    #[zbus(property)]
    fn min_interval(&self) -> u32 {
        self.interval_ms
    }
    #[zbus(property)]
    fn max_interval(&self) -> u32 {
        self.interval_ms
    }
    #[zbus(property)]
    fn manufacturer_data(&self) -> HashMap<u16, Value<'_>> {
        HashMap::from([(self.company, Value::from(self.data.clone()))])
    }
}

/// See [`crate::advertise`]. BlueZ ends an advertisement when the connection
/// that asked for it closes, so it has one of its own.
pub async fn advertise(company: u16, data: Vec<u8>, interval_ms: u32) -> io::Result<Listening> {
    let conn = Connection::system().await.map_err(err)?;
    let (adapter, _) = powered_adapter(&conn).await?;
    let advert = ManufacturerData {
        company,
        data,
        interval_ms,
    };
    register(&conn, &adapter, advert).await?;
    Ok(Box::new(conn))
}

async fn register(
    conn: &Connection,
    adapter: &OwnedObjectPath,
    advert: impl zbus::object_server::Interface,
) -> io::Result<()> {
    let server = conn.object_server();
    server.at(ADVERT_PATH, advert).await.map_err(err)?;
    LEAdvertisingManager1Proxy::builder(conn)
        .path(adapter.as_ref())
        .map_err(err)?
        .build()
        .await
        .map_err(err)?
        .register_advertisement(&ObjectPath::try_from(ADVERT_PATH).unwrap(), HashMap::new())
        .await
        .map_err(err)
}

/// What BlueZ says while the beacon runs.
enum Seen {
    /// This device read our record.
    Reader(OwnedObjectPath),
    /// It dropped our registrations: the adapter went away.
    Released,
}

struct BeaconGuard {
    conn: Connection,
    adapter: OwnedObjectPath,
    scanner: tokio::task::JoinHandle<()>,
    /// Takes links other devices open.
    acceptor: Option<tokio::task::JoinHandle<()>>,
}

#[async_trait]
impl Running for BeaconGuard {
    fn health(&self) -> Health {
        if self.scanner.is_finished() {
            Health::Stopped
        } else {
            Health::Working
        }
    }

    async fn open(&self, address: &str, psm: u16) -> io::Result<Opened> {
        let path = format!(
            "{}/dev_{}",
            self.adapter.as_str(),
            address.replace(':', "_")
        );
        let device = Device1Proxy::builder(&self.conn)
            .path(path.as_str())
            .map_err(err)?
            .build()
            .await
            .map_err(err)?;
        let random = device.address_type().await.map_err(err)? == "random";
        let io = l2cap::connect(address, random, psm).await?;
        Ok(Opened {
            io: Box::new(io),
            keep: None,
        })
    }
}

impl Drop for BeaconGuard {
    fn drop(&mut self) {
        self.scanner.abort();
        if let Some(a) = &self.acceptor {
            a.abort();
        }
    }
}

#[async_trait]
impl Beacon for BluezBeacon {
    async fn start(&self, shared: Arc<Shared>) -> io::Result<Box<dyn Running>> {
        // Its own connection: the application and advertisement go away
        // with it.
        let conn = Connection::system().await.map_err(err)?;
        let (adapter, _) = powered_adapter(&conn).await?;
        let server = conn.object_server();
        server
            .at(GATT_ROOT, zbus::fdo::ObjectManager)
            .await
            .map_err(err)?;
        server.at(GATT_SERVICE, GattService).await.map_err(err)?;
        let (tx, rx) = mpsc::unbounded_channel();
        server
            .at(
                GATT_RECORD,
                RecordCharacteristic(shared.clone(), tx.clone()),
            )
            .await
            .map_err(err)?;
        GattManager1Proxy::builder(&conn)
            .path(adapter.as_ref())
            .map_err(err)?
            .build()
            .await
            .map_err(err)?
            .register_application(&ObjectPath::try_from(GATT_ROOT).unwrap(), HashMap::new())
            .await
            .map_err(err)?;
        register(&conn, &adapter, Advertisement(tx)).await?;
        let acceptor = match l2cap::Listener::bind() {
            Ok(listener) => {
                shared.links.set_psm(Some(listener.psm));
                let shared = shared.clone();
                Some(tokio::spawn(async move {
                    loop {
                        match listener.accept().await {
                            Ok((address, io)) => shared.links.accepted(address, || {
                                Ok(Opened {
                                    io: Box::new(io),
                                    keep: None,
                                })
                            }),
                            Err(e) => {
                                tracing::debug!(error = %e, "taking Bluetooth links");
                                tokio::time::sleep(Duration::from_secs(1)).await;
                            }
                        }
                    }
                }))
            }
            Err(e) => {
                tracing::warn!(error = %e, "can't take links over Bluetooth");
                None
            }
        };
        let scanner = tokio::spawn(scan(conn.clone(), adapter.clone(), shared, rx));
        Ok(Box::new(BeaconGuard {
            conn,
            adapter,
            scanner,
            acceptor,
        }))
    }
}

/// Read the record of each device around that has FileShare's service, and of
/// each one that reads ours: discovery misses a paired phone, whose services
/// BlueZ lists as they were when it was paired. Returns when Bluetooth is
/// turned off or restarted.
async fn scan(
    conn: Connection,
    adapter: OwnedObjectPath,
    shared: Arc<Shared>,
    mut seen: mpsc::UnboundedReceiver<Seen>,
) {
    let Ok(a) = adapter_proxy(&conn, &adapter).await else {
        return;
    };
    let started_with = service(&conn).await;
    let filter = HashMap::from([
        ("UUIDs", Value::from(vec![SERVICE_UUID])),
        ("Transport", Value::from("le")),
    ]);
    if let Err(e) = a.set_discovery_filter(filter).await {
        tracing::warn!(error = %e, "Bluetooth LE discovery filter");
    }
    let mut near: HashSet<OwnedObjectPath> = HashSet::new();
    // Ticks since it last began to look: long enough to begin at once.
    let mut since = LOOK_EVERY_LINKED;
    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        let mut due = Vec::new();
        tokio::select! {
            event = seen.recv() => match event {
                Some(Seen::Reader(device)) => {
                    let address = address_of(device.as_str());
                    if address.is_some_and(|a| shared.should_read_back(&a)) {
                        due.push(device);
                    }
                }
                Some(Seen::Released) | None => return,
            },
            _ = tick.tick() => {
                let on = a.powered().await.unwrap_or(false);
                if !on || service(&conn).await != started_with {
                    return;
                }
                if since == LOOK_FOR {
                    near = in_range(&conn, &adapter).await;
                    let _ = a.stop_discovery().await;
                }
                let linked = shared.links.any_open();
                if since >= if linked { LOOK_EVERY_LINKED } else { LOOK_EVERY } {
                    let _ = a.start_discovery().await;
                    since = 0;
                }
                since += 1;
            }
        }
        let is_due = |d: &&OwnedObjectPath| {
            address_of(d.as_str()).is_some_and(|address| shared.should_read(&address))
        };
        due.extend(near.iter().filter(is_due).cloned());
        for device in due {
            let address = address_of(device.as_str()).unwrap_or_default();
            // Connecting works better with discovery off.
            let _ = a.stop_discovery().await;
            match read_record(&conn, &device, || shared.links.is_open(&address)).await {
                Ok(value) => {
                    if shared.found(&address, &value).is_none() {
                        tracing::debug!(%address, "not a valid FileShare record");
                    }
                }
                Err(e) => {
                    tracing::debug!(%address, error = %e, "couldn't read a FileShare record");
                    // Probably gone: not again before it is seen again.
                    near.remove(&device);
                }
            }
        }
    }
}

/// Devices with our service that discovery hears now: only those have an
/// `RSSI`; BlueZ also remembers paired ones that are gone.
async fn in_range(conn: &Connection, adapter: &OwnedObjectPath) -> HashSet<OwnedObjectPath> {
    let prefix = format!("{}/", adapter.as_str());
    let Ok((_, all)) = objects(conn).await else {
        return HashSet::new();
    };
    all.into_iter()
        .filter(|(path, ifaces)| {
            path.as_str().starts_with(&prefix)
                && ifaces.iter().any(|(i, props)| {
                    i.as_str() == "org.bluez.Device1"
                        && props.contains_key("RSSI")
                        && prop::<Vec<String>>(props, "UUIDs")
                            .is_some_and(|u| u.iter().any(|u| u.eq_ignore_ascii_case(SERVICE_UUID)))
                })
        })
        .map(|(path, _)| path)
        .collect()
}

/// Read the record of `device`. The connection made for that ends after,
/// unless it is `in_use` by then.
async fn read_record(
    conn: &Connection,
    device: &OwnedObjectPath,
    in_use: impl Fn() -> bool,
) -> io::Result<Vec<u8>> {
    let d = Device1Proxy::builder(conn)
        .path(device.as_ref())
        .map_err(err)?
        .build()
        .await
        .map_err(err)?;
    // Leave a connection alone that something else made.
    let mut ours = false;
    let read = async {
        let mut waited = 0;
        while !d.services_resolved().await.unwrap_or(false) {
            if !d.connected().await.unwrap_or(false) {
                ours = true;
                d.connect().await.map_err(err)?;
            }
            if waited == 40 {
                break;
            }
            waited += 1;
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        let (_, all) = objects(conn).await?;
        let prefix = format!("{}/", device.as_str());
        let characteristic = all
            .iter()
            .find(|(p, ifaces)| {
                p.as_str().starts_with(&prefix)
                    && ifaces.iter().any(|(i, props)| {
                        i.as_str() == "org.bluez.GattCharacteristic1"
                            && prop::<String>(props, "UUID")
                                .is_some_and(|u| u.eq_ignore_ascii_case(RECORD_UUID))
                    })
            })
            .map(|(p, _)| p.clone())
            .ok_or_else(|| io::Error::other("no FileShare record there"))?;
        let characteristic = GattCharacteristic1Proxy::builder(conn)
            .path(characteristic.as_ref())
            .map_err(err)?
            .build()
            .await
            .map_err(err)?;
        // Each read gives what fits one packet.
        let mut value = Vec::new();
        while value.len() < MAX_VALUE {
            let from = HashMap::from([("offset", Value::from(value.len() as u16))]);
            let part = characteristic.read_value(from).await.map_err(err)?;
            if part.is_empty() {
                break;
            }
            value.extend(part);
        }
        Ok(value)
    };
    let value = tokio::time::timeout(Duration::from_secs(20), read)
        .await
        .unwrap_or_else(|_| Err(io::Error::other("timed out")));
    if ours && !in_use() {
        let _ = d.disconnect().await;
    }
    value
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_paths_give_addresses() {
        assert_eq!(
            address_of("/org/bluez/hci0/dev_AA_BB_CC_DD_EE_0F").as_deref(),
            Some("AA:BB:CC:DD:EE:0F")
        );
        assert_eq!(address_of("/org/bluez/hci0"), None);
    }

    /// Talks to the real bluetoothd: `cargo test -p fileshare-bluetooth --
    /// --ignored live_`.
    #[tokio::test]
    #[ignore]
    async fn live_adapter_devices_and_registrations() {
        let radio = Bluez::radio().await.expect("system bus");
        let adapter = radio.adapter().await.expect("adapter");
        println!("adapter: {adapter:?}");
        for d in radio.devices(None).await.expect("devices") {
            println!("device: {d:?}");
        }
        let (tx, _rx) = mpsc::channel(1);
        let guard = radio.listen(tx).await.expect("listen");
        let ble = BluezBeacon
            .start(Arc::new(Shared::default()))
            .await
            .expect("advertise");
        tokio::time::sleep(Duration::from_secs(2)).await;
        drop((guard, ble));
    }

    /// With FileShare open on another device: prints what is found.
    #[tokio::test]
    #[ignore]
    async fn live_finds_devices_nearby() {
        use crate::ble::BleDiscovery;
        use fileshare_core::{
            discovery::{Discovery, PeerRecord},
            store::now_secs,
            Identity,
        };
        let id = Identity::generate();
        let ble = BleDiscovery::new(id.clone(), Arc::new(BluezBeacon), Arc::default());
        let record = PeerRecord {
            peer: id.peer_id(),
            seq: 1,
            expires_at: now_secs() + 600,
            name: Some("FileShare live test".into()),
            handle: None,
            addresses: vec![],
        };
        ble.publish(&record.sign(&id).unwrap()).await.unwrap();
        let (shut, shut_rx) = tokio::sync::watch::channel(false);
        let running = tokio::spawn(ble.clone().run(|| true, shut_rx));
        for second in 0..40 {
            tokio::time::sleep(Duration::from_secs(1)).await;
            let found: Vec<_> = ble.nearby().await.unwrap();
            let names = found.iter().map(|s| s.verify(now_secs()).unwrap().name);
            println!(
                "{second} s: {:?} {:?}",
                ble.state(),
                names.collect::<Vec<_>>()
            );
        }
        shut.send(true).unwrap();
        running.await.unwrap();
    }
}
