//! Core Bluetooth: serve the record as a GATT peripheral, find and read
//! other FileShare devices as a central, and open L2CAP channels as either.
//! Everything runs on one serial dispatch queue; the delegate is only
//! touched there.

use crate::{
    ble::{Beacon, Health, Running, Shared, RECORD_UUID, SERVICE_UUID},
    link::Opened,
};
use async_trait::async_trait;
use dispatch2::{DispatchQueue, DispatchRetained};
use objc2::{
    define_class, msg_send,
    rc::Retained,
    runtime::{AnyObject, ProtocolObject},
    AllocAnyThread, DefinedClass, Message,
};
use objc2_core_bluetooth::{
    CBATTError, CBATTRequest, CBAdvertisementDataServiceUUIDsKey, CBAttributePermissions,
    CBCentralManager, CBCentralManagerDelegate, CBCentralManagerOptionShowPowerAlertKey,
    CBCentralManagerScanOptionAllowDuplicatesKey, CBCharacteristic, CBCharacteristicProperties,
    CBL2CAPChannel, CBManager, CBManagerAuthorization, CBManagerState, CBMutableCharacteristic,
    CBMutableService, CBPeripheral, CBPeripheralDelegate, CBPeripheralManager,
    CBPeripheralManagerDelegate, CBPeripheralManagerOptionShowPowerAlertKey, CBService, CBUUID,
};
use objc2_foundation::{
    ns_string, NSArray, NSBundle, NSData, NSDictionary, NSError, NSNumber, NSObject,
    NSObjectProtocol, NSString, NSUUID,
};
use std::{
    cell::{OnceCell, RefCell},
    collections::HashMap,
    io,
    os::fd::{AsRawFd, BorrowedFd, OwnedFd},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::sync::oneshot;

/// Reads at once, and how long one may take before it's given up.
const READS: usize = 2;
const READ_FOR: Duration = Duration::from_secs(15);
/// How long opening a channel may take. Less than the engine gives a dial.
const OPEN_FOR: Duration = Duration::from_secs(9);

struct Ivars {
    shared: Arc<Shared>,
    service: Retained<CBUUID>,
    record: Retained<CBUUID>,
    /// The central's last state.
    state: Arc<Mutex<CBManagerState>>,
    central: OnceCell<Retained<CBCentralManager>>,
    /// Devices being read, by Core Bluetooth's identifier for them.
    reading: RefCell<HashMap<String, (Retained<CBPeripheral>, Instant)>>,
    /// Channels being opened, the same way.
    opening: RefCell<HashMap<String, Opening>>,
    queue: DispatchRetained<DispatchQueue>,
}

struct Opening {
    peripheral: Retained<CBPeripheral>,
    psm: u16,
    /// Dropped when it fails.
    done: oneshot::Sender<Finish>,
}

/// Finishes a link inside the async runtime.
type Finish = Box<dyn FnOnce() -> io::Result<Opened> + Send>;

/// An open channel, and the socket the system moves its bytes through.
struct Channel {
    fd: OwnedFd,
    channel: Retained<CBL2CAPChannel>,
    /// The device, when we connected to it: released, the connection ends.
    peripheral: Option<Retained<CBPeripheral>>,
}

impl Channel {
    fn new(channel: &CBL2CAPChannel) -> io::Result<Self> {
        #[link(name = "CoreFoundation", kind = "framework")]
        extern "C" {
            static kCFStreamPropertySocketNativeHandle: &'static NSString;
        }
        // The channel's two streams are the ends of one socket. Used as such
        // they need no run loop.
        let fd = unsafe { channel.inputStream() }
            .and_then(|s| s.propertyForKey(unsafe { kCFStreamPropertySocketNativeHandle }))
            .and_then(|v| v.downcast::<NSData>().ok())
            .and_then(|d| Some(i32::from_ne_bytes(d.to_vec().try_into().ok()?)))
            .filter(|fd| *fd >= 0)
            .ok_or_else(|| io::Error::other("the channel has no socket"))?;
        // SAFETY: the channel keeps its descriptor open; this one is ours.
        let fd = unsafe { BorrowedFd::borrow_raw(fd) }.try_clone_to_owned()?;
        let on: libc::c_int = 1;
        // SAFETY: a valid descriptor and option. Writing to a channel that
        // closed is an error then, not a signal that ends the app.
        unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_NOSIGPIPE,
                (&raw const on).cast(),
                size_of::<libc::c_int>() as _,
            )
        };
        Ok(Self {
            fd,
            channel: channel.retain(),
            peripheral: None,
        })
    }
}

/// What an open link needs kept. The connection made for it ends with it.
struct Held {
    queue: DispatchRetained<DispatchQueue>,
    on_queue: Option<OnQueue<(Retained<CBL2CAPChannel>, Option<Hold>)>>,
}

type Hold = (Retained<Delegate>, Retained<CBPeripheral>);

impl Drop for Held {
    fn drop(&mut self) {
        let Some(held) = self.on_queue.take() else {
            return;
        };
        self.queue.exec_async(move || {
            let held = held;
            if let (_, Some((delegate, peripheral))) = &held.0 {
                delegate.hang_up(peripheral);
            }
        });
    }
}

define_class!(
    // SAFETY: NSObject has no subclassing requirements and Delegate has no
    // Drop impl.
    #[unsafe(super(NSObject))]
    #[name = "FileShareBluetoothDelegate"]
    #[ivars = Ivars]
    struct Delegate;

    unsafe impl NSObjectProtocol for Delegate {}

    unsafe impl CBPeripheralManagerDelegate for Delegate {
        #[unsafe(method(peripheralManagerDidUpdateState:))]
        fn peripheral_manager_did_update_state(&self, manager: &CBPeripheralManager) {
            if unsafe { manager.state() } == CBManagerState::PoweredOn {
                self.serve(manager);
            } else {
                self.ivars().shared.links.set_psm(None);
            }
        }

        #[unsafe(method(peripheralManager:didPublishL2CAPChannel:error:))]
        fn did_publish_channel(
            &self,
            _manager: &CBPeripheralManager,
            psm: u16,
            error: Option<&NSError>,
        ) {
            match error {
                None => self.ivars().shared.links.set_psm(Some(psm)),
                Some(e) => {
                    tracing::warn!(error = %e.localizedDescription(), "can't take links over Bluetooth")
                }
            }
        }

        #[unsafe(method(peripheralManager:didOpenL2CAPChannel:error:))]
        fn peer_opened_channel(
            &self,
            _manager: &CBPeripheralManager,
            channel: Option<&CBL2CAPChannel>,
            _error: Option<&NSError>,
        ) {
            let Some(channel) = channel else { return };
            let Some(peer) = (unsafe { channel.peer() }) else {
                return;
            };
            let id = unsafe { peer.identifier() }.UUIDString().to_string();
            match Channel::new(channel) {
                Ok(c) => (self.ivars().shared.links).accepted(id, self.link(c)),
                Err(e) => tracing::warn!(error = %e, "couldn't take a Bluetooth link"),
            }
        }

        #[unsafe(method(peripheralManager:didAddService:error:))]
        fn did_add_service(
            &self,
            manager: &CBPeripheralManager,
            _service: &CBService,
            error: Option<&NSError>,
        ) {
            if let Some(e) = error {
                tracing::warn!(error = %e.localizedDescription(), "couldn't add the Bluetooth service");
                return;
            }
            let uuids = NSArray::from_slice(&[&*self.ivars().service]);
            let uuids: &AnyObject = &uuids;
            let data = NSDictionary::from_slices(
                &[unsafe { CBAdvertisementDataServiceUUIDsKey }],
                &[uuids],
            );
            unsafe { manager.startAdvertising(Some(&data)) };
        }

        #[unsafe(method(peripheralManager:didReceiveReadRequest:))]
        fn did_receive_read_request(&self, manager: &CBPeripheralManager, request: &CBATTRequest) {
            let value = self.ivars().shared.served().unwrap_or_default();
            let offset = unsafe { request.offset() };
            let result = if offset > value.len() {
                CBATTError::InvalidOffset
            } else {
                unsafe { request.setValue(Some(&NSData::with_bytes(&value[offset..]))) };
                CBATTError::Success
            };
            unsafe { manager.respondToRequest_withResult(request, result) };
        }
    }

    unsafe impl CBCentralManagerDelegate for Delegate {
        #[unsafe(method(centralManagerDidUpdateState:))]
        fn central_manager_did_update_state(&self, central: &CBCentralManager) {
            let state = unsafe { central.state() };
            *self.ivars().state.lock().unwrap() = state;
            if state == CBManagerState::PoweredOn {
                let uuids = NSArray::from_slice(&[&*self.ivars().service]);
                let yes = NSNumber::numberWithBool(true);
                let yes: &AnyObject = &yes;
                // Duplicates, so devices are seen again when due a re-read.
                let options = NSDictionary::from_slices(
                    &[unsafe { CBCentralManagerScanOptionAllowDuplicatesKey }],
                    &[yes],
                );
                unsafe {
                    central.scanForPeripheralsWithServices_options(Some(&uuids), Some(&options))
                };
            } else {
                self.ivars().reading.borrow_mut().clear();
                self.ivars().opening.borrow_mut().clear();
            }
        }

        #[unsafe(method(centralManager:didDiscoverPeripheral:advertisementData:RSSI:))]
        fn did_discover(
            &self,
            central: &CBCentralManager,
            peripheral: &CBPeripheral,
            _data: &NSDictionary<NSString, AnyObject>,
            _rssi: &NSNumber,
        ) {
            let id = id_of(peripheral);
            let mut reading = self.ivars().reading.borrow_mut();
            // Give up on reads that hang: Core Bluetooth never times out.
            reading.retain(|_, (p, since)| {
                let live = since.elapsed() < READ_FOR;
                if !live {
                    unsafe { central.cancelPeripheralConnection(p) };
                }
                live
            });
            if reading.len() >= READS
                || reading.contains_key(&id)
                || !self.ivars().shared.should_read(&id)
            {
                return;
            }
            unsafe {
                peripheral.setDelegate(Some(ProtocolObject::from_ref(self)));
                central.connectPeripheral_options(peripheral, None);
            }
            reading.insert(id, (peripheral.retain(), Instant::now()));
        }

        #[unsafe(method(centralManager:didConnectPeripheral:))]
        fn did_connect(&self, _central: &CBCentralManager, peripheral: &CBPeripheral) {
            if let Some(o) = self.ivars().opening.borrow().get(&id_of(peripheral)) {
                unsafe { peripheral.openL2CAPChannel(o.psm) };
            }
            if !(self.ivars().reading.borrow()).contains_key(&id_of(peripheral)) {
                return;
            }
            let uuids = NSArray::from_slice(&[&*self.ivars().service]);
            unsafe { peripheral.discoverServices(Some(&uuids)) };
        }

        #[unsafe(method(centralManager:didFailToConnectPeripheral:error:))]
        fn did_fail_to_connect(
            &self,
            _central: &CBCentralManager,
            peripheral: &CBPeripheral,
            _error: Option<&NSError>,
        ) {
            self.forget(peripheral);
        }

        #[unsafe(method(centralManager:didDisconnectPeripheral:error:))]
        fn did_disconnect(
            &self,
            _central: &CBCentralManager,
            peripheral: &CBPeripheral,
            _error: Option<&NSError>,
        ) {
            self.forget(peripheral);
        }
    }

    unsafe impl CBPeripheralDelegate for Delegate {
        #[unsafe(method(peripheral:didOpenL2CAPChannel:error:))]
        fn did_open_channel(
            &self,
            peripheral: &CBPeripheral,
            channel: Option<&CBL2CAPChannel>,
            error: Option<&NSError>,
        ) {
            let opening = self.ivars().opening.borrow_mut().remove(&id_of(peripheral));
            let Some(opening) = opening else { return };
            match channel.map(Channel::new) {
                Some(Ok(mut c)) => {
                    c.peripheral = Some(peripheral.retain());
                    // Dropped if nobody waits any more, which hangs up.
                    let _ = opening.done.send(Box::new(self.link(c)));
                    return;
                }
                Some(Err(e)) => tracing::warn!(error = %e, "couldn't use a Bluetooth link"),
                None => {
                    let why = error.map(|e| e.localizedDescription().to_string());
                    tracing::debug!(?why, "couldn't open a Bluetooth link");
                }
            }
            drop(opening);
            self.hang_up(peripheral);
        }

        #[unsafe(method(peripheral:didDiscoverServices:))]
        fn did_discover_services(&self, peripheral: &CBPeripheral, error: Option<&NSError>) {
            let ours = unsafe { peripheral.services() }.and_then(|all| {
                all.iter()
                    .find(|s| same(&*unsafe { s.UUID() }, &self.ivars().service))
            });
            match ours {
                Some(service) if error.is_none() => {
                    let uuids = NSArray::from_slice(&[&*self.ivars().record]);
                    unsafe {
                        peripheral.discoverCharacteristics_forService(Some(&uuids), &service)
                    };
                }
                _ => self.hang_up(peripheral),
            }
        }

        #[unsafe(method(peripheral:didDiscoverCharacteristicsForService:error:))]
        fn did_discover_characteristics(
            &self,
            peripheral: &CBPeripheral,
            service: &CBService,
            error: Option<&NSError>,
        ) {
            let record = unsafe { service.characteristics() }.and_then(|all| {
                all.iter()
                    .find(|c| same(&*unsafe { c.UUID() }, &self.ivars().record))
            });
            match record {
                Some(record) if error.is_none() => unsafe {
                    peripheral.readValueForCharacteristic(&record)
                },
                _ => self.hang_up(peripheral),
            }
        }

        #[unsafe(method(peripheral:didUpdateValueForCharacteristic:error:))]
        fn did_update_value(
            &self,
            peripheral: &CBPeripheral,
            characteristic: &CBCharacteristic,
            error: Option<&NSError>,
        ) {
            if error.is_none() {
                if let Some(value) = unsafe { characteristic.value() } {
                    let id = id_of(peripheral);
                    self.ivars().shared.found(&id, &value.to_vec());
                }
            }
            self.hang_up(peripheral);
        }
    }
);

/// Core Bluetooth's identifier for a device, in place of its address.
fn id_of(peripheral: &CBPeripheral) -> String {
    unsafe { peripheral.identifier() }.UUIDString().to_string()
}

fn same(a: &CBUUID, b: &CBUUID) -> bool {
    let b: &AnyObject = b;
    a.isEqual(Some(b))
}

impl Delegate {
    fn new(
        shared: Arc<Shared>,
        state: Arc<Mutex<CBManagerState>>,
        queue: DispatchRetained<DispatchQueue>,
    ) -> Retained<Self> {
        let uuid = |s: &str| unsafe { CBUUID::UUIDWithString(&NSString::from_str(s)) };
        let this = Self::alloc().set_ivars(Ivars {
            shared,
            service: uuid(SERVICE_UUID),
            record: uuid(RECORD_UUID),
            state,
            central: OnceCell::new(),
            reading: RefCell::default(),
            opening: RefCell::default(),
            queue,
        });
        unsafe { msg_send![super(this), init] }
    }

    /// (Re)publish the service; advertising starts once it's added.
    fn serve(&self, manager: &CBPeripheralManager) {
        unsafe {
            // The engine encrypts and authenticates; Bluetooth's own would
            // ask people to pair.
            manager.publishL2CAPChannelWithEncryption(false);
            manager.removeAllServices();
            let record = CBMutableCharacteristic::initWithType_properties_value_permissions(
                CBMutableCharacteristic::alloc(),
                &self.ivars().record,
                CBCharacteristicProperties::Read,
                // No fixed value: each read asks the delegate.
                None,
                CBAttributePermissions::Readable,
            );
            let service = CBMutableService::initWithType_primary(
                CBMutableService::alloc(),
                &self.ivars().service,
                true,
            );
            let record: Retained<CBCharacteristic> = Retained::into_super(record);
            service.setCharacteristics(Some(&NSArray::from_retained_slice(&[record])));
            manager.addService(&service);
        }
    }

    /// Done with a device, for now: end the connection unless a link is
    /// using it.
    fn hang_up(&self, peripheral: &CBPeripheral) {
        let id = id_of(peripheral);
        self.ivars().reading.borrow_mut().remove(&id);
        let linked = self.ivars().opening.borrow().contains_key(&id)
            || self.ivars().shared.links.is_open(&id);
        if let Some(central) = self.ivars().central.get().filter(|_| !linked) {
            unsafe { central.cancelPeripheralConnection(peripheral) };
        }
    }

    fn link(&self, c: Channel) -> impl FnOnce() -> io::Result<Opened> + Send + 'static {
        let hold = c.peripheral.map(|p| (self.retain(), p));
        let held = Held {
            queue: self.ivars().queue.clone(),
            on_queue: Some(OnQueue((c.channel, hold))),
        };
        let fd = c.fd;
        move || Opened::piped(fd, Some(Box::new(held)))
    }

    /// Opening took too long: Core Bluetooth never gives up by itself.
    fn give_up(&self, id: &str) {
        let opening = self.ivars().opening.borrow_mut().remove(id);
        if let Some(o) = opening {
            self.hang_up(&o.peripheral);
        }
    }

    /// The connection is gone.
    fn forget(&self, peripheral: &CBPeripheral) {
        let id = id_of(peripheral);
        self.ivars().reading.borrow_mut().remove(&id);
        self.ivars().opening.borrow_mut().remove(&id);
    }

    fn open(&self, id: &str, psm: u16, done: oneshot::Sender<Finish>) {
        let Some(central) = self.ivars().central.get() else {
            return;
        };
        let Some(uuid) = NSUUID::from_string(&NSString::from_str(id)) else {
            return;
        };
        let known =
            unsafe { central.retrievePeripheralsWithIdentifiers(&NSArray::from_slice(&[&*uuid])) };
        let Some(peripheral) = known.firstObject() else {
            return;
        };
        let opening = Opening {
            peripheral: peripheral.clone(),
            psm,
            done,
        };
        (self.ivars().opening.borrow_mut()).insert(id.to_string(), opening);
        unsafe {
            peripheral.setDelegate(Some(ProtocolObject::from_ref(self)));
            // Calls back at once when it's connected already.
            central.connectPeripheral_options(&peripheral, None);
        }
    }
}

/// The managers and their delegate. Only touched on `queue`.
struct Managers {
    delegate: Retained<Delegate>,
    peripheral: Retained<CBPeripheralManager>,
}

/// Moves what's only touched on the queue to it.
struct OnQueue<T>(T);
// SAFETY: the value is only used inside blocks run on the serial queue.
unsafe impl<T> Send for OnQueue<T> {}
unsafe impl<T> Sync for OnQueue<T> {}

struct Guard {
    queue: DispatchRetained<DispatchQueue>,
    managers: Option<OnQueue<Managers>>,
    state: Arc<Mutex<CBManagerState>>,
}

#[async_trait]
impl Running for Guard {
    /// The managers follow Bluetooth and the permission by themselves, so
    /// they are never made again: that would ask or warn again.
    fn health(&self) -> Health {
        let why = match *self.state.lock().unwrap() {
            CBManagerState::PoweredOn => return Health::Working,
            _ if asking() => "Allow FileShare to use Bluetooth to find devices nearby",
            CBManagerState::PoweredOff => "Bluetooth is off",
            CBManagerState::Unauthorized => {
                "FileShare isn't allowed to use Bluetooth (see Settings → Privacy → Bluetooth)"
            }
            CBManagerState::Unsupported => "This device doesn't have Bluetooth LE",
            _ => "Bluetooth isn't ready yet",
        };
        Health::Waiting(why.into())
    }

    async fn open(&self, address: &str, psm: u16) -> io::Result<Opened> {
        let (done, opened) = oneshot::channel();
        let on_queue = |work: Box<dyn FnOnce(&Delegate) + Send>| {
            let delegate = (self.managers.as_ref()).map(|m| OnQueue(m.0.delegate.clone()));
            self.queue.exec_async(move || {
                if let Some(d) = delegate {
                    work(&d.0);
                }
            });
        };
        let id = address.to_string();
        on_queue(Box::new(move |d| d.open(&id, psm, done)));
        match tokio::time::timeout(OPEN_FOR, opened).await {
            Ok(Ok(finish)) => finish(),
            Ok(Err(_)) => Err(io::Error::other("the device didn't open a link")),
            Err(_) => {
                let id = address.to_string();
                on_queue(Box::new(move |d| d.give_up(&id)));
                Err(io::ErrorKind::TimedOut.into())
            }
        }
    }
}

/// Whether the user hasn't answered the system's Bluetooth question yet.
fn asking() -> bool {
    let answer = unsafe { CBManager::authorization_class() };
    answer == CBManagerAuthorization::NotDetermined
}

impl Drop for Guard {
    fn drop(&mut self) {
        let Some(managers) = self.managers.take() else {
            return;
        };
        // Stop and release everything on the queue, so no callback runs
        // half-way through.
        self.queue.exec_sync(move || {
            let managers = managers;
            let Managers {
                delegate,
                peripheral,
            } = managers.0;
            unsafe {
                peripheral.stopAdvertising();
                peripheral.removeAllServices();
                if let Some(central) = delegate.ivars().central.get() {
                    central.stopScan();
                    for (p, _) in delegate.ivars().reading.borrow().values() {
                        central.cancelPeripheralConnection(p);
                    }
                    for (_, o) in delegate.ivars().opening.borrow_mut().drain() {
                        central.cancelPeripheralConnection(&o.peripheral);
                    }
                }
            }
        });
    }
}

pub struct CoreBluetooth;

#[async_trait]
impl Beacon for CoreBluetooth {
    async fn start(&self, shared: Arc<Shared>) -> io::Result<Box<dyn Running>> {
        // Without a usage description the system kills the process on
        // first use (a command-line fileshared has none).
        let described = NSBundle::mainBundle()
            .objectForInfoDictionaryKey(ns_string!("NSBluetoothAlwaysUsageDescription"))
            .is_some();
        if !described {
            return Err(io::Error::other(
                "Bluetooth needs the FileShare app here (this program can't ask for it)",
            ));
        }
        let queue = DispatchQueue::new("io.fileshare.bluetooth", None);
        let state = Arc::new(Mutex::new(CBManagerState::Unknown));
        let mut managers = None;
        let slot = OnQueue(&mut managers);
        let shared = OnQueue((shared, state.clone()));
        let on = OnQueue(queue.clone());
        // The first one asks for the permission.
        queue.exec_sync(move || {
            let (slot, shared, queue) = (slot, shared, on.0);
            let (shared, state) = shared.0;
            let delegate = Delegate::new(shared, state, queue.clone());
            // Settings says so when Bluetooth is off; no system alert.
            let no = NSNumber::numberWithBool(false);
            let no: &AnyObject = &no;
            let quiet = |key: &NSString| NSDictionary::from_slices(&[key], &[no]);
            let central = unsafe {
                CBCentralManager::initWithDelegate_queue_options(
                    CBCentralManager::alloc(),
                    Some(ProtocolObject::from_ref(&*delegate)),
                    Some(&queue),
                    Some(&quiet(CBCentralManagerOptionShowPowerAlertKey)),
                )
            };
            let _ = delegate.ivars().central.set(central);
            let peripheral = unsafe {
                CBPeripheralManager::initWithDelegate_queue_options(
                    CBPeripheralManager::alloc(),
                    Some(ProtocolObject::from_ref(&*delegate)),
                    Some(&queue),
                    Some(&quiet(CBPeripheralManagerOptionShowPowerAlertKey)),
                )
            };
            *slot.0 = Some(OnQueue(Managers {
                delegate,
                peripheral,
            }));
        });
        Ok(Box::new(Guard {
            queue,
            managers,
            state,
        }))
    }
}
