//! Core Bluetooth: serve the record as a GATT peripheral, and find and read
//! other FileShare devices as a central. Everything runs on one serial
//! dispatch queue; the delegate is only touched there.

use crate::ble::{Beacon, Health, Running, Shared, RECORD_UUID, SERVICE_UUID};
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
    CBManager, CBManagerAuthorization, CBManagerState, CBMutableCharacteristic, CBMutableService,
    CBPeripheral, CBPeripheralDelegate, CBPeripheralManager, CBPeripheralManagerDelegate,
    CBPeripheralManagerOptionShowPowerAlertKey, CBService, CBUUID,
};
use objc2_foundation::{
    ns_string, NSArray, NSBundle, NSData, NSDictionary, NSError, NSNumber, NSObject,
    NSObjectProtocol, NSString,
};
use std::{
    cell::{OnceCell, RefCell},
    collections::HashMap,
    io,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

/// Reads at once, and how long one may take before it's given up.
const READS: usize = 2;
const READ_FOR: Duration = Duration::from_secs(15);

struct Ivars {
    shared: Arc<Shared>,
    service: Retained<CBUUID>,
    record: Retained<CBUUID>,
    /// The central's last state.
    state: Arc<Mutex<CBManagerState>>,
    central: OnceCell<Retained<CBCentralManager>>,
    /// Devices being read, by Core Bluetooth's identifier for them.
    reading: RefCell<HashMap<String, (Retained<CBPeripheral>, Instant)>>,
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
            let id = unsafe { peripheral.identifier() }.UUIDString().to_string();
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
                    let id = unsafe { peripheral.identifier() }.UUIDString().to_string();
                    self.ivars().shared.found(&id, &value.to_vec());
                }
            }
            self.hang_up(peripheral);
        }
    }
);

fn same(a: &CBUUID, b: &CBUUID) -> bool {
    let b: &AnyObject = b;
    a.isEqual(Some(b))
}

impl Delegate {
    fn new(shared: Arc<Shared>, state: Arc<Mutex<CBManagerState>>) -> Retained<Self> {
        let uuid = |s: &str| unsafe { CBUUID::UUIDWithString(&NSString::from_str(s)) };
        let this = Self::alloc().set_ivars(Ivars {
            shared,
            service: uuid(SERVICE_UUID),
            record: uuid(RECORD_UUID),
            state,
            central: OnceCell::new(),
            reading: RefCell::default(),
        });
        unsafe { msg_send![super(this), init] }
    }

    /// (Re)publish the service; advertising starts once it's added.
    fn serve(&self, manager: &CBPeripheralManager) {
        unsafe {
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

    fn hang_up(&self, peripheral: &CBPeripheral) {
        if let Some(central) = self.ivars().central.get() {
            unsafe { central.cancelPeripheralConnection(peripheral) };
        }
        self.forget(peripheral);
    }

    fn forget(&self, peripheral: &CBPeripheral) {
        let id = unsafe { peripheral.identifier() }.UUIDString().to_string();
        self.ivars().reading.borrow_mut().remove(&id);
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
            let delegate = Delegate::new(shared, state);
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
