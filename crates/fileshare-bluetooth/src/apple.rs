//! Core Bluetooth: serve the record as a GATT peripheral, and find and read
//! other FileShare devices as a central. Everything runs on one serial
//! dispatch queue; the delegate is only touched there.

use crate::{
    ble::{Beacon, Shared, RECORD_UUID, SERVICE_UUID},
    Listening,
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
    CBCentralManager, CBCentralManagerDelegate, CBCentralManagerScanOptionAllowDuplicatesKey,
    CBCharacteristic, CBCharacteristicProperties, CBManagerState, CBMutableCharacteristic,
    CBMutableService, CBPeripheral, CBPeripheralDelegate, CBPeripheralManager,
    CBPeripheralManagerDelegate, CBService, CBUUID,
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
use tokio::sync::oneshot;

/// Reads at once, and how long one may take before it's given up.
const READS: usize = 2;
const READ_FOR: Duration = Duration::from_secs(15);

struct Ivars {
    shared: Arc<Shared>,
    service: Retained<CBUUID>,
    record: Retained<CBUUID>,
    /// The central's first state, for `start` to wait on.
    ready: Mutex<Option<oneshot::Sender<CBManagerState>>>,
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
            if let Some(tx) = self.ivars().ready.lock().unwrap().take() {
                let _ = tx.send(state);
            }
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
                    self.ivars().shared.found(&value.to_vec());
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
    fn new(shared: Arc<Shared>, ready: oneshot::Sender<CBManagerState>) -> Retained<Self> {
        let uuid = |s: &str| unsafe { CBUUID::UUIDWithString(&NSString::from_str(s)) };
        let this = Self::alloc().set_ivars(Ivars {
            shared,
            service: uuid(SERVICE_UUID),
            record: uuid(RECORD_UUID),
            ready: Mutex::new(Some(ready)),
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
struct Running {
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
    running: Option<OnQueue<Running>>,
}

impl Drop for Guard {
    fn drop(&mut self) {
        let Some(running) = self.running.take() else {
            return;
        };
        // Stop and release everything on the queue, so no callback runs
        // half-way through.
        self.queue.exec_sync(move || {
            let running = running;
            let Running {
                delegate,
                peripheral,
            } = running.0;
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
    async fn start(&self, shared: Arc<Shared>) -> io::Result<Listening> {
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
        let (tx, rx) = oneshot::channel();
        let mut running = None;
        let slot = OnQueue(&mut running);
        let shared = OnQueue(shared);
        let on = OnQueue(queue.clone());
        queue.exec_sync(move || {
            let (slot, shared, queue) = (slot, shared, on.0);
            let delegate = Delegate::new(shared.0, tx);
            let central = unsafe {
                CBCentralManager::initWithDelegate_queue(
                    CBCentralManager::alloc(),
                    Some(ProtocolObject::from_ref(&*delegate)),
                    Some(&queue),
                )
            };
            let peripheral = unsafe {
                CBPeripheralManager::initWithDelegate_queue(
                    CBPeripheralManager::alloc(),
                    Some(ProtocolObject::from_ref(&*delegate)),
                    Some(&queue),
                )
            };
            let _ = delegate.ivars().central.set(central);
            *slot.0 = Some(OnQueue(Running {
                delegate,
                peripheral,
            }));
        });
        let guard = Guard { queue, running };
        let state = tokio::time::timeout(Duration::from_secs(5), rx)
            .await
            .map_err(|_| io::Error::other("Bluetooth didn't answer"))?
            .map_err(|_| io::Error::other("Bluetooth didn't answer"))?;
        match state {
            CBManagerState::PoweredOn => Ok(Box::new(guard)),
            CBManagerState::PoweredOff => Err(io::Error::other("Bluetooth is off")),
            CBManagerState::Unauthorized => Err(io::Error::other(
                "FileShare isn't allowed to use Bluetooth (see Settings → Privacy → Bluetooth)",
            )),
            CBManagerState::Unsupported => {
                Err(io::Error::other("This device doesn't have Bluetooth LE"))
            }
            _ => Err(io::Error::other("Bluetooth isn't ready yet")),
        }
    }
}
