package io.fileshare.desktop

import android.Manifest
import android.annotation.SuppressLint
import android.annotation.TargetApi
import android.app.Activity
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCallback
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattServer
import android.bluetooth.BluetoothGattServerCallback
import android.bluetooth.BluetoothGattService
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.bluetooth.BluetoothServerSocket
import android.bluetooth.BluetoothSocket
import android.bluetooth.le.AdvertiseCallback
import android.bluetooth.le.AdvertiseData
import android.bluetooth.le.AdvertiseSettings
import android.bluetooth.le.BluetoothLeAdvertiser
import android.bluetooth.le.BluetoothLeScanner
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.os.ParcelUuid
import android.system.Os
import android.system.OsConstants
import android.util.Log
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.lang.ref.WeakReference
import java.util.UUID
import java.util.concurrent.Callable
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

/**
 * Finding FileShare devices over Bluetooth LE, when turned on in Settings
 * (crates/fileshare-bluetooth): serves this device's signed record from a
 * GATT characteristic, advertises the service, and scans for others,
 * reading each one's record. Rust starts and stops it ([start], [stop]),
 * gives the record to serve ([served]) and keeps the ones read ([found]).
 *
 * Files can go over Bluetooth too, through L2CAP channels (Android 10):
 * Rust opens them ([open]) and gets those others open ([opened]), as a
 * local socket whose other end is pumped here.
 */
@SuppressLint("MissingPermission")
object BleBridge {
    private const val TAG = "FileShareBle"
    private val SERVICE: UUID = UUID.fromString("625bd8b3-5bcd-4551-8eae-e6c071fe214b")
    private val RECORD: UUID = UUID.fromString("625bd8b4-5bcd-4551-8eae-e6c071fe214b")

    /** Reads at once, and how long one may take before it's given up. */
    private const val READS = 2
    private const val READ_FOR_MS = 15_000L

    @JvmStatic external fun served(): ByteArray?
    @JvmStatic external fun shouldRead(address: String): Boolean
    @JvmStatic external fun found(address: String, value: ByteArray)
    @JvmStatic external fun listening(psm: Int)
    @JvmStatic external fun opened(address: String, fd: Int)

    /** The activity on screen, to ask for permissions from. */
    @JvmStatic var activity: WeakReference<Activity>? = null

    private val main = Handler(Looper.getMainLooper())
    private lateinit var app: Context
    private var asked = false

    // Only touched on the main thread.
    private var server: BluetoothGattServer? = null
    private var advertiser: BluetoothLeAdvertiser? = null
    private var scanner: BluetoothLeScanner? = null
    private val reading = HashMap<String, BluetoothGatt>()
    private var channels: BluetoothServerSocket? = null

    /** Devices found, which know whether their address is a random one. */
    private val devices = ConcurrentHashMap<String, BluetoothDevice>()

    private fun needed(): List<String> =
        if (Build.VERSION.SDK_INT >= 31) listOf(
            Manifest.permission.BLUETOOTH_SCAN,
            Manifest.permission.BLUETOOTH_ADVERTISE,
            Manifest.permission.BLUETOOTH_CONNECT,
        ) else listOf(Manifest.permission.ACCESS_FINE_LOCATION)

    private fun <T> onMain(work: () -> T): T {
        if (Looper.myLooper() == Looper.getMainLooper()) return work()
        val task = FutureTask(Callable { work() })
        main.post(task)
        return task.get(5, TimeUnit.SECONDS)
    }

    /** "" once running, otherwise why not. */
    @JvmStatic
    fun start(context: Context): String {
        app = context.applicationContext
        val missing = needed().filter { app.checkSelfPermission(it) != PackageManager.PERMISSION_GRANTED }
        if (missing.isNotEmpty()) {
            // Ask once a run; after that the answer is in system Settings.
            val on = activity?.get()
            if (!asked && on != null) {
                asked = true
                main.post { on.requestPermissions(missing.toTypedArray(), 7301) }
            }
            return if (Build.VERSION.SDK_INT >= 31) "Allow FileShare to find nearby devices (Settings → Apps → FileShare → Permissions)"
            else "Allow FileShare to use location, which Android needs to scan for Bluetooth devices"
        }
        val manager = app.getSystemService(BluetoothManager::class.java) ?: return "This device doesn't have Bluetooth"
        val adapter = manager.adapter ?: return "This device doesn't have Bluetooth"
        if (!adapter.isEnabled) return "Bluetooth is off"
        return try {
            onMain { begin(manager, adapter) }
        } catch (e: Throwable) {
            Log.w(TAG, "starting", e)
            "Bluetooth didn't start: ${e.message ?: e.javaClass.simpleName}"
        }
    }

    /** False once Bluetooth was turned off, which ends everything here. */
    @JvmStatic
    fun running(): Boolean =
        app.getSystemService(BluetoothManager::class.java)?.adapter?.isEnabled == true

    @JvmStatic
    fun stop() {
        try {
            onMain { end() }
        } catch (e: Throwable) {
            Log.w(TAG, "stopping", e)
        }
    }

    private fun begin(manager: BluetoothManager, adapter: BluetoothAdapter): String {
        end()
        val gatt = manager.openGattServer(app, serverCallback) ?: return "Bluetooth didn't start"
        server = gatt
        val service = BluetoothGattService(SERVICE, BluetoothGattService.SERVICE_TYPE_PRIMARY)
        service.addCharacteristic(
            BluetoothGattCharacteristic(
                RECORD,
                BluetoothGattCharacteristic.PROPERTY_READ,
                BluetoothGattCharacteristic.PERMISSION_READ,
            )
        )
        gatt.addService(service)

        val adv = adapter.bluetoothLeAdvertiser
        if (adv == null) {
            end()
            return "This device can't be found over Bluetooth LE"
        }
        adv.startAdvertising(
            AdvertiseSettings.Builder()
                .setAdvertiseMode(AdvertiseSettings.ADVERTISE_MODE_BALANCED)
                .setTxPowerLevel(AdvertiseSettings.ADVERTISE_TX_POWER_MEDIUM)
                .setConnectable(true)
                .build(),
            AdvertiseData.Builder()
                .setIncludeDeviceName(false)
                .addServiceUuid(ParcelUuid(SERVICE))
                .build(),
            advertiseCallback,
        )
        advertiser = adv

        val scan = adapter.bluetoothLeScanner
        if (scan == null) {
            end()
            return "Bluetooth LE scanning isn't available"
        }
        scan.startScan(
            listOf(ScanFilter.Builder().setServiceUuid(ParcelUuid(SERVICE)).build()),
            ScanSettings.Builder().setScanMode(ScanSettings.SCAN_MODE_BALANCED).build(),
            scanCallback,
        )
        scanner = scan
        if (Build.VERSION.SDK_INT >= 29) takeLinks(adapter)
        return ""
    }

    @TargetApi(29)
    private fun takeLinks(adapter: BluetoothAdapter) {
        val socket = try {
            // The engine encrypts and authenticates, so no pairing.
            adapter.listenUsingInsecureL2capChannel()
        } catch (e: Throwable) {
            Log.w(TAG, "can't take links", e)
            return
        }
        channels = socket
        listening(socket.psm)
        thread(name = "ble-links") {
            try {
                while (true) {
                    val link = socket.accept()
                    opened(link.remoteDevice.address, pump(link))
                }
            } catch (_: Throwable) {
                // Closed by end(), or Bluetooth was turned off.
            }
        }
    }

    /** A link to a device found before: a socket's descriptor, or -1. Blocks. */
    @JvmStatic
    fun open(address: String, psm: Int): Int {
        val device = devices[address]
        if (Build.VERSION.SDK_INT < 29 || device == null) return -1
        val link = try {
            device.createInsecureL2capChannel(psm)
        } catch (_: Throwable) {
            return -1
        }
        return try {
            link.connect()
            pump(link)
        } catch (e: Throwable) {
            Log.d(TAG, "couldn't open a link", e)
            try { link.close() } catch (_: Throwable) {}
            -1
        }
    }

    /** Move bytes between [link] and a new socket until either ends. */
    private fun pump(link: BluetoothSocket): Int {
        val (ours, theirs) = ParcelFileDescriptor.createSocketPair()
        fun copy(from: InputStream, to: OutputStream) = thread(name = "ble-link") {
            try {
                from.copyTo(to, 16 * 1024)
            } catch (_: Throwable) {
            }
            try { link.close() } catch (_: Throwable) {}
            // Wakes the other direction: closing alone wouldn't.
            try { Os.shutdown(ours.fileDescriptor, OsConstants.SHUT_RDWR) } catch (_: Throwable) {}
        }
        val inward = copy(link.inputStream, FileOutputStream(ours.fileDescriptor))
        val outward = copy(FileInputStream(ours.fileDescriptor), link.outputStream)
        thread(name = "ble-link-end") {
            inward.join()
            outward.join()
            try { ours.close() } catch (_: Throwable) {}
        }
        return theirs.detachFd()
    }

    private fun end() {
        try { scanner?.stopScan(scanCallback) } catch (_: Throwable) {}
        try { advertiser?.stopAdvertising(advertiseCallback) } catch (_: Throwable) {}
        try { server?.close() } catch (_: Throwable) {}
        try { channels?.close() } catch (_: Throwable) {}
        for (gatt in reading.values) {
            try { gatt.disconnect(); gatt.close() } catch (_: Throwable) {}
        }
        reading.clear()
        devices.clear()
        channels = null
        scanner = null
        advertiser = null
        server = null
    }

    private val serverCallback = object : BluetoothGattServerCallback() {
        override fun onCharacteristicReadRequest(
            device: BluetoothDevice,
            requestId: Int,
            offset: Int,
            characteristic: BluetoothGattCharacteristic,
        ) {
            val gatt = server ?: return
            if (characteristic.uuid != RECORD) {
                gatt.sendResponse(device, requestId, BluetoothGatt.GATT_READ_NOT_PERMITTED, offset, null)
                return
            }
            val value = try { served() } catch (_: Throwable) { null } ?: ByteArray(0)
            if (offset > value.size) {
                gatt.sendResponse(device, requestId, BluetoothGatt.GATT_INVALID_OFFSET, offset, null)
            } else {
                gatt.sendResponse(device, requestId, BluetoothGatt.GATT_SUCCESS, offset, value.copyOfRange(offset, value.size))
            }
        }
    }

    private val advertiseCallback = object : AdvertiseCallback() {
        override fun onStartFailure(errorCode: Int) {
            Log.w(TAG, "advertising failed: $errorCode")
        }
    }

    private val scanCallback = object : ScanCallback() {
        override fun onScanResult(callbackType: Int, result: ScanResult) {
            main.post { consider(result.device) }
        }

        override fun onBatchScanResults(results: MutableList<ScanResult>) {
            main.post { results.forEach { consider(it.device) } }
        }

        override fun onScanFailed(errorCode: Int) {
            Log.w(TAG, "scan failed: $errorCode")
        }
    }

    private fun consider(device: BluetoothDevice) {
        if (scanner == null) return
        val address = device.address
        devices[address] = device
        if (reading.size >= READS || reading.containsKey(address)) return
        if (!(try { shouldRead(address) } catch (_: Throwable) { false })) return
        val gatt = device.connectGatt(app, false, clientCallback, BluetoothDevice.TRANSPORT_LE) ?: return
        reading[address] = gatt
        // Android never gives up on a connection by itself.
        main.postDelayed({ done(gatt) }, READ_FOR_MS)
    }

    private fun done(gatt: BluetoothGatt) {
        val address = gatt.device.address
        if (reading[address] === gatt) reading.remove(address)
        try { gatt.disconnect(); gatt.close() } catch (_: Throwable) {}
    }

    private fun read(gatt: BluetoothGatt, value: ByteArray?, status: Int) {
        if (status == BluetoothGatt.GATT_SUCCESS && value != null && value.isNotEmpty()) {
            try { found(gatt.device.address, value) } catch (_: Throwable) {}
        }
        main.post { done(gatt) }
    }

    private val clientCallback = object : BluetoothGattCallback() {
        override fun onConnectionStateChange(gatt: BluetoothGatt, status: Int, newState: Int) {
            if (status == BluetoothGatt.GATT_SUCCESS && newState == BluetoothProfile.STATE_CONNECTED) {
                // A bigger MTU reads the record in fewer round trips.
                if (!gatt.requestMtu(517)) gatt.discoverServices()
            } else {
                main.post { done(gatt) }
            }
        }

        override fun onMtuChanged(gatt: BluetoothGatt, mtu: Int, status: Int) {
            gatt.discoverServices()
        }

        override fun onServicesDiscovered(gatt: BluetoothGatt, status: Int) {
            val record = gatt.getService(SERVICE)?.getCharacteristic(RECORD)
            if (status != BluetoothGatt.GATT_SUCCESS || record == null || !gatt.readCharacteristic(record)) {
                main.post { done(gatt) }
            }
        }

        @Deprecated("Android 13 calls the one with the value")
        @Suppress("DEPRECATION")
        override fun onCharacteristicRead(gatt: BluetoothGatt, characteristic: BluetoothGattCharacteristic, status: Int) {
            if (Build.VERSION.SDK_INT < 33) read(gatt, characteristic.value, status)
        }

        override fun onCharacteristicRead(
            gatt: BluetoothGatt,
            characteristic: BluetoothGattCharacteristic,
            value: ByteArray,
            status: Int,
        ) {
            read(gatt, value, status)
        }
    }
}
