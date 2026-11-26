package com.maze.security.domain.scanner

import android.annotation.SuppressLint
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothManager
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import com.maze.security.domain.model.Finding
import com.maze.security.domain.model.LineStream
import com.maze.security.domain.model.ScanConfig
import com.maze.security.domain.model.ScanEvent
import com.maze.security.domain.model.Severity
import com.maze.security.domain.model.Target
import com.maze.security.domain.model.ToolType
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.channels.awaitClose
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.callbackFlow
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.launch

/**
 * Discovers nearby Bluetooth Classic and BLE devices, root-free, via the
 * Android Bluetooth stack. Reports name, MAC, RSSI, type, advertised service
 * UUIDs and (for BLE) best-effort manufacturer. No pairing/PIN brute is
 * possible without root; copy a BLE MAC into "BLE GATT Explorer" to go deeper.
 */
class BtScanScanner(private val context: Context) : ScannerEngine {
    override val tool = ToolType.BT_SCAN

    private val scanSeconds = 12L

    @SuppressLint("MissingPermission")
    override fun run(target: Target, config: ScanConfig): Flow<ScanEvent> = callbackFlow {
        val start = System.currentTimeMillis()
        trySend(ScanEvent.Started)

        val missing = WirelessSupport.missingBtScanPermissions(context)
        if (missing.isNotEmpty()) {
            trySend(ScanEvent.Failed("Grant ${missing.joinToString()} to scan Bluetooth."))
            close(); return@callbackFlow
        }
        val manager = context.applicationContext.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
        val adapter = manager?.adapter
        if (adapter == null) { trySend(ScanEvent.Failed("No Bluetooth adapter")); close(); return@callbackFlow }
        if (!adapter.isEnabled) {
            trySend(ScanEvent.Line("Bluetooth is OFF — enable it and rescan.", LineStream.SYSTEM))
            trySend(ScanEvent.Completed(0, System.currentTimeMillis() - start)); close(); return@callbackFlow
        }

        val seen = HashSet<String>()
        fun report(address: String, name: String?, rssi: Int?, kind: String, extra: String) {
            if (!seen.add(address)) return
            val label = name?.takeIf { it.isNotBlank() } ?: "<no name>"
            val r = rssi?.let { "$it dBm" } ?: "—"
            trySend(ScanEvent.Line("[$kind] %-6s %-17s %-20s %s".format(r, address, label, extra), LineStream.STDOUT))
            trySend(ScanEvent.FindingFound(Finding(tool.id, "$kind device: $label",
                "$address ${if (extra.isNotBlank()) "($extra)" else ""}".trim(), Severity.INFO)))
        }

        // --- BLE scan ---
        val leScanner = adapter.bluetoothLeScanner
        val leCallback = object : ScanCallback() {
            override fun onScanResult(callbackType: Int, result: ScanResult) {
                val rec = result.scanRecord
                val uuids = rec?.serviceUuids?.joinToString(",") { it.uuid.toString().take(8) } ?: ""
                val vendor = WirelessSupport.manufacturerName(firstManufacturerData(result))
                val extra = listOfNotNull(
                    vendor?.let { "mfr=$it" },
                    uuids.takeIf { it.isNotEmpty() }?.let { "svc=$it" }
                ).joinToString(" ")
                val name = result.device?.let { safeName(it) } ?: rec?.deviceName
                report(result.device.address, name, result.rssi, "BLE", extra)
            }
        }
        val leSettings = ScanSettings.Builder()
            .setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY)
            .build()
        runCatching { leScanner?.startScan(null, leSettings, leCallback) }
            .onFailure { trySend(ScanEvent.Line("BLE scan unavailable: ${it.message}", LineStream.SYSTEM)) }

        // --- Classic discovery ---
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(c: Context?, intent: Intent?) {
                if (intent?.action != BluetoothDevice.ACTION_FOUND) return
                @Suppress("DEPRECATION")
                val dev = intent.getParcelableExtra<BluetoothDevice>(BluetoothDevice.EXTRA_DEVICE) ?: return
                val rssi = intent.getShortExtra(BluetoothDevice.EXTRA_RSSI, Short.MIN_VALUE).toInt()
                    .takeIf { it != Short.MIN_VALUE.toInt() }
                val cls = dev.bluetoothClass?.majorDeviceClass
                report(dev.address, safeName(dev), rssi, "CLASSIC", cls?.let { "class=0x%X".format(it) } ?: "")
            }
        }
        context.applicationContext.registerReceiver(receiver, IntentFilter(BluetoothDevice.ACTION_FOUND))
        runCatching { adapter.startDiscovery() }

        trySend(ScanEvent.Line("Scanning BLE + Classic for ${scanSeconds}s…", LineStream.SYSTEM))
        val ticker = launch {
            delay(scanSeconds * 1000)
            trySend(ScanEvent.Line("Discovered ${seen.size} device(s).", LineStream.SYSTEM))
            trySend(ScanEvent.Completed(0, System.currentTimeMillis() - start))
            close()
        }

        awaitClose {
            ticker.cancel()
            runCatching { leScanner?.stopScan(leCallback) }
            runCatching { adapter.cancelDiscovery() }
            runCatching { context.applicationContext.unregisterReceiver(receiver) }
        }
    }.flowOn(Dispatchers.IO)

    @SuppressLint("MissingPermission")
    private fun safeName(dev: BluetoothDevice): String? = runCatching { dev.name }.getOrNull()

    private fun firstManufacturerData(result: ScanResult): ByteArray? {
        val msa = result.scanRecord?.manufacturerSpecificData ?: return null
        if (msa.size() == 0) return null
        val id = msa.keyAt(0)
        val bytes = msa.valueAt(0) ?: return null
        // Re-prepend the little-endian company id so manufacturerName can read it.
        return byteArrayOf((id and 0xff).toByte(), ((id shr 8) and 0xff).toByte()) + bytes
    }
}
