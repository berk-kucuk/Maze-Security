package com.maze.security.domain.scanner

import android.annotation.SuppressLint
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCallback
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.content.Context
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
import java.util.ArrayDeque

/**
 * Connects to a BLE peripheral by MAC, enumerates its GATT table, reads every
 * readable characteristic (serialised — BLE allows one op at a time), and can
 * write a hex payload to a chosen characteristic. Root-free active probing of
 * unprotected BLE devices. The MAC and (optional) write payload come from the
 * scan config.
 */
class BleGattScanner(private val context: Context) : ScannerEngine {
    override val tool = ToolType.BLE_GATT

    private val connectTimeoutSec = 25L

    @SuppressLint("MissingPermission")
    override fun run(target: Target, config: ScanConfig): Flow<ScanEvent> = callbackFlow {
        val start = System.currentTimeMillis()
        trySend(ScanEvent.Started)

        val mac = target.hostForTools.trim().uppercase()
        if (!Regex("^([0-9A-F]{2}:){5}[0-9A-F]{2}$").matches(mac)) {
            trySend(ScanEvent.Failed("Enter a BLE MAC like AA:BB:CC:DD:EE:FF (from the BT scanner).")); close(); return@callbackFlow
        }
        val missing = WirelessSupport.missingBtConnectPermissions(context)
        if (missing.isNotEmpty()) {
            trySend(ScanEvent.Failed("Grant ${missing.joinToString()} to connect.")); close(); return@callbackFlow
        }
        val adapter = (context.applicationContext.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager)?.adapter
        if (adapter == null || !adapter.isEnabled) {
            trySend(ScanEvent.Failed("Bluetooth is off/unavailable.")); close(); return@callbackFlow
        }
        val device = runCatching { adapter.getRemoteDevice(mac) }.getOrNull()
        if (device == null) { trySend(ScanEvent.Failed("Invalid MAC")); close(); return@callbackFlow }

        // Optional write target parsed up front.
        val writeBytes = parseHex(config.gattWriteHex)
        val writeUuid = config.gattWriteUuid.trim().lowercase().ifEmpty { null }
        if (config.gattWriteHex.isNotBlank() && writeBytes == null)
            trySend(ScanEvent.Line("Ignoring malformed write payload '${config.gattWriteHex}'.", LineStream.SYSTEM))

        trySend(ScanEvent.Line("Connecting to $mac …", LineStream.SYSTEM))
        var gatt: BluetoothGatt? = null
        val readQueue = ArrayDeque<BluetoothGattCharacteristic>()
        var writeTarget: BluetoothGattCharacteristic? = null

        val callback = object : BluetoothGattCallback() {
            override fun onConnectionStateChange(g: BluetoothGatt, status: Int, newState: Int) {
                when (newState) {
                    BluetoothProfile.STATE_CONNECTED -> {
                        trySend(ScanEvent.Line("Connected. Discovering services…", LineStream.SYSTEM))
                        runCatching { g.discoverServices() }
                    }
                    BluetoothProfile.STATE_DISCONNECTED -> {
                        trySend(ScanEvent.Line("Disconnected (status=$status).", LineStream.SYSTEM))
                        trySend(ScanEvent.Completed(status, System.currentTimeMillis() - start)); close()
                    }
                }
            }

            override fun onServicesDiscovered(g: BluetoothGatt, status: Int) {
                if (status != BluetoothGatt.GATT_SUCCESS) {
                    trySend(ScanEvent.Failed("Service discovery failed ($status)")); close(); return
                }
                trySend(ScanEvent.Line("Found ${g.services.size} service(s):", LineStream.SYSTEM))
                for (svc in g.services) {
                    trySend(ScanEvent.Line("┌ service ${svc.uuid}", LineStream.STDOUT))
                    for (ch in svc.characteristics) {
                        val props = decodeProps(ch.properties)
                        trySend(ScanEvent.Line("│   char ${ch.uuid}  [$props]", LineStream.STDOUT))
                        if (ch.properties and BluetoothGattCharacteristic.PROPERTY_READ != 0 && config.gattAutoRead)
                            readQueue.add(ch)
                        if (isWritable(ch)) {
                            trySend(ScanEvent.FindingFound(Finding(tool.id, "Writable characteristic",
                                "${ch.uuid} on ${svc.uuid} accepts writes", Severity.MEDIUM)))
                            if (writeUuid != null && ch.uuid.toString().lowercase() == writeUuid) writeTarget = ch
                        }
                    }
                }
                if (writeUuid != null && writeTarget == null)
                    trySend(ScanEvent.Line("Write target $writeUuid not found or not writable.", LineStream.SYSTEM))
                pump(g)
            }

            @Suppress("DEPRECATION")
            override fun onCharacteristicRead(g: BluetoothGatt, ch: BluetoothGattCharacteristic, status: Int) {
                val v = ch.value
                val tag = if (status == BluetoothGatt.GATT_SUCCESS) "read" else "read(err=$status)"
                trySend(ScanEvent.Line("│     $tag ${ch.uuid} = ${render(v)}", LineStream.STDOUT))
                pump(g)
            }

            override fun onCharacteristicWrite(g: BluetoothGatt, ch: BluetoothGattCharacteristic, status: Int) {
                val ok = status == BluetoothGatt.GATT_SUCCESS
                trySend(ScanEvent.Line("[${if (ok) "+" else "-"}] write ${ch.uuid} -> ${if (ok) "OK" else "status=$status"}", LineStream.STDERR))
                trySend(ScanEvent.FindingFound(Finding(tool.id,
                    if (ok) "Unauthenticated write accepted" else "Write rejected",
                    "${ch.uuid}: payload ${writeBytes?.let { toHex(it) }}", if (ok) Severity.HIGH else Severity.INFO)))
                finish(g)
            }

            /** Drive the serial read queue, then the optional write, then finish. */
            private fun pump(g: BluetoothGatt) {
                while (readQueue.isNotEmpty()) {
                    val ch = readQueue.poll()
                    @Suppress("DEPRECATION")
                    if (runCatching { g.readCharacteristic(ch) }.getOrDefault(false)) return // wait for callback
                    // immediate failure to queue the read: skip and continue
                }
                val wt = writeTarget
                if (wt != null && writeBytes != null) {
                    trySend(ScanEvent.Line("Writing ${toHex(writeBytes)} to ${wt.uuid} …", LineStream.SYSTEM))
                    wt.writeType = if (wt.properties and BluetoothGattCharacteristic.PROPERTY_WRITE != 0)
                        BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT
                    else BluetoothGattCharacteristic.WRITE_TYPE_NO_RESPONSE
                    @Suppress("DEPRECATION") wt.value = writeBytes
                    @Suppress("DEPRECATION")
                    val started = runCatching { g.writeCharacteristic(wt) }.getOrDefault(false)
                    if (!started) { trySend(ScanEvent.Line("writeCharacteristic() rejected locally.", LineStream.SYSTEM)); finish(g) }
                    return // wait for onCharacteristicWrite
                }
                finish(g)
            }

            private fun finish(g: BluetoothGatt) {
                trySend(ScanEvent.Line("Done.", LineStream.SYSTEM))
                trySend(ScanEvent.Completed(0, System.currentTimeMillis() - start))
                runCatching { g.disconnect() }
                close()
            }
        }

        gatt = runCatching { device.connectGatt(context.applicationContext, false, callback) }.getOrNull()
        if (gatt == null) { trySend(ScanEvent.Failed("connectGatt failed")); close(); return@callbackFlow }

        val ticker = launch {
            delay(connectTimeoutSec * 1000)
            trySend(ScanEvent.Line("Timed out after ${connectTimeoutSec}s.", LineStream.SYSTEM))
            trySend(ScanEvent.Completed(-1, System.currentTimeMillis() - start)); close()
        }

        awaitClose {
            ticker.cancel()
            runCatching { gatt?.disconnect() }
            runCatching { gatt?.close() }
        }
    }.flowOn(Dispatchers.IO)

    private fun isWritable(ch: BluetoothGattCharacteristic): Boolean =
        ch.properties and (BluetoothGattCharacteristic.PROPERTY_WRITE or
            BluetoothGattCharacteristic.PROPERTY_WRITE_NO_RESPONSE) != 0

    private fun decodeProps(p: Int): String = buildList {
        if (p and BluetoothGattCharacteristic.PROPERTY_READ != 0) add("READ")
        if (p and BluetoothGattCharacteristic.PROPERTY_WRITE != 0) add("WRITE")
        if (p and BluetoothGattCharacteristic.PROPERTY_WRITE_NO_RESPONSE != 0) add("WRITE_NR")
        if (p and BluetoothGattCharacteristic.PROPERTY_NOTIFY != 0) add("NOTIFY")
        if (p and BluetoothGattCharacteristic.PROPERTY_INDICATE != 0) add("INDICATE")
        if (p and BluetoothGattCharacteristic.PROPERTY_SIGNED_WRITE != 0) add("SIGNED_WRITE")
    }.joinToString(",").ifEmpty { "—" }

    private fun parseHex(s: String): ByteArray? {
        val clean = s.trim().replace(" ", "").replace("0x", "", ignoreCase = true)
        if (clean.isEmpty() || clean.length % 2 != 0 || !clean.matches(Regex("[0-9a-fA-F]+"))) return null
        return ByteArray(clean.length / 2) { ((clean[it * 2].digitToInt(16) shl 4) or clean[it * 2 + 1].digitToInt(16)).toByte() }
    }

    private fun toHex(b: ByteArray): String = b.joinToString("") { "%02x".format(it) }

    private fun render(v: ByteArray?): String {
        if (v == null || v.isEmpty()) return "<empty>"
        val ascii = v.map { if (it in 32..126) it.toInt().toChar() else '.' }.joinToString("")
        return "${toHex(v)}  \"$ascii\""
    }
}
