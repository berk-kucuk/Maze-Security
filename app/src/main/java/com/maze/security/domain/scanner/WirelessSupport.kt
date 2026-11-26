package com.maze.security.domain.scanner

import android.Manifest
import android.annotation.SuppressLint
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.net.wifi.WifiManager
import android.os.Build
import androidx.core.content.ContextCompat
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withTimeoutOrNull

/** Shared helpers for the root-free wireless scanners (WiFi + Bluetooth). */
internal object WirelessSupport {

    fun hasPermission(context: Context, permission: String): Boolean =
        ContextCompat.checkSelfPermission(context, permission) == PackageManager.PERMISSION_GRANTED

    /** Permissions a WiFi scan needs on this API level. */
    fun missingWifiPermissions(context: Context): List<String> {
        val needed = mutableListOf(Manifest.permission.ACCESS_FINE_LOCATION)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            needed += Manifest.permission.NEARBY_WIFI_DEVICES
        }
        return needed.filterNot { hasPermission(context, it) }
    }

    /** Permissions a Bluetooth/BLE scan needs on this API level. */
    fun missingBtScanPermissions(context: Context): List<String> {
        val needed = mutableListOf<String>()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            needed += Manifest.permission.BLUETOOTH_SCAN
        } else {
            needed += Manifest.permission.ACCESS_FINE_LOCATION
        }
        return needed.filterNot { hasPermission(context, it) }
    }

    /** Permissions needed to open a GATT connection. */
    fun missingBtConnectPermissions(context: Context): List<String> {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S &&
            !hasPermission(context, Manifest.permission.BLUETOOTH_CONNECT)
        ) {
            return listOf(Manifest.permission.BLUETOOTH_CONNECT)
        }
        return emptyList()
    }

    /** Derive the WiFi channel number from a frequency in MHz. */
    fun channelForFrequency(freqMhz: Int): Int = when {
        freqMhz == 2484 -> 14
        freqMhz in 2412..2472 -> (freqMhz - 2407) / 5      // 2.4 GHz ch 1-13
        freqMhz in 5160..5885 -> (freqMhz - 5000) / 5       // 5 GHz
        freqMhz in 5955..7115 -> (freqMhz - 5950) / 5       // 6 GHz (WiFi 6E)
        else -> -1
    }

    fun band(freqMhz: Int): String = when {
        freqMhz < 2500 -> "2.4GHz"
        freqMhz in 5000..5900 -> "5GHz"
        freqMhz >= 5955 -> "6GHz"
        else -> "?"
    }

    data class WifiSecurity(
        val label: String,
        val isOpen: Boolean,
        val isWep: Boolean,
        val isWpa3: Boolean,
        val enterprise: Boolean,
        val wps: Boolean,
        val pmf: Boolean
    )

    /** Parse a [ScanResult.capabilities] string into a structured verdict. */
    fun parseCapabilities(caps: String): WifiSecurity {
        val c = caps.uppercase()
        val wep = c.contains("WEP")
        val sae = c.contains("SAE") || c.contains("WPA3")
        val rsn = c.contains("RSN") || c.contains("WPA2")
        val wpa1 = Regex("WPA(?![23])").containsMatchIn(c) && !rsn
        val owe = c.contains("OWE")
        val enterprise = c.contains("EAP")
        val wps = c.contains("WPS")
        val pmf = c.contains("MFPR") || c.contains("MFPC")
        val isOpen = !wep && !sae && !rsn && !wpa1 && !owe
        val label = when {
            sae && rsn -> "WPA3/WPA2"
            sae -> "WPA3"
            rsn && enterprise -> "WPA2-Enterprise"
            rsn -> "WPA2"
            wpa1 -> "WPA"
            wep -> "WEP"
            owe -> "OWE (open)"
            else -> "OPEN"
        }
        return WifiSecurity(label, isOpen, wep, sae, enterprise, wps, pmf)
    }

    private val companyIds = mapOf(
        0x004C to "Apple", 0x0006 to "Microsoft", 0x00E0 to "Google",
        0x0075 to "Samsung", 0x0157 to "Huawei", 0x038F to "Xiaomi",
        0x0059 to "Nordic", 0x0499 to "Ruuvi", 0x02E5 to "Espressif",
        0x0001 to "Ericsson", 0x000D to "Texas Instruments", 0x0078 to "Nike"
    )

    /** Best-effort BLE manufacturer name from the little-endian company id prefix. */
    fun manufacturerName(data: ByteArray?): String? {
        if (data == null || data.size < 2) return null
        val id = (data[0].toInt() and 0xff) or ((data[1].toInt() and 0xff) shl 8)
        return companyIds[id] ?: "0x%04X".format(id)
    }

    /** Trigger a WiFi scan and wait (bounded) for the results-available broadcast. */
    @SuppressLint("MissingPermission")
    suspend fun triggerWifiScan(context: Context, wifi: WifiManager) {
        val app = context.applicationContext
        var receiver: BroadcastReceiver? = null
        try {
            withTimeoutOrNull(8_000) {
                suspendCancellableCoroutine<Unit> { cont ->
                    receiver = object : BroadcastReceiver() {
                        override fun onReceive(c: Context?, i: Intent?) {
                            if (cont.isActive) cont.resumeWith(Result.success(Unit))
                        }
                    }
                    app.registerReceiver(receiver, IntentFilter(WifiManager.SCAN_RESULTS_AVAILABLE_ACTION))
                    @Suppress("DEPRECATION")
                    val ok = runCatching { wifi.startScan() }.getOrDefault(false)
                    if (!ok && cont.isActive) cont.resumeWith(Result.success(Unit)) // throttled: use cache
                    cont.invokeOnCancellation { runCatching { app.unregisterReceiver(receiver) } }
                }
            }
        } finally {
            runCatching { receiver?.let { app.unregisterReceiver(it) } }
        }
    }
}
