package com.maze.security.domain.scanner

import android.annotation.SuppressLint
import android.content.Context
import android.net.wifi.ScanResult
import android.net.wifi.WifiManager
import com.maze.security.domain.model.Finding
import com.maze.security.domain.model.LineStream
import com.maze.security.domain.model.ScanConfig
import com.maze.security.domain.model.ScanEvent
import com.maze.security.domain.model.Severity
import com.maze.security.domain.model.Target
import com.maze.security.domain.model.ToolType
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.flowOn

/**
 * Lists nearby access points and audits their security, root-free, via the
 * Android [WifiManager]. No monitor mode / injection is possible without root;
 * this is passive recon over the OS scan cache.
 */
class WifiScanScanner(private val context: Context) : ScannerEngine {
    override val tool = ToolType.WIFI_SCAN

    @SuppressLint("MissingPermission")
    override fun run(target: Target, config: ScanConfig): Flow<ScanEvent> = flow {
        val start = System.currentTimeMillis()
        emit(ScanEvent.Started)

        val missing = WirelessSupport.missingWifiPermissions(context)
        if (missing.isNotEmpty()) {
            emit(ScanEvent.Line("Missing permission(s): ${missing.joinToString()}", LineStream.SYSTEM))
            emit(ScanEvent.Failed("Grant location / nearby-devices permission to scan WiFi."))
            return@flow
        }

        val wifi = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
        if (wifi == null) { emit(ScanEvent.Failed("WiFi service unavailable")); return@flow }
        if (!wifi.isWifiEnabled) {
            emit(ScanEvent.Line("WiFi is OFF. Enable WiFi (and Location services) then rescan.", LineStream.SYSTEM))
        }

        emit(ScanEvent.Line("Requesting scan… (Android throttles to ~4 scans / 2 min)", LineStream.SYSTEM))
        WirelessSupport.triggerWifiScan(context, wifi)

        val results = runCatching { wifi.scanResults }.getOrDefault(emptyList())
            .sortedByDescending { it.level }
        if (results.isEmpty()) {
            emit(ScanEvent.Line("No networks (ensure Location services are ON).", LineStream.SYSTEM))
            emit(ScanEvent.Completed(0, System.currentTimeMillis() - start)); return@flow
        }

        emit(ScanEvent.Line("Found ${results.size} access point(s):", LineStream.SYSTEM))
        emit(ScanEvent.Line("RSSI  CH/BAND   SECURITY          BSSID              SSID", LineStream.STDOUT))
        for (r in results) {
            val sec = WirelessSupport.parseCapabilities(r.capabilities)
            val ssid = ssidOf(r).ifEmpty { "<hidden>" }
            val ch = WirelessSupport.channelForFrequency(r.frequency)
            val chBand = "${if (ch >= 0) ch else "?"}/${WirelessSupport.band(r.frequency)}"
            val flags = buildString {
                if (sec.wps) append(" +WPS")
                if (!sec.pmf && !sec.isOpen) append(" -PMF")
            }
            emit(ScanEvent.Line(
                "%4d  %-8s %-16s %-17s %s%s".format(r.level, chBand, sec.label, r.BSSID, ssid, flags),
                if (sec.isOpen || sec.isWep) LineStream.STDERR else LineStream.STDOUT
            ))

            when {
                sec.isOpen -> emit(find("Open network: $ssid", "No encryption (${r.BSSID}, $chBand)", Severity.HIGH))
                sec.isWep -> emit(find("WEP network: $ssid", "WEP is broken; trivially crackable (${r.BSSID})", Severity.HIGH))
            }
            if (sec.wps && !sec.isOpen)
                emit(find("WPS enabled: $ssid", "WPS advertised on ${r.BSSID}; PIN attacks possible (needs root/HW)", Severity.MEDIUM))
            if (!sec.pmf && !sec.isOpen && !sec.isWep)
                emit(find("No PMF: $ssid", "802.11w not enforced on ${r.BSSID}; deauth-prone", Severity.LOW))
        }

        val open = results.count { WirelessSupport.parseCapabilities(it.capabilities).isOpen }
        val wep = results.count { WirelessSupport.parseCapabilities(it.capabilities).isWep }
        val wpa3 = results.count { WirelessSupport.parseCapabilities(it.capabilities).isWpa3 }
        emit(ScanEvent.Line("Summary: $open open, $wep WEP, $wpa3 WPA3 of ${results.size} APs.", LineStream.SYSTEM))
        emit(ScanEvent.Completed(0, System.currentTimeMillis() - start))
    }.flowOn(Dispatchers.IO)

    private fun find(title: String, detail: String, sev: Severity) =
        ScanEvent.FindingFound(Finding(tool.id, title, detail, sev))

    @Suppress("DEPRECATION")
    private fun ssidOf(r: ScanResult): String =
        (r.SSID ?: "").removePrefix("\"").removeSuffix("\"")
}
