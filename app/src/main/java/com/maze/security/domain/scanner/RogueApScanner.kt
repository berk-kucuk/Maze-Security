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
 * Looks for evil-twin / rogue-AP signatures in the nearby WiFi set: the same
 * SSID advertised by multiple BSSIDs, an SSID offered with mixed encryption
 * (a classic karma/twin trick), and hidden SSIDs. Root-free, passive.
 */
class RogueApScanner(private val context: Context) : ScannerEngine {
    override val tool = ToolType.ROGUE_AP

    @SuppressLint("MissingPermission")
    override fun run(target: Target, config: ScanConfig): Flow<ScanEvent> = flow {
        val start = System.currentTimeMillis()
        emit(ScanEvent.Started)

        val missing = WirelessSupport.missingWifiPermissions(context)
        if (missing.isNotEmpty()) {
            emit(ScanEvent.Failed("Grant ${missing.joinToString()} to scan WiFi.")); return@flow
        }
        val wifi = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
        if (wifi == null) { emit(ScanEvent.Failed("WiFi service unavailable")); return@flow }

        WirelessSupport.triggerWifiScan(context, wifi)
        val results = runCatching { wifi.scanResults }.getOrDefault(emptyList())
        if (results.isEmpty()) {
            emit(ScanEvent.Line("No networks (enable WiFi + Location services).", LineStream.SYSTEM))
            emit(ScanEvent.Completed(0, System.currentTimeMillis() - start)); return@flow
        }

        @Suppress("DEPRECATION")
        fun ssid(r: ScanResult) = (r.SSID ?: "").removePrefix("\"").removeSuffix("\"")

        val named = results.filter { ssid(it).isNotEmpty() }
        val bySsid = named.groupBy { ssid(it) }
        var flagged = 0

        emit(ScanEvent.Line("Analysing ${results.size} APs across ${bySsid.size} SSID(s)…", LineStream.SYSTEM))

        // Duplicate BSSIDs under one SSID
        for ((name, aps) in bySsid) {
            if (aps.size < 2) continue
            flagged++
            emit(ScanEvent.Line("[!] '$name' seen on ${aps.size} BSSIDs:", LineStream.STDERR))
            aps.sortedByDescending { it.level }.forEach {
                emit(ScanEvent.Line("      ${it.BSSID}  ${it.level} dBm  ${WirelessSupport.parseCapabilities(it.capabilities).label}", LineStream.STDOUT))
            }
            val secs = aps.map { WirelessSupport.parseCapabilities(it.capabilities).label }.toSet()
            val sev = if (secs.size > 1) Severity.HIGH else Severity.MEDIUM
            val note = if (secs.size > 1) "MIXED encryption ${secs.joinToString("/")} — strong evil-twin signal" else "multiple BSSIDs (could be mesh/repeater or twin)"
            emit(ScanEvent.FindingFound(Finding(tool.id, "Possible rogue AP: $name", note, sev)))
        }

        // Hidden SSIDs
        val hidden = results.count { ssid(it).isEmpty() }
        if (hidden > 0) {
            emit(ScanEvent.Line("[i] $hidden hidden-SSID beacon(s) present.", LineStream.STDOUT))
            emit(ScanEvent.FindingFound(Finding(tool.id, "Hidden SSID(s)", "$hidden AP(s) broadcast no SSID", Severity.LOW)))
        }

        if (flagged == 0) emit(ScanEvent.Line("No duplicate-SSID / evil-twin signatures found.", LineStream.SYSTEM))
        emit(ScanEvent.Completed(0, System.currentTimeMillis() - start))
    }.flowOn(Dispatchers.IO)
}
