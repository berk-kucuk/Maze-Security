package com.maze.security.domain.scanner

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
import org.json.JSONObject
import java.net.InetAddress

/**
 * Queries Shodan's free InternetDB (no API key) for everything Shodan already
 * knows about an IP: open ports, detected CPEs, known CVEs, hostnames and tags.
 * A fast, powerful recon shortcut — root-free.
 */
class ShodanDbScanner : ScannerEngine {
    override val tool = ToolType.SHODAN_DB

    override fun run(target: Target, config: ScanConfig): Flow<ScanEvent> = flow {
        val start = System.currentTimeMillis()
        emit(ScanEvent.Started)
        val host = target.hostForTools.substringAfter("://").substringBefore('/').substringBefore(':')
        val ip = runCatching { InetAddress.getByName(host).hostAddress }.getOrNull()
        if (ip == null) { emit(ScanEvent.Failed("Cannot resolve $host")); return@flow }
        emit(ScanEvent.Line("Querying Shodan InternetDB for $ip …", LineStream.SYSTEM))

        val res = ReconHttp.get("https://internetdb.shodan.io/$ip", timeoutMs = 12000)
        if (res == null) { emit(ScanEvent.Failed("Request failed")); return@flow }
        if (res.code == 404) {
            emit(ScanEvent.Line("No Shodan data for $ip (not indexed).", LineStream.SYSTEM))
            emit(ScanEvent.Completed(0, System.currentTimeMillis() - start)); return@flow
        }
        val json = runCatching { JSONObject(res.body) }.getOrNull()
        if (json == null) { emit(ScanEvent.Failed("Bad response (${res.code})")); return@flow }

        fun arr(key: String) = json.optJSONArray(key)?.let { a -> (0 until a.length()).map { a.get(it).toString() } } ?: emptyList()
        val ports = arr("ports"); val vulns = arr("vulns"); val cpes = arr("cpes")
        val hostnames = arr("hostnames"); val tags = arr("tags")

        if (hostnames.isNotEmpty()) {
            emit(ScanEvent.Line("Hostnames: ${hostnames.joinToString(", ")}", LineStream.STDOUT))
            emit(ScanEvent.FindingFound(Finding(tool.id, "Hostnames", hostnames.joinToString(", "), Severity.INFO)))
        }
        if (ports.isNotEmpty()) {
            emit(ScanEvent.Line("Open ports: ${ports.joinToString(", ")}", LineStream.STDERR))
            emit(ScanEvent.FindingFound(Finding(tool.id, "${ports.size} open port(s)", ports.joinToString(", "), Severity.MEDIUM)))
        }
        if (tags.isNotEmpty()) emit(ScanEvent.Line("Tags: ${tags.joinToString(", ")}", LineStream.STDOUT))
        cpes.forEach { emit(ScanEvent.Line("CPE: $it", LineStream.STDOUT)) }
        if (vulns.isNotEmpty()) {
            emit(ScanEvent.Line("[!] Known CVEs (${vulns.size}):", LineStream.STDERR))
            vulns.sorted().forEach {
                emit(ScanEvent.Line("    $it", LineStream.STDERR))
                emit(ScanEvent.FindingFound(Finding(tool.id, "CVE: $it", "Reported by Shodan for $ip", Severity.HIGH)))
            }
        } else emit(ScanEvent.Line("No CVEs reported by Shodan.", LineStream.STDOUT))

        if (ports.isEmpty() && hostnames.isEmpty() && vulns.isEmpty())
            emit(ScanEvent.Line("Shodan has no notable data for $ip.", LineStream.SYSTEM))
        emit(ScanEvent.Completed(0, System.currentTimeMillis() - start))
    }.flowOn(Dispatchers.IO)
}
