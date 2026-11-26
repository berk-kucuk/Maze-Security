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

/**
 * Detects load balancing (lbd-style) by sending repeated requests and looking
 * for variance in Server headers, Date skew and balancer cookies. Root-free.
 */
class LbDetectScanner : ScannerEngine {
    override val tool = ToolType.LB_DETECT

    private val lbCookies = listOf("AWSALB", "AWSALBCORS", "BIGipServer", "SERVERID", "lb", "JSESSIONID", "__cfduid", "ARRAffinity")

    override fun run(target: Target, config: ScanConfig): Flow<ScanEvent> = flow {
        val start = System.currentTimeMillis()
        emit(ScanEvent.Started)
        val host = target.hostForTools
        val base = if (host.startsWith("http")) host.trimEnd('/') else "https://$host"
        emit(ScanEvent.Line("Load-balancer detection on $base (10 probes)…", LineStream.SYSTEM))

        val servers = LinkedHashSet<String>()
        val dates = mutableListOf<String>()
        val cookies = LinkedHashSet<String>()
        var ok = 0
        repeat(10) {
            val r = ReconHttp.get("$base/", readBody = false, timeoutMs = 7000) ?: return@repeat
            ok++
            r.headers.entries.firstOrNull { it.key.equals("Server", true) }?.value?.let { servers.add(it) }
            r.headers.entries.firstOrNull { it.key.equals("Date", true) }?.value?.let { dates.add(it) }
            r.headers.entries.filter { it.key.equals("Set-Cookie", true) }.forEach { c ->
                lbCookies.firstOrNull { c.value.contains(it, true) }?.let { cookies.add(it) }
            }
        }
        if (ok == 0) { emit(ScanEvent.Failed("No responses.")); return@flow }

        emit(ScanEvent.Line("Distinct Server headers: ${servers.ifEmpty { setOf("(none)") }.joinToString(" | ")}", LineStream.STDOUT))
        emit(ScanEvent.Line("Balancer cookies: ${cookies.ifEmpty { setOf("(none)") }.joinToString(", ")}", LineStream.STDOUT))

        val verdicts = mutableListOf<String>()
        if (servers.size > 1) verdicts += "multiple Server banners"
        if (cookies.isNotEmpty()) verdicts += "balancer cookie (${cookies.joinToString(",")})"
        if (dates.toSet().size > 1 && dateSkew(dates)) verdicts += "Date header skew between nodes"

        if (verdicts.isNotEmpty()) {
            emit(ScanEvent.Line("[!] Load balancing likely: ${verdicts.joinToString("; ")}", LineStream.STDERR))
            emit(ScanEvent.FindingFound(Finding(tool.id, "Load balancer detected", verdicts.joinToString("; "), Severity.INFO)))
        } else {
            emit(ScanEvent.Line("[+] No load-balancing signatures (single server likely).", LineStream.STDOUT))
        }
        emit(ScanEvent.Completed(0, System.currentTimeMillis() - start))
    }.flowOn(Dispatchers.IO)

    /** True if the Date headers span more than ~2s, hinting at unsynced nodes. */
    private fun dateSkew(dates: List<String>): Boolean {
        val fmt = java.text.SimpleDateFormat("EEE, dd MMM yyyy HH:mm:ss zzz", java.util.Locale.US)
        val times = dates.mapNotNull { runCatching { fmt.parse(it)?.time }.getOrNull() }
        if (times.size < 2) return false
        return (times.max() - times.min()) > 2000
    }
}
