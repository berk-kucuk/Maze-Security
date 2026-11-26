package com.maze.security.domain.scanner

import com.maze.security.domain.model.Finding
import com.maze.security.domain.model.LineStream
import com.maze.security.domain.model.ScanConfig
import com.maze.security.domain.model.ScanEvent
import com.maze.security.domain.model.Severity
import com.maze.security.domain.model.Target
import com.maze.security.domain.model.ToolType
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import java.net.InetSocketAddress
import java.net.Socket

/**
 * Pure-Kotlin TCP connect scan (no nmap binary, no root): opens a socket to
 * each port, grabs a short banner where offered, and maps well-known ports to
 * services. Works on every ABI.
 */
class PortScanScanner : ScannerEngine {
    override val tool = ToolType.PORT_SCAN

    private val wellKnown = mapOf(
        21 to "ftp", 22 to "ssh", 23 to "telnet", 25 to "smtp", 53 to "dns", 80 to "http",
        110 to "pop3", 143 to "imap", 443 to "https", 445 to "smb", 993 to "imaps",
        995 to "pop3s", 1433 to "mssql", 1883 to "mqtt", 3306 to "mysql", 3389 to "rdp",
        5432 to "postgres", 5900 to "vnc", 6379 to "redis", 8080 to "http-alt",
        8443 to "https-alt", 9200 to "elasticsearch", 27017 to "mongodb", 2375 to "docker"
    )

    override fun run(target: Target, config: ScanConfig): Flow<ScanEvent> = flow {
        val start = System.currentTimeMillis()
        emit(ScanEvent.Started)
        val host = target.hostForTools.substringAfter("://").substringBefore('/').substringBefore(':')
        val ports = parsePorts(config.portRange)
        if (ports.isEmpty()) { emit(ScanEvent.Failed("Bad port range '${config.portRange}'.")); return@flow }
        emit(ScanEvent.Line("TCP connect scan on $host (${ports.size} ports, ${config.threads} threads)…", LineStream.SYSTEM))

        val results = Channel<Triple<Int, String, String>>(Channel.UNLIMITED)
        coroutineScope {
            val gate = Semaphore(config.threads.coerceIn(8, 128))
            val to = config.timeoutMs.toInt().coerceIn(300, 5000)
            val jobs = ports.map { port ->
                launch(Dispatchers.IO) {
                    gate.withPermit {
                        val banner = probe(host, port, to) ?: return@withPermit
                        results.send(Triple(port, wellKnown[port] ?: "unknown", banner))
                    }
                }
            }
            launch { jobs.forEach { it.join() }; results.close() }
            var open = 0
            for ((port, svc, banner) in results.toSortedList()) {
                open++
                val b = if (banner.isNotEmpty()) "  ${banner.take(60)}" else ""
                emit(ScanEvent.Line("%-6d open   %-14s%s".format(port, svc, b), LineStream.STDERR))
                emit(ScanEvent.FindingFound(Finding(tool.id, "Open port $port/tcp",
                    "$svc${if (banner.isNotEmpty()) " — ${banner.take(80)}" else ""}", Severity.INFO)))
            }
            emit(ScanEvent.Line("$open open port(s) of ${ports.size} scanned.", LineStream.SYSTEM))
        }
        emit(ScanEvent.Completed(0, System.currentTimeMillis() - start))
    }.flowOn(Dispatchers.IO)

    private suspend fun kotlinx.coroutines.channels.Channel<Triple<Int, String, String>>.toSortedList(): List<Triple<Int, String, String>> {
        val list = mutableListOf<Triple<Int, String, String>>()
        for (x in this) list.add(x)
        return list.sortedBy { it.first }
    }

    private fun probe(host: String, port: Int, timeoutMs: Int): String? {
        return try {
            Socket().use { s ->
                s.connect(InetSocketAddress(host, port), timeoutMs)
                // best-effort banner: read whatever the service volunteers quickly
                s.soTimeout = 700
                val buf = ByteArray(128)
                val n = runCatching { s.getInputStream().read(buf) }.getOrDefault(-1)
                if (n > 0) String(buf, 0, n, Charsets.ISO_8859_1).replace(Regex("[\\r\\n\\t]+"), " ").trim() else ""
            }
        } catch (_: Exception) { null }
    }

    private fun parsePorts(spec: String): List<Int> {
        val out = LinkedHashSet<Int>()
        for (part in spec.split(',')) {
            val p = part.trim()
            if (p.isEmpty()) continue
            if (p.contains('-')) {
                val a = p.substringBefore('-').toIntOrNull() ?: continue
                val b = p.substringAfter('-').toIntOrNull() ?: continue
                for (x in a.coerceAtLeast(1)..b.coerceAtMost(65535)) out.add(x)
            } else p.toIntOrNull()?.let { if (it in 1..65535) out.add(it) }
        }
        return out.toList()
    }
}
