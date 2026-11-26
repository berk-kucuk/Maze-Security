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
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket

/**
 * One-shot attack-surface pipeline: resolve the host, connect-scan the common
 * ports, then HTTP-fingerprint any web ports (status, server, title). A fast
 * "what am I looking at" overview chaining several techniques, root-free.
 */
class AttackSurfaceScanner : ScannerEngine {
    override val tool = ToolType.ATTACK_SURFACE

    private val topPorts = mapOf(
        21 to "ftp", 22 to "ssh", 23 to "telnet", 25 to "smtp", 53 to "dns", 80 to "http",
        110 to "pop3", 143 to "imap", 443 to "https", 445 to "smb", 993 to "imaps",
        995 to "pop3s", 1433 to "mssql", 3306 to "mysql", 3389 to "rdp", 5432 to "postgres",
        5900 to "vnc", 6379 to "redis", 8080 to "http", 8443 to "https", 9200 to "elasticsearch",
        27017 to "mongodb", 2375 to "docker"
    )
    private val webPorts = setOf(80, 443, 8080, 8443)
    private val titleRe = Regex("<title[^>]*>(.*?)</title>", setOf(RegexOption.IGNORE_CASE, RegexOption.DOT_MATCHES_ALL))

    override fun run(target: Target, config: ScanConfig): Flow<ScanEvent> = flow {
        val start = System.currentTimeMillis()
        emit(ScanEvent.Started)
        val host = target.hostForTools.substringAfter("://").substringBefore('/').substringBefore(':')
        emit(ScanEvent.Line("── Resolving $host", LineStream.SYSTEM))
        val addrs = runCatching { InetAddress.getAllByName(host).map { it.hostAddress } }.getOrDefault(emptyList())
        if (addrs.isEmpty()) { emit(ScanEvent.Failed("Cannot resolve host")); return@flow }
        addrs.forEach { emit(ScanEvent.Line("   A $it", LineStream.STDOUT)) }
        emit(ScanEvent.FindingFound(Finding(tool.id, "Resolves to", addrs.joinToString(", "), Severity.INFO)))

        emit(ScanEvent.Line("── Port scan (${topPorts.size} common ports)", LineStream.SYSTEM))
        val open = Channel<Int>(Channel.UNLIMITED)
        coroutineScope {
            val gate = Semaphore(24)
            val jobs = topPorts.keys.map { p ->
                launch(Dispatchers.IO) { gate.withPermit {
                    val ok = runCatching { Socket().use { it.connect(InetSocketAddress(host, p), 2500); true } }.getOrDefault(false)
                    if (ok) open.send(p)
                } }
            }
            launch { jobs.forEach { it.join() }; open.close() }
            val found = mutableListOf<Int>()
            for (p in open) found.add(p)
            found.sort()
            if (found.isEmpty()) emit(ScanEvent.Line("   no common ports open", LineStream.STDOUT))
            for (p in found) {
                emit(ScanEvent.Line("   %-6d open  %s".format(p, topPorts[p]), LineStream.STDERR))
                emit(ScanEvent.FindingFound(Finding(tool.id, "Open port $p/tcp", topPorts[p] ?: "", Severity.MEDIUM)))
            }

            val webs = found.filter { it in webPorts }
            if (webs.isNotEmpty()) emit(ScanEvent.Line("── HTTP fingerprint", LineStream.SYSTEM))
            for (p in webs) {
                val scheme = if (p == 443 || p == 8443) "https" else "http"
                val url = "$scheme://$host:$p/"
                val r = ReconHttp.get(url, timeoutMs = 8000) ?: continue
                val server = r.headers.entries.firstOrNull { it.key.equals("Server", true) }?.value ?: "?"
                val title = titleRe.find(r.body)?.groupValues?.get(1)?.trim()?.take(60)?.replace(Regex("\\s+"), " ") ?: ""
                emit(ScanEvent.Line("   $url → ${r.code}  server=$server  ${if (title.isNotEmpty()) "\"$title\"" else ""}", LineStream.STDOUT))
                emit(ScanEvent.FindingFound(Finding(tool.id, "$scheme on $p", "HTTP ${r.code}, server $server${if (title.isNotEmpty()) ", \"$title\"" else ""}", Severity.INFO)))
            }
        }
        emit(ScanEvent.Line("Attack-surface sweep complete.", LineStream.SYSTEM))
        emit(ScanEvent.Completed(0, System.currentTimeMillis() - start))
    }.flowOn(Dispatchers.IO)
}
