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
 * Discovers live hosts across a /24 derived from the target IP. Uses
 * InetAddress.isReachable (ICMP when permitted, otherwise a TCP fallback) plus
 * probes to common ports — no root required.
 */
class PingSweepScanner : ScannerEngine {
    override val tool = ToolType.PING_SWEEP

    private val probePorts = listOf(80, 443, 22, 445, 3389)

    override fun run(target: Target, config: ScanConfig): Flow<ScanEvent> = flow {
        val start = System.currentTimeMillis()
        emit(ScanEvent.Started)
        val host = target.hostForTools.substringAfter("://").substringBefore('/').substringBefore(':')
        val ip = runCatching { InetAddress.getByName(host).hostAddress }.getOrNull()
        if (ip == null || !ip.matches(Regex("""\d+\.\d+\.\d+\.\d+"""))) {
            emit(ScanEvent.Failed("Need an IPv4 host to derive a /24.")); return@flow
        }
        val prefix = ip.substringBeforeLast('.')
        emit(ScanEvent.Line("Sweeping $prefix.0/24 (254 hosts)…", LineStream.SYSTEM))

        val results = Channel<Pair<String, String>>(Channel.UNLIMITED)
        coroutineScope {
            val gate = Semaphore(config.threads.coerceIn(16, 128))
            val to = config.timeoutMs.toInt().coerceIn(300, 3000)
            val jobs = (1..254).map { i ->
                val addr = "$prefix.$i"
                launch(Dispatchers.IO) {
                    gate.withPermit {
                        val how = alive(addr, to)
                        if (how != null) results.send(addr to how)
                    }
                }
            }
            launch { jobs.forEach { it.join() }; results.close() }
            val found = mutableListOf<Pair<String, String>>()
            for (r in results) found.add(r)
            found.sortBy { it.first.substringAfterLast('.').toInt() }
            for ((addr, how) in found) {
                emit(ScanEvent.Line("[+] $addr  ($how)", LineStream.STDERR))
                emit(ScanEvent.FindingFound(Finding(tool.id, "Live host $addr", "reachable via $how", Severity.INFO)))
            }
            emit(ScanEvent.Line("${found.size} live host(s) in $prefix.0/24.", LineStream.SYSTEM))
        }
        emit(ScanEvent.Completed(0, System.currentTimeMillis() - start))
    }.flowOn(Dispatchers.IO)

    private fun alive(addr: String, timeoutMs: Int): String? {
        if (runCatching { InetAddress.getByName(addr).isReachable(timeoutMs) }.getOrDefault(false)) return "icmp/echo"
        for (p in probePorts) {
            val ok = runCatching {
                Socket().use { it.connect(InetSocketAddress(addr, p), timeoutMs); true }
            }.getOrDefault(false)
            if (ok) return "tcp/$p"
        }
        return null
    }
}
