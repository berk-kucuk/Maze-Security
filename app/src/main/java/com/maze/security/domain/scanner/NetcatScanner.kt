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
import java.net.InetSocketAddress
import java.net.Socket

/**
 * Netcat-style TCP client: connects to host:port, grabs the banner, optionally
 * sends a payload (ScanConfig.extraArgs, with \n / \r\n escapes) and prints the
 * reply. Root-free. Port comes from ScanConfig.port or a host:port target.
 */
class NetcatScanner : ScannerEngine {
    override val tool = ToolType.NETCAT

    override fun run(target: Target, config: ScanConfig): Flow<ScanEvent> = flow {
        val start = System.currentTimeMillis()
        emit(ScanEvent.Started)
        val rawHost = target.hostForTools.substringAfter("://")
        val host = rawHost.substringBefore('/').substringBefore(':')
        val port = config.port
            ?: rawHost.substringBefore('/').substringAfter(':', "").toIntOrNull()
            ?: run { emit(ScanEvent.Failed("Set a port (config) or use host:port.")); return@flow }

        emit(ScanEvent.Line("Connecting to $host:$port …", LineStream.SYSTEM))
        try {
            Socket().use { sock ->
                sock.connect(InetSocketAddress(host, port), config.timeoutMs.toInt().coerceIn(1000, 10000))
                sock.soTimeout = 4000
                emit(ScanEvent.Line("[+] Connected.", LineStream.STDERR))

                val payload = config.extraArgs.takeIf { it.isNotBlank() }
                    ?.replace("\\r\\n", "\r\n")?.replace("\\n", "\n")?.replace("\\r", "\r")
                if (payload != null) {
                    sock.getOutputStream().apply { write(payload.toByteArray()); flush() }
                    emit(ScanEvent.Line(">> sent ${payload.length} byte(s)", LineStream.SYSTEM))
                }

                val buf = ByteArray(4096)
                val input = sock.getInputStream()
                var total = 0
                while (total < 16384) {
                    val n = runCatching { input.read(buf) }.getOrDefault(-1)
                    if (n <= 0) break
                    total += n
                    val text = String(buf, 0, n, Charsets.ISO_8859_1)
                    text.split('\n').forEach { if (it.isNotEmpty()) emit(ScanEvent.Line("<< ${it.trimEnd('\r')}", LineStream.STDOUT)) }
                }
                if (total > 0)
                    emit(ScanEvent.FindingFound(Finding(tool.id, "Service on $host:$port", "responded with $total byte(s)", Severity.INFO)))
                else
                    emit(ScanEvent.Line("(no data received)", LineStream.SYSTEM))
            }
        } catch (e: Exception) {
            emit(ScanEvent.Failed("Connect failed: ${e.message}")); return@flow
        }
        emit(ScanEvent.Completed(0, System.currentTimeMillis() - start))
    }.flowOn(Dispatchers.IO)
}
