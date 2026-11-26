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
 * OS command-injection probe: echo-based (inject a command that prints a unique
 * marker) and time-based (inject a sleep and measure the delay). Active; your
 * own targets only.
 */
class CmdInjectScanner : ScannerEngine {
    override val tool = ToolType.CMD_INJECT

    private val marker = "MZ9CMD31"
    private val echoPayloads = listOf(
        ";echo $marker", "|echo $marker", "&&echo $marker", "`echo $marker`", "\$(echo $marker)"
    )
    private val sleepSeconds = 5
    private val timePayloads = listOf(";sleep $sleepSeconds", "|sleep $sleepSeconds", "&&sleep $sleepSeconds", "`sleep $sleepSeconds`")

    override fun run(target: Target, config: ScanConfig): Flow<ScanEvent> = flow {
        val start = System.currentTimeMillis()
        emit(ScanEvent.Started)
        val p = WebInject.parse(target.hostForTools)
        emit(ScanEvent.Line("Command-injection test on ${p.path}", LineStream.SYSTEM))
        val targets = if (p.params.isNotEmpty()) p.params.indices.map { it to p.params[it].first }
        else listOf(-1 to "cmd")
        if (p.params.isEmpty()) emit(ScanEvent.Line("No params — probing synthetic ?cmd=", LineStream.SYSTEM))

        var vuln = 0
        loop@ for ((idx, name) in targets) {
            // --- echo-based ---
            for (pl in echoPayloads) {
                val url = if (idx >= 0) WebInject.withParam(p, idx, pl) else WebInject.withSynthetic(p, name, pl)
                val res = ReconHttp.get(url, timeoutMs = 8000) ?: continue
                if (res.body.contains(marker)) {
                    vuln++
                    emit(ScanEvent.Line("[!] param '$name' echo-based cmd injection (`$pl`)", LineStream.STDERR))
                    emit(ScanEvent.FindingFound(Finding(tool.id, "Command injection: $name",
                        "Marker echoed via `$pl` at ${p.path}", Severity.HIGH)))
                    continue@loop
                }
            }
            // --- time-based ---
            for (pl in timePayloads) {
                val url = if (idx >= 0) WebInject.withParam(p, idx, pl) else WebInject.withSynthetic(p, name, pl)
                val t0 = System.currentTimeMillis()
                ReconHttp.get(url, timeoutMs = (sleepSeconds + 5) * 1000)
                val elapsed = System.currentTimeMillis() - t0
                if (elapsed >= sleepSeconds * 1000 - 500) {
                    vuln++
                    emit(ScanEvent.Line("[!] param '$name' time-based cmd injection (${elapsed}ms via `$pl`)", LineStream.STDERR))
                    emit(ScanEvent.FindingFound(Finding(tool.id, "Blind command injection: $name",
                        "Injected sleep delayed response ${elapsed}ms at ${p.path}", Severity.HIGH)))
                    continue@loop
                }
            }
            emit(ScanEvent.Line("[-] param '$name' no command injection", LineStream.STDOUT))
        }
        if (vuln == 0) emit(ScanEvent.Line("No command injection detected.", LineStream.SYSTEM))
        emit(ScanEvent.Completed(0, System.currentTimeMillis() - start))
    }.flowOn(Dispatchers.IO)
}
