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
 * Reflected-XSS probe: injects a unique marker containing XSS metacharacters
 * into each URL parameter and checks whether it comes back un-encoded. Active;
 * use only against your own targets.
 */
class XssTestScanner : ScannerEngine {
    override val tool = ToolType.XSS_TEST

    private val marker = "mz9x1"
    private val payloads = listOf(
        "$marker\"'><svg/onload=1>",
        "\"><script>$marker</script>",
        "'\"$marker"
    )

    override fun run(target: Target, config: ScanConfig): Flow<ScanEvent> = flow {
        val start = System.currentTimeMillis()
        emit(ScanEvent.Started)
        val p = WebInject.parse(target.hostForTools)
        emit(ScanEvent.Line("XSS test on ${p.path}", LineStream.SYSTEM))

        val targets = if (p.params.isNotEmpty()) p.params.indices.map { it to p.params[it].first }
        else listOf(-1 to "q")
        if (p.params.isEmpty())
            emit(ScanEvent.Line("No query params — probing synthetic ?q=", LineStream.SYSTEM))

        var vuln = 0
        for ((idx, name) in targets) {
            for (pl in payloads) {
                val url = if (idx >= 0) WebInject.withParam(p, idx, pl) else WebInject.withSynthetic(p, name, pl)
                val res = ReconHttp.get(url, timeoutMs = 8000) ?: continue
                val body = res.body
                val reflectedRaw = body.contains("$marker\"'><svg/onload=1>") ||
                    body.contains("<script>$marker</script>") || body.contains("'\"$marker")
                val reflectedEncoded = body.contains("&lt;") && body.contains(marker)
                when {
                    reflectedRaw -> {
                        vuln++
                        emit(ScanEvent.Line("[!] param '$name' reflects payload UN-ENCODED", LineStream.STDERR))
                        emit(ScanEvent.FindingFound(Finding(tool.id, "Reflected XSS: $name",
                            "Unencoded reflection of `$pl` at ${p.path}", Severity.HIGH)))
                        break
                    }
                    body.contains(marker) && reflectedEncoded ->
                        emit(ScanEvent.Line("[i] param '$name' reflects but HTML-encoded (likely safe)", LineStream.STDOUT))
                    else ->
                        emit(ScanEvent.Line("[-] param '$name' no reflection", LineStream.STDOUT))
                }
            }
        }
        if (vuln == 0) emit(ScanEvent.Line("No reflected XSS detected.", LineStream.SYSTEM))
        emit(ScanEvent.Completed(0, System.currentTimeMillis() - start))
    }.flowOn(Dispatchers.IO)
}
