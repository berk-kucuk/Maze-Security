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
import kotlin.math.abs

/**
 * Finds hidden GET parameters (Arjun-style): sends a unique marker as each
 * candidate parameter and flags the ones whose value is reflected in the
 * response — a lead for IDOR, SSRF, XSS and debug toggles. Root-free.
 */
class ParamDiscoverScanner : ScannerEngine {
    override val tool = ToolType.PARAM_DISCOVER

    private val marker = "mzp9q1x7"
    private val params = (
        "id user username name q query search page limit offset sort order filter type action " +
        "cmd exec command run debug test admin role mode view file path dir folder url link redirect " +
        "next return callback ref source target dest host ip port email token key api apikey auth " +
        "password pass secret session sid uid gid pid lang locale country region format output json " +
        "xml html raw data value key2 include template render preview edit delete update create " +
        "enable disable active status state flag option setting config env version v ver build " +
        "download upload import export backup restore log logs level verbose trace report share " +
        "public private hidden show hide count size width height color theme style script src href"
    ).split(" ").filter { it.isNotBlank() }.distinct()

    override fun run(target: Target, config: ScanConfig): Flow<ScanEvent> = flow {
        val start = System.currentTimeMillis()
        emit(ScanEvent.Started)
        val host = target.hostForTools
        val base = if (host.startsWith("http")) host else "https://$host"
        val path = base.substringBefore('?')
        emit(ScanEvent.Line("Parameter discovery on $path (${params.size} candidates)…", LineStream.SYSTEM))

        val baseline = ReconHttp.get(path, timeoutMs = 8000)
        if (baseline == null) { emit(ScanEvent.Failed("Target not reachable")); return@flow }
        val baseLen = baseline.body.length
        emit(ScanEvent.Line("Baseline: HTTP ${baseline.code}, ${baseLen} bytes", LineStream.STDOUT))

        var hits = 0
        for (p in params) {
            val sep = if (path.contains('?')) "&" else "?"
            val r = ReconHttp.get("$path$sep$p=$marker", timeoutMs = 7000) ?: continue
            val reflected = r.body.contains(marker)
            val lenDelta = abs(r.body.length - baseLen)
            when {
                reflected -> {
                    hits++
                    emit(ScanEvent.Line("[!] '$p' reflected in response", LineStream.STDERR))
                    emit(ScanEvent.FindingFound(Finding(tool.id, "Reflected param: $p",
                        "$p=VALUE is echoed back at $path", Severity.MEDIUM)))
                }
                r.code != baseline.code -> {
                    hits++
                    emit(ScanEvent.Line("[+] '$p' changes status (${baseline.code}→${r.code})", LineStream.STDOUT))
                    emit(ScanEvent.FindingFound(Finding(tool.id, "Param affects response: $p",
                        "status ${baseline.code}→${r.code}", Severity.LOW)))
                }
                lenDelta > 64 -> {
                    hits++
                    emit(ScanEvent.Line("[+] '$p' changes length (Δ$lenDelta)", LineStream.STDOUT))
                    emit(ScanEvent.FindingFound(Finding(tool.id, "Param affects response: $p",
                        "body length Δ$lenDelta bytes", Severity.LOW)))
                }
            }
        }
        emit(ScanEvent.Line(if (hits == 0) "No reactive parameters found." else "Found $hits reactive parameter(s).", LineStream.SYSTEM))
        emit(ScanEvent.Completed(0, System.currentTimeMillis() - start))
    }.flowOn(Dispatchers.IO)
}
