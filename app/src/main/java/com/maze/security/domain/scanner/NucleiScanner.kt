package com.maze.security.domain.scanner

import com.maze.security.domain.model.Finding
import com.maze.security.domain.model.ScanConfig
import com.maze.security.domain.model.ScanEvent
import com.maze.security.domain.model.Severity
import com.maze.security.domain.model.Target
import com.maze.security.domain.model.ToolType
import com.maze.security.native.NativeBinaries
import com.maze.security.native.ProcessRunner
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.emitAll
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.flow.flowOn
import java.io.File

/**
 * Wraps the bundled nuclei binary (Go, cross-compiled for Android). Runs the
 * template engine against a URL without root. Requires both the binary
 * (libnuclei.so) and a templates directory shipped/synced to tooldata/nuclei-templates.
 */
class NucleiScanner(
    private val binaries: NativeBinaries,
    private val runner: ProcessRunner
) : ScannerEngine {

    override val tool = ToolType.NUCLEI

    override fun isAvailable(): Boolean = binaries.isPresent("nuclei")

    private val templatesDir: File get() = File(binaries.dataDir, "nuclei-templates")

    override fun run(target: Target, config: ScanConfig): Flow<ScanEvent> {
        if (!isAvailable()) {
            return flowOf(ScanEvent.Failed(
                "nuclei binary not bundled for this device's CPU. Build it with " +
                    "native-tools/build-nuclei.sh (Go + NDK) and reinstall."))
        }
        return flow {
            val bin = binaries.binary("nuclei").absolutePath
            val host = target.hostForTools
            val url = if (host.startsWith("http")) host else "https://$host"
            val home = binaries.dataDir.apply { mkdirs() }

            val args = buildList {
                add(bin)
                add("-u"); add(url)
                add("-nc")                 // no ANSI colour
                add("-silent")             // only results
                add("-duc")                // disable auto-update (no network write)
                if (templatesDir.isDirectory) { add("-t"); add(templatesDir.absolutePath) }
                add("-timeout"); add((config.timeoutMs / 1000).coerceIn(3, 30).toString())
                add("-c"); add(config.threads.coerceIn(5, 50).toString())
                config.extraArgs.trim().takeIf { it.isNotEmpty() }?.split(" ")?.forEach { add(it) }
            }
            val env = binaries.runtimeEnv().toMutableMap().apply {
                put("HOME", home.absolutePath)           // nuclei writes config/cache here
                put("TMPDIR", home.absolutePath)
            }
            if (!templatesDir.isDirectory)
                emitAll(flowOf(ScanEvent.Line("No templates dir at ${templatesDir.absolutePath} — nuclei will have nothing to run.",
                    com.maze.security.domain.model.LineStream.SYSTEM)))
            emitAll(runner.run(args, environment = env, parseLine = ::parse))
        }.flowOn(Dispatchers.IO)
    }

    // e.g. "[tech-detect:apache] [http] [info] https://host"
    //      "[CVE-2021-1234] [http] [high] https://host/path"
    private val line = Regex("""^\[([^\]]+)]\s+\[[^\]]+]\s+\[(info|low|medium|high|critical|unknown)]\s+(\S+)""", RegexOption.IGNORE_CASE)

    private fun parse(raw: String): Finding? {
        val m = line.find(raw.trim()) ?: return null
        val (id, sev, where) = m.destructured
        val severity = when (sev.lowercase()) {
            "critical", "high" -> Severity.HIGH
            "medium" -> Severity.MEDIUM
            "low" -> Severity.LOW
            else -> Severity.INFO
        }
        return Finding(tool.id, id, "$sev — $where", severity)
    }
}
