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
import java.io.File
import kotlin.random.Random

/**
 * ffuf-style fuzzer: replaces the `FUZZ` keyword in the URL with each wordlist
 * entry (or appends to the path if no FUZZ is present) and reports responses
 * that differ from the calibrated 404 baseline. Root-free.
 */
class ContentFuzzScanner : ScannerEngine {
    override val tool = ToolType.CONTENT_FUZZ

    override fun run(target: Target, config: ScanConfig): Flow<ScanEvent> = flow {
        val start = System.currentTimeMillis()
        emit(ScanEvent.Started)
        val host = target.hostForTools
        val raw = if (host.startsWith("http")) host else "https://$host"
        val template = if (raw.contains("FUZZ")) raw else raw.trimEnd('/') + "/FUZZ"
        emit(ScanEvent.Line("Fuzzing $template", LineStream.SYSTEM))

        val wl = config.wordlistPath?.let { File(it) }
        if (wl == null || !wl.canRead()) { emit(ScanEvent.Failed("Select a readable wordlist.")); return@flow }
        val words = runCatching { wl.readLines().map { it.trim() }.filter { it.isNotEmpty() && !it.startsWith("#") } }
            .getOrDefault(emptyList())
        if (words.isEmpty()) { emit(ScanEvent.Failed("Wordlist is empty.")); return@flow }
        emit(ScanEvent.Line("Wordlist: ${wl.name} (${words.size} entries)", LineStream.SYSTEM))

        // Baseline against random values to spot catch-all 200s.
        val baseLens = (1..3).mapNotNull {
            ReconHttp.get(template.replace("FUZZ", "mz404-${Random.nextLong(1_000_000_000)}"), timeoutMs = 7000)
                ?.takeIf { r -> r.code in 200..299 }?.body?.length
        }
        val baseLen = baseLens.minOrNull()
        if (baseLen != null) emit(ScanEvent.Line("Catch-all 200 (~$baseLen bytes) — filtering look-alikes.", LineStream.STDERR))

        val results = Channel<String>(Channel.UNLIMITED)
        coroutineScope {
            val gate = Semaphore(config.threads.coerceIn(2, 32))
            val jobs = words.map { w ->
                launch(Dispatchers.IO) {
                    gate.withPermit {
                        val url = template.replace("FUZZ", w)
                        val r = ReconHttp.get(url, followRedirects = false, timeoutMs = config.timeoutMs.toInt().coerceIn(2000, 15000))
                        if (r != null && r.code != 404) {
                            val len = r.body.length
                            val isCatchAll = baseLen != null && r.code in 200..299 && kotlin.math.abs(len - baseLen) < 32
                            if (!isCatchAll) results.send("${r.code}\t${len}b\t$w")
                        }
                    }
                }
            }
            launch { jobs.forEach { it.join() }; results.close() }
            var hits = 0
            for (line in results) {
                hits++
                val code = line.substringBefore('\t')
                emit(ScanEvent.Line("[$code] $line", if (code.startsWith("2")) LineStream.STDERR else LineStream.STDOUT))
                emit(ScanEvent.FindingFound(Finding(tool.id, "Hit: ${line.substringAfterLast('\t')}", line.replace('\t', ' '),
                    if (code.startsWith("2")) Severity.MEDIUM else Severity.LOW)))
            }
            emit(ScanEvent.Line("Done: $hits interesting response(s).", LineStream.SYSTEM))
        }
        emit(ScanEvent.Completed(0, System.currentTimeMillis() - start))
    }.flowOn(Dispatchers.IO)
}
