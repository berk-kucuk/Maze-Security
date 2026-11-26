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
import java.io.File

/** Pipal-style statistics over a password wordlist: lengths, charset, top values, patterns. Offline. */
class PasswordStatsScanner : ScannerEngine {
    override val tool = ToolType.PASSWORD_STATS

    override fun run(target: Target, config: ScanConfig): Flow<ScanEvent> = flow {
        emit(ScanEvent.Started)
        val wl = config.wordlistPath?.let { File(it) }
        if (wl == null || !wl.canRead()) { emit(ScanEvent.Failed("Select a readable wordlist.")); return@flow }
        emit(ScanEvent.Line("Analysing ${wl.name}…", LineStream.SYSTEM))

        var total = 0
        val lengths = HashMap<Int, Int>()
        val counts = HashMap<String, Int>()
        var withDigit = 0; var withUpper = 0; var withLower = 0; var withSpecial = 0
        var endsDigits = 0; var endsYear = 0; var onlyDigits = 0; var onlyLetters = 0
        val baseWords = HashMap<String, Int>()

        wl.bufferedReader().useLines { seq ->
            for (raw in seq) {
                val pw = raw.trimEnd('\n', '\r')
                if (pw.isEmpty()) continue
                total++
                lengths[pw.length] = (lengths[pw.length] ?: 0) + 1
                counts[pw] = (counts[pw] ?: 0) + 1
                if (pw.any { it.isDigit() }) withDigit++
                if (pw.any { it.isUpperCase() }) withUpper++
                if (pw.any { it.isLowerCase() }) withLower++
                if (pw.any { !it.isLetterOrDigit() }) withSpecial++
                if (pw.last().isDigit()) endsDigits++
                if (Regex(".*(19|20)\\d{2}$").matches(pw)) endsYear++
                if (pw.all { it.isDigit() }) onlyDigits++
                if (pw.all { it.isLetter() }) onlyLetters++
                val base = pw.trimEnd { it.isDigit() || !it.isLetterOrDigit() }.lowercase()
                if (base.length >= 3) baseWords[base] = (baseWords[base] ?: 0) + 1
            }
        }
        if (total == 0) { emit(ScanEvent.Failed("Wordlist is empty.")); return@flow }

        fun pct(n: Int) = "%.1f%%".format(n * 100.0 / total)
        emit(ScanEvent.Line("== Totals ==", LineStream.SYSTEM))
        emit(ScanEvent.Line("Entries: $total   Unique: ${counts.size}", LineStream.STDOUT))

        emit(ScanEvent.Line("== Length ==", LineStream.SYSTEM))
        val lens = lengths.keys
        emit(ScanEvent.Line("min ${lens.min()}  max ${lens.max()}  avg ${"%.1f".format(lengths.entries.sumOf { it.key.toLong() * it.value }.toDouble() / total)}", LineStream.STDOUT))
        lengths.entries.sortedByDescending { it.value }.take(5).forEach {
            emit(ScanEvent.Line("  len ${it.key}: ${it.value} (${pct(it.value)})", LineStream.STDOUT))
        }

        emit(ScanEvent.Line("== Charset ==", LineStream.SYSTEM))
        emit(ScanEvent.Line("digits ${pct(withDigit)}  upper ${pct(withUpper)}  lower ${pct(withLower)}  special ${pct(withSpecial)}", LineStream.STDOUT))
        emit(ScanEvent.Line("only-digits ${pct(onlyDigits)}  only-letters ${pct(onlyLetters)}  ends-with-digit ${pct(endsDigits)}  ends-with-year ${pct(endsYear)}", LineStream.STDOUT))

        emit(ScanEvent.Line("== Top 10 passwords ==", LineStream.SYSTEM))
        counts.entries.sortedByDescending { it.value }.take(10).forEach {
            emit(ScanEvent.Line("  ${it.value}×  ${it.key}", LineStream.STDOUT))
        }
        emit(ScanEvent.Line("== Top 10 base words ==", LineStream.SYSTEM))
        baseWords.entries.sortedByDescending { it.value }.take(10).forEach {
            emit(ScanEvent.Line("  ${it.value}×  ${it.key}", LineStream.STDOUT))
        }

        val weak = onlyDigits + (onlyLetters - withUpper).coerceAtLeast(0)
        emit(ScanEvent.FindingFound(Finding(tool.id, "Password analysis",
            "$total entries, ${counts.size} unique; ${pct(withSpecial)} use specials; ends-with-digit ${pct(endsDigits)}",
            if (weak > total / 2) Severity.MEDIUM else Severity.INFO)))
        emit(ScanEvent.Completed(0, 0))
    }.flowOn(Dispatchers.IO)
}
