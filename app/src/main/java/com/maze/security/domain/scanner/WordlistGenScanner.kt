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
 * Generates a targeted password candidate list from a base word (a name,
 * company, pet, etc.) using case variants, leetspeak and common suffixes —
 * the practical pentest counterpart of crunch/cewl. Offline.
 */
class WordlistGenScanner : ScannerEngine {
    override val tool = ToolType.WORDLIST_GEN

    private val cap = 600
    private val leet = mapOf('a' to '@', 'a' to '4', 'e' to '3', 'i' to '1', 'o' to '0', 's' to '$', 't' to '7')
    private val suffixes = buildList {
        addAll(listOf("", "1", "12", "123", "1234", "!", "!!", "@", "#", "01", "007", "69"))
        for (y in 2015..2026) add(y.toString())
        addAll(listOf("2000", "123!", "123#", "1!", "99"))
    }
    private val prefixes = listOf("", "!", "@")

    override fun run(target: Target, config: ScanConfig): Flow<ScanEvent> = flow {
        emit(ScanEvent.Started)
        val base = target.hostForTools.trim()
        if (base.isEmpty()) { emit(ScanEvent.Failed("Enter a base word (name, company, etc.).")); return@flow }
        emit(ScanEvent.Line("Generating candidates from '$base' (cap $cap)…", LineStream.SYSTEM))

        val roots = LinkedHashSet<String>()
        val lower = base.lowercase()
        roots += lower
        roots += base
        roots += lower.replaceFirstChar { it.uppercase() }
        roots += lower.uppercase()
        roots += lower.reversed()
        // single leet variant
        roots += lower.map { leet[it] ?: it }.joinToString("")

        val out = LinkedHashSet<String>()
        outer@ for (root in roots) {
            for (pre in prefixes) for (suf in suffixes) {
                out += "$pre$root$suf"
                if (out.size >= cap) break@outer
            }
        }

        out.forEach { emit(ScanEvent.Line(it, LineStream.STDOUT)) }
        emit(ScanEvent.Line("Generated ${out.size} candidate(s). Copy from the terminal or save to a wordlist.", LineStream.SYSTEM))
        emit(ScanEvent.FindingFound(Finding(tool.id, "Wordlist generated", "${out.size} candidates from '$base'", Severity.INFO)))
        emit(ScanEvent.Completed(0, 0))
    }.flowOn(Dispatchers.IO)
}
