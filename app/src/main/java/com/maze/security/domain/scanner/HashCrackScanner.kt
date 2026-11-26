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
import java.security.MessageDigest

/**
 * Offline dictionary attack: hashes each word in the wordlist and compares it
 * to the target hash. Algorithm auto-detected by length (MD5/SHA-1/256/512).
 */
class HashCrackScanner : ScannerEngine {
    override val tool = ToolType.HASH_CRACK

    override fun run(target: Target, config: ScanConfig): Flow<ScanEvent> = flow {
        val start = System.currentTimeMillis()
        emit(ScanEvent.Started)
        val hash = target.hostForTools.trim().lowercase()
        if (!hash.matches(Regex("^[a-f0-9]+$"))) {
            emit(ScanEvent.Failed("Target must be a hex hash (MD5/SHA-1/256/512).")); return@flow
        }
        val algo = when (hash.length) {
            32 -> "MD5"; 40 -> "SHA-1"; 64 -> "SHA-256"; 128 -> "SHA-512"
            else -> { emit(ScanEvent.Failed("Unsupported hash length ${hash.length}.")); return@flow }
        }
        val wl = config.wordlistPath?.let { File(it) }
        if (wl == null || !wl.canRead()) { emit(ScanEvent.Failed("Select a readable wordlist.")); return@flow }

        emit(ScanEvent.Line("Cracking $algo hash with ${wl.name}…", LineStream.SYSTEM))
        val md = MessageDigest.getInstance(algo)
        var tried = 0
        var found: String? = null
        wl.bufferedReader().useLines { seq ->
            for (raw in seq) {
                val word = raw.trimEnd('\n', '\r')
                if (word.isEmpty()) continue
                tried++
                md.reset()
                val digest = md.digest(word.toByteArray()).joinToString("") { "%02x".format(it) }
                if (digest == hash) { found = word; break }
                if (tried % 5000 == 0) emit(ScanEvent.Line("…tried $tried", LineStream.STDOUT))
            }
        }
        if (found != null) {
            emit(ScanEvent.Line("[+] CRACKED: $hash = \"$found\"", LineStream.STDERR))
            emit(ScanEvent.FindingFound(Finding(tool.id, "Hash cracked", "$algo: \"$found\" (after $tried words)", Severity.HIGH)))
        } else {
            emit(ScanEvent.Line("[-] Not found in ${wl.name} ($tried words).", LineStream.SYSTEM))
        }
        emit(ScanEvent.Completed(if (found != null) 0 else 1, System.currentTimeMillis() - start))
    }.flowOn(Dispatchers.IO)
}
