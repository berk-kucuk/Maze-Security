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

/** Identifies the likely algorithm behind a hash string, by prefix & length. Offline. */
class HashIdScanner : ScannerEngine {
    override val tool = ToolType.HASH_ID

    override fun run(target: Target, config: ScanConfig): Flow<ScanEvent> = flow {
        emit(ScanEvent.Started)
        val h = target.hostForTools.trim()
        if (h.isEmpty()) { emit(ScanEvent.Failed("Paste a hash to identify.")); return@flow }
        emit(ScanEvent.Line("Hash: $h", LineStream.SYSTEM))
        emit(ScanEvent.Line("Length: ${h.length}", LineStream.STDOUT))

        val candidates = identify(h)
        if (candidates.isEmpty()) {
            emit(ScanEvent.Line("No confident match (not a standard hash format?).", LineStream.STDERR))
        } else {
            emit(ScanEvent.Line("Possible types:", LineStream.SYSTEM))
            candidates.forEachIndexed { i, c ->
                emit(ScanEvent.Line("  ${i + 1}. $c", LineStream.STDOUT))
            }
            emit(ScanEvent.FindingFound(Finding(tool.id, "Hash type: ${candidates.first()}",
                candidates.joinToString(", "), Severity.INFO)))
        }
        emit(ScanEvent.Completed(0, 0))
    }.flowOn(Dispatchers.IO)

    private fun identify(h: String): List<String> {
        val out = mutableListOf<String>()
        val hex = h.matches(Regex("^[a-fA-F0-9]+$"))
        when {
            h.startsWith("\$2a\$") || h.startsWith("\$2b\$") || h.startsWith("\$2y\$") -> out += "bcrypt"
            h.startsWith("\$1\$") -> out += "md5crypt (Unix)"
            h.startsWith("\$5\$") -> out += "sha256crypt (Unix)"
            h.startsWith("\$6\$") -> out += "sha512crypt (Unix)"
            h.startsWith("\$argon2") -> out += "Argon2"
            h.startsWith("\$pbkdf2") -> out += "PBKDF2"
            h.startsWith("{SSHA}") -> out += "SSHA (LDAP)"
            h.startsWith("sha1\$") -> out += "Django SHA1"
            h.contains(":") && h.substringBefore(":").matches(Regex("^[a-fA-F0-9]{32}$")) -> out += "NTLM/MD5 with salt (hash:salt)"
        }
        if (out.isEmpty() && hex) when (h.length) {
            16 -> out += listOf("MySQL < 4.1", "CRC-64")
            32 -> out += listOf("MD5", "NTLM", "MD4", "LM")
            40 -> out += listOf("SHA-1", "MySQL 4.1+ (sans *)", "RIPEMD-160")
            56 -> out += "SHA-224"
            64 -> out += listOf("SHA-256", "SHA3-256", "BLAKE2s")
            96 -> out += "SHA-384"
            128 -> out += listOf("SHA-512", "SHA3-512", "BLAKE2b", "Whirlpool")
            41 -> if (h.startsWith("*")) out += "MySQL 4.1+ (*HASH)"
        }
        return out
    }
}
