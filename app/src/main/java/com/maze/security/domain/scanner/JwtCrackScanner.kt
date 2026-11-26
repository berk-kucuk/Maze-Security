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
import org.json.JSONObject
import java.io.File
import java.util.Base64
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Attacks a JWT: flags the alg:none bypass, and brute-forces the HMAC signing
 * secret (HS256/384/512) with a wordlist. A cracked secret means full token
 * forgery. Offline, root-free.
 */
class JwtCrackScanner : ScannerEngine {
    override val tool = ToolType.JWT_CRACK

    override fun run(target: Target, config: ScanConfig): Flow<ScanEvent> = flow {
        val start = System.currentTimeMillis()
        emit(ScanEvent.Started)
        val token = target.hostForTools.trim()
        val parts = token.split(".")
        if (parts.size != 3) { emit(ScanEvent.Failed("Not a JWT (need header.payload.signature).")); return@flow }

        val header = runCatching { JSONObject(String(b64url(parts[0]))) }.getOrNull()
        if (header == null) { emit(ScanEvent.Failed("Cannot decode JWT header.")); return@flow }
        val alg = header.optString("alg", "?")
        emit(ScanEvent.Line("Algorithm: $alg", LineStream.SYSTEM))
        runCatching { emit(ScanEvent.Line("Payload: ${String(b64url(parts[1])).take(300)}", LineStream.STDOUT)) }

        if (alg.equals("none", true)) {
            emit(ScanEvent.Line("[!] alg=none — signature not verified; forge freely.", LineStream.STDERR))
            emit(ScanEvent.FindingFound(Finding(tool.id, "JWT alg:none", "Token accepts unsigned payloads", Severity.HIGH)))
            emit(ScanEvent.Completed(0, System.currentTimeMillis() - start)); return@flow
        }
        val macAlg = when (alg.uppercase()) {
            "HS256" -> "HmacSHA256"; "HS384" -> "HmacSHA384"; "HS512" -> "HmacSHA512"
            else -> { emit(ScanEvent.Line("Only HS256/384/512 can be brute-forced here (alg=$alg).", LineStream.SYSTEM))
                emit(ScanEvent.Completed(0, System.currentTimeMillis() - start)); return@flow }
        }
        val wl = config.wordlistPath?.let { File(it) }
        if (wl == null || !wl.canRead()) { emit(ScanEvent.Failed("Select a secret wordlist.")); return@flow }

        val signingInput = "${parts[0]}.${parts[1]}".toByteArray(Charsets.US_ASCII)
        val expected = parts[2]
        emit(ScanEvent.Line("Brute-forcing $alg secret with ${wl.name}…", LineStream.SYSTEM))
        var tried = 0; var secret: String? = null
        wl.bufferedReader().useLines { seq ->
            for (raw in seq) {
                val key = raw.trimEnd('\n', '\r')
                if (key.isEmpty()) continue
                tried++
                val mac = Mac.getInstance(macAlg)
                mac.init(SecretKeySpec(key.toByteArray(), macAlg))
                val sig = b64urlEncode(mac.doFinal(signingInput))
                if (sig == expected) { secret = key; break }
                if (tried % 20000 == 0) emit(ScanEvent.Line("…tried $tried", LineStream.STDOUT))
            }
        }
        if (secret != null) {
            emit(ScanEvent.Line("[+] SECRET FOUND: \"$secret\" (after $tried)", LineStream.STDERR))
            emit(ScanEvent.FindingFound(Finding(tool.id, "JWT secret cracked", "$alg secret = \"$secret\" — tokens can be forged", Severity.HIGH)))
        } else emit(ScanEvent.Line("[-] Secret not in ${wl.name} ($tried words).", LineStream.SYSTEM))
        emit(ScanEvent.Completed(if (secret != null) 0 else 1, System.currentTimeMillis() - start))
    }.flowOn(Dispatchers.IO)

    private fun b64url(s: String): ByteArray =
        Base64.getUrlDecoder().decode(s.padEnd((s.length + 3) / 4 * 4, '='))

    private fun b64urlEncode(b: ByteArray): String =
        Base64.getUrlEncoder().withoutPadding().encodeToString(b)
}
