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
import java.net.URI

/**
 * Pulls a page plus its linked JavaScript and greps for hard-coded secrets:
 * API keys, tokens, private keys, cloud credentials. One of the highest-value
 * recon checks for modern web/JS apps. Root-free.
 */
class SecretFinderScanner : ScannerEngine {
    override val tool = ToolType.SECRET_FINDER

    private val maxJs = 25
    private val scriptRe = Regex("""<script[^>]+src=["']([^"']+)["']""", RegexOption.IGNORE_CASE)
    private val patterns = mapOf(
        "Google API key" to Regex("""AIza[0-9A-Za-z_\-]{35}"""),
        "AWS access key" to Regex("""AKIA[0-9A-Z]{16}"""),
        "AWS secret" to Regex("""(?i)aws_secret[^"']{0,20}["'][0-9a-zA-Z/+]{40}["']"""),
        "Slack token" to Regex("""xox[baprs]-[0-9A-Za-z\-]{10,}"""),
        "Slack webhook" to Regex("""https://hooks\.slack\.com/services/[A-Za-z0-9/]+"""),
        "GitHub token" to Regex("""gh[pousr]_[0-9A-Za-z]{36}"""),
        "Stripe key" to Regex("""(?:sk|pk|rk)_(?:live|test)_[0-9a-zA-Z]{20,}"""),
        "Google OAuth" to Regex("""[0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com"""),
        "Private key" to Regex("""-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"""),
        "JWT" to Regex("""eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"""),
        "Firebase URL" to Regex("""https://[a-z0-9\-]+\.firebaseio\.com"""),
        "Generic secret" to Regex("""(?i)(api[_-]?key|secret|passwd|password|token)["']?\s*[:=]\s*["'][0-9a-zA-Z_\-]{12,}["']""")
    )

    override fun run(target: Target, config: ScanConfig): Flow<ScanEvent> = flow {
        val start = System.currentTimeMillis()
        emit(ScanEvent.Started)
        val host = target.hostForTools
        val root = if (host.startsWith("http")) host else "https://$host"
        emit(ScanEvent.Line("Fetching $root and its scripts…", LineStream.SYSTEM))
        val page = ReconHttp.get(root, timeoutMs = 9000)
        if (page == null) { emit(ScanEvent.Failed("Target not reachable")); return@flow }

        val sources = linkedMapOf<String, String>()
        sources[root] = page.body
        val jsUrls = scriptRe.findAll(page.body).mapNotNull { abs(root, it.groupValues[1]) }
            .filter { it.endsWith(".js") || it.contains(".js?") }.distinct().take(maxJs).toList()
        emit(ScanEvent.Line("Scanning page + ${jsUrls.size} JS file(s)…", LineStream.SYSTEM))
        for (u in jsUrls) {
            ReconHttp.get(u, timeoutMs = 8000)?.let { if (it.code == 200) sources[u] = it.body }
        }

        val seen = HashSet<String>()
        var hits = 0
        for ((src, content) in sources) {
            for ((kind, re) in patterns) {
                for (m in re.findAll(content)) {
                    val v = m.value.take(60)
                    if (!seen.add("$kind|$v")) continue
                    hits++
                    emit(ScanEvent.Line("[!] $kind in ${shortName(src)}: $v", LineStream.STDERR))
                    emit(ScanEvent.FindingFound(Finding(tool.id, "Hard-coded $kind",
                        "$v  (${shortName(src)})", if (kind == "Generic secret" || kind == "JWT") Severity.MEDIUM else Severity.HIGH)))
                    if (hits >= 60) break
                }
            }
        }
        emit(ScanEvent.Line(if (hits == 0) "No secrets matched." else "Found $hits potential secret(s).", LineStream.SYSTEM))
        emit(ScanEvent.Completed(0, System.currentTimeMillis() - start))
    }.flowOn(Dispatchers.IO)

    private fun shortName(url: String): String = runCatching { URI(url).path.substringAfterLast('/').ifEmpty { url } }.getOrDefault(url)

    private fun abs(base: String, link: String): String? = runCatching {
        when {
            link.startsWith("http") -> link
            link.startsWith("//") -> "https:$link"
            link.startsWith("/") -> URI(base).resolve(link).toString()
            else -> URI("$base/").resolve(link).toString()
        }
    }.getOrNull()
}
