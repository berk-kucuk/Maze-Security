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
 * Tests common redirect parameters for an off-site (open) redirect by injecting
 * an external URL and watching the Location header / meta refresh / JS. Active;
 * your own targets only. Root-free.
 */
class OpenRedirectScanner : ScannerEngine {
    override val tool = ToolType.OPEN_REDIRECT

    private val canary = "onyx-evil.example"
    private val payloads = listOf("https://$canary", "//$canary", "https:/$canary", "https://$canary/%2e%2e")
    private val redirParams = listOf(
        "url", "next", "redirect", "redirect_url", "redirect_uri", "return", "returnUrl", "return_url",
        "returnTo", "dest", "destination", "continue", "r", "u", "link", "to", "out", "view", "go",
        "target", "redir", "redirectback", "callback", "forward", "image_url", "goto"
    )

    override fun run(target: Target, config: ScanConfig): Flow<ScanEvent> = flow {
        val start = System.currentTimeMillis()
        emit(ScanEvent.Started)
        val host = target.hostForTools
        val path = (if (host.startsWith("http")) host else "https://$host").substringBefore('?')
        emit(ScanEvent.Line("Open-redirect test on $path (${redirParams.size} params)…", LineStream.SYSTEM))

        var vuln = 0
        for (p in redirParams) {
            for (pl in payloads) {
                val url = "$path?$p=${java.net.URLEncoder.encode(pl, "UTF-8")}"
                // Don't auto-follow: inspect the redirect response itself.
                val r = ReconHttp.get(url, followRedirects = false, timeoutMs = 7000) ?: continue
                val loc = r.headers.entries.firstOrNull { it.key.equals("Location", true) }?.value ?: ""
                val viaHeader = r.code in 300..399 && loc.contains(canary)
                val viaBody = r.body.contains("url=$pl", true) || r.body.contains("location", true) && r.body.contains(canary)
                if (viaHeader || viaBody) {
                    vuln++
                    val how = if (viaHeader) "Location: $loc" else "meta/js redirect"
                    emit(ScanEvent.Line("[!] '$p' → open redirect ($how)", LineStream.STDERR))
                    emit(ScanEvent.FindingFound(Finding(tool.id, "Open redirect: $p",
                        "$path?$p= redirects to attacker URL ($how)", Severity.MEDIUM)))
                    break
                }
            }
        }
        emit(ScanEvent.Line(if (vuln == 0) "No open redirect detected." else "Found $vuln open-redirect param(s).", LineStream.SYSTEM))
        emit(ScanEvent.Completed(0, System.currentTimeMillis() - start))
    }.flowOn(Dispatchers.IO)
}
