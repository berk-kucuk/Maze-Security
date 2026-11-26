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
 * Crawls a site (same-host, shallow) collecting links, forms and endpoints
 * referenced in JavaScript — useful for API/attack-surface discovery. Root-free.
 */
class WebCrawlerScanner : ScannerEngine {
    override val tool = ToolType.WEB_CRAWLER

    private val maxPages = 25
    private val hrefRe = Regex("""(?:href|src|action)\s*=\s*["']([^"'#]+)["']""", RegexOption.IGNORE_CASE)
    private val apiRe = Regex("""["'`](/(?:api|v\d|graphql|rest|internal)[A-Za-z0-9_\-/.]*)["'`]""")

    override fun run(target: Target, config: ScanConfig): Flow<ScanEvent> = flow {
        val start = System.currentTimeMillis()
        emit(ScanEvent.Started)
        val host = target.hostForTools
        val root = if (host.startsWith("http")) host.trimEnd('/') else "https://$host"
        val baseHost = runCatching { URI(root).host }.getOrNull()
        if (baseHost == null) { emit(ScanEvent.Failed("Bad URL")); return@flow }
        emit(ScanEvent.Line("Crawling $root (max $maxPages pages, same host)…", LineStream.SYSTEM))

        val queue = ArrayDeque<String>().apply { add(root) }
        val visited = LinkedHashSet<String>()
        val endpoints = LinkedHashSet<String>()
        val forms = mutableListOf<String>()

        while (queue.isNotEmpty() && visited.size < maxPages) {
            val url = queue.removeFirst()
            if (!visited.add(url)) continue
            val res = ReconHttp.get(url, timeoutMs = 8000) ?: continue
            val ct = res.headers.entries.firstOrNull { it.key.equals("Content-Type", true) }?.value ?: ""
            if (!ct.contains("html", true) && !ct.contains("javascript", true) && ct.isNotEmpty()) continue
            emit(ScanEvent.Line("[${res.code}] $url", LineStream.STDOUT))

            // API endpoints referenced anywhere in the body (incl. inline JS)
            apiRe.findAll(res.body).forEach { m ->
                if (endpoints.add(m.groupValues[1]))
                    emit(ScanEvent.Line("  ↳ endpoint ${m.groupValues[1]}", LineStream.STDERR))
            }
            if (res.body.contains("<form", true)) forms += url

            for (m in hrefRe.findAll(res.body)) {
                val link = absolutize(root, m.groupValues[1]) ?: continue
                val h = runCatching { URI(link).host }.getOrNull() ?: continue
                if (h == baseHost && link !in visited && queue.size + visited.size < maxPages * 2) queue.add(link)
            }
        }

        emit(ScanEvent.Line("Crawled ${visited.size} page(s); ${endpoints.size} endpoint(s); ${forms.size} form(s).", LineStream.SYSTEM))
        endpoints.forEach { emit(ScanEvent.FindingFound(Finding(tool.id, "Endpoint", it, Severity.INFO))) }
        if (forms.isNotEmpty())
            emit(ScanEvent.FindingFound(Finding(tool.id, "Forms found", "${forms.size} page(s) with <form>", Severity.LOW)))
        emit(ScanEvent.Completed(0, System.currentTimeMillis() - start))
    }.flowOn(Dispatchers.IO)

    private fun absolutize(base: String, link: String): String? = runCatching {
        when {
            link.startsWith("http") -> link
            link.startsWith("//") -> "https:$link"
            link.startsWith("/") -> URI(base).resolve(link).toString()
            link.startsWith("javascript:") || link.startsWith("mailto:") || link.startsWith("tel:") -> null
            else -> URI("$base/").resolve(link).toString()
        }
    }.getOrNull()
}
