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

/**
 * Discovers OpenAPI/Swagger specs at common locations, parses them and lists
 * every endpoint, method and parameter — the backbone of API testing. Root-free.
 */
class SwaggerScanner : ScannerEngine {
    override val tool = ToolType.SWAGGER

    private val specPaths = listOf(
        "/swagger.json", "/openapi.json", "/v2/api-docs", "/v3/api-docs",
        "/swagger/v1/swagger.json", "/api/swagger.json", "/api-docs", "/api/openapi.json",
        "/swagger/doc.json", "/api/v1/swagger.json", "/openapi.yaml", "/swagger.yaml",
        "/docs/swagger.json", "/.well-known/openapi.json"
    )

    override fun run(target: Target, config: ScanConfig): Flow<ScanEvent> = flow {
        val start = System.currentTimeMillis()
        emit(ScanEvent.Started)
        val host = target.hostForTools
        val base = if (host.startsWith("http")) host.trimEnd('/') else "https://$host"
        emit(ScanEvent.Line("Hunting for OpenAPI/Swagger spec on $base …", LineStream.SYSTEM))

        var found = false
        for (p in specPaths) {
            val url = "$base$p"
            val r = ReconHttp.get(url, timeoutMs = 8000) ?: continue
            if (r.code != 200 || r.body.length < 20) continue
            val json = runCatching { JSONObject(r.body) }.getOrNull() ?: continue
            val paths = json.optJSONObject("paths") ?: continue
            found = true
            val ver = json.optString("openapi", json.optString("swagger", "?"))
            val title = json.optJSONObject("info")?.optString("title") ?: ""
            emit(ScanEvent.Line("[+] Spec at $p (OpenAPI $ver${if (title.isNotEmpty()) ", \"$title\"" else ""})", LineStream.STDERR))
            emit(ScanEvent.FindingFound(Finding(tool.id, "OpenAPI spec exposed", "$url (v$ver)", Severity.MEDIUM)))

            val keys = paths.keys().asSequence().toList()
            emit(ScanEvent.Line("${keys.size} endpoint path(s):", LineStream.SYSTEM))
            for (path in keys) {
                val item = paths.optJSONObject(path) ?: continue
                val methods = item.keys().asSequence().filter {
                    it.lowercase() in setOf("get", "post", "put", "delete", "patch", "options", "head")
                }.map { it.uppercase() }.toList()
                emit(ScanEvent.Line("  ${methods.joinToString(",")}  $path", LineStream.STDOUT))
                val sensitive = Regex("(?i)(admin|user|token|auth|password|key|secret|internal|debug|delete|upload)").containsMatchIn(path)
                emit(ScanEvent.FindingFound(Finding(tool.id, "Endpoint $path",
                    methods.joinToString(","), if (sensitive) Severity.MEDIUM else Severity.INFO)))
            }
            break
        }
        if (!found) emit(ScanEvent.Line("No OpenAPI/Swagger spec found at common paths.", LineStream.SYSTEM))
        emit(ScanEvent.Completed(0, System.currentTimeMillis() - start))
    }.flowOn(Dispatchers.IO)
}
