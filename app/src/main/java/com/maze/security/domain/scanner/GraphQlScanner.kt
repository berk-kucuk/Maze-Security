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
 * Finds GraphQL endpoints and tests whether schema introspection is enabled —
 * a very common and high-impact API misconfiguration. Root-free.
 */
class GraphQlScanner : ScannerEngine {
    override val tool = ToolType.GRAPHQL

    private val endpoints = listOf(
        "/graphql", "/api/graphql", "/v1/graphql", "/v2/graphql", "/graphql/console",
        "/graphiql", "/api/graphiql", "/query", "/gql", "/graphql/v1", "/.netlify/functions/graphql"
    )
    private val introspection =
        """{"query":"query{__schema{queryType{name} types{name kind}}}"}"""

    override fun run(target: Target, config: ScanConfig): Flow<ScanEvent> = flow {
        val start = System.currentTimeMillis()
        emit(ScanEvent.Started)
        val host = target.hostForTools
        val base = if (host.startsWith("http")) host.trimEnd('/') else "https://$host"
        emit(ScanEvent.Line("Probing GraphQL endpoints on $base …", LineStream.SYSTEM))

        var any = false
        for (ep in endpoints) {
            val url = "$base$ep"
            val r = ReconHttp.post(url, introspection, timeoutMs = 8000) ?: continue
            val body = r.body
            val looksGraphQl = body.contains("__schema") || body.contains("\"data\"") ||
                body.contains("errors") && body.contains("query")
            if (r.code !in intArrayOf(200, 400) && !looksGraphQl) continue
            val json = runCatching { JSONObject(body) }.getOrNull()
            val schema = json?.optJSONObject("data")?.optJSONObject("__schema")
            when {
                schema != null -> {
                    any = true
                    val types = schema.optJSONArray("types")?.length() ?: 0
                    emit(ScanEvent.Line("[!] $ep — introspection ENABLED ($types types)", LineStream.STDERR))
                    emit(ScanEvent.FindingFound(Finding(tool.id, "GraphQL introspection enabled",
                        "$url exposes full schema ($types types)", Severity.HIGH)))
                }
                looksGraphQl -> {
                    any = true
                    val disabled = body.contains("introspection", true) && body.contains("disabled", true)
                    emit(ScanEvent.Line("[+] $ep — GraphQL present${if (disabled) " (introspection disabled)" else ""}", LineStream.STDOUT))
                    emit(ScanEvent.FindingFound(Finding(tool.id, "GraphQL endpoint", url,
                        if (disabled) Severity.INFO else Severity.LOW)))
                }
            }
        }
        if (!any) emit(ScanEvent.Line("No GraphQL endpoint responded.", LineStream.SYSTEM))
        emit(ScanEvent.Completed(0, System.currentTimeMillis() - start))
    }.flowOn(Dispatchers.IO)
}
