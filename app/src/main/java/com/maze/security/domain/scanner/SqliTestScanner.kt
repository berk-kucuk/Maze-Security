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
import kotlin.math.abs

/**
 * Lightweight SQL-injection probe: error-based (inject a quote, look for DB
 * error strings) and boolean-based (compare TRUE vs FALSE condition responses).
 * Active; your own targets only. Not a replacement for sqlmap.
 */
class SqliTestScanner : ScannerEngine {
    override val tool = ToolType.SQLI_TEST

    private val errorSignatures = listOf(
        "you have an error in your sql syntax", "warning: mysql", "mysql_fetch",
        "unclosed quotation mark", "quoted string not properly terminated",
        "pg_query", "postgresql", "sqlite_", "sqlite3.operationalerror",
        "ora-01756", "ora-00933", "odbc sql", "microsoft ole db", "sqlstate",
        "syntax error at or near", "unterminated quoted string"
    )

    override fun run(target: Target, config: ScanConfig): Flow<ScanEvent> = flow {
        val start = System.currentTimeMillis()
        emit(ScanEvent.Started)
        val p = WebInject.parse(target.hostForTools)
        emit(ScanEvent.Line("SQLi test on ${p.path}", LineStream.SYSTEM))
        val targets = if (p.params.isNotEmpty()) p.params.indices.map { it to p.params[it] }
        else { emit(ScanEvent.Line("No query params — add e.g. ?id=1 to test.", LineStream.SYSTEM)); emptyList() }
        if (targets.isEmpty()) { emit(ScanEvent.Completed(1, System.currentTimeMillis() - start)); return@flow }

        var vuln = 0
        for ((idx, kv) in targets) {
            val name = kv.first
            val orig = kv.second.ifEmpty { "1" }

            // --- error-based ---
            val errUrl = WebInject.withParam(p, idx, "$orig'")
            val errRes = ReconHttp.get(errUrl, timeoutMs = 8000)
            val sig = errRes?.body?.lowercase()?.let { b -> errorSignatures.firstOrNull { b.contains(it) } }
            if (sig != null) {
                vuln++
                emit(ScanEvent.Line("[!] param '$name' error-based SQLi (sig: \"$sig\")", LineStream.STDERR))
                emit(ScanEvent.FindingFound(Finding(tool.id, "Error-based SQLi: $name",
                    "DB error on quote injection at ${p.path}", Severity.HIGH)))
                continue
            }

            // --- boolean-based ---
            val trueUrl = WebInject.withParam(p, idx, "$orig' AND '1'='1")
            val falseUrl = WebInject.withParam(p, idx, "$orig' AND '1'='2")
            val tRes = ReconHttp.get(trueUrl, timeoutMs = 8000)
            val fRes = ReconHttp.get(falseUrl, timeoutMs = 8000)
            if (tRes != null && fRes != null) {
                val dt = tRes.body.length
                val df = fRes.body.length
                val diff = abs(dt - df)
                if (tRes.code == 200 && diff > 40 && dt > df) {
                    vuln++
                    emit(ScanEvent.Line("[!] param '$name' boolean-based SQLi (TRUE=$dt vs FALSE=$df bytes)", LineStream.STDERR))
                    emit(ScanEvent.FindingFound(Finding(tool.id, "Boolean-based SQLi: $name",
                        "Response differs on 1=1 vs 1=2 at ${p.path}", Severity.HIGH)))
                } else {
                    emit(ScanEvent.Line("[-] param '$name' no clear SQLi (Δ$diff bytes)", LineStream.STDOUT))
                }
            } else {
                emit(ScanEvent.Line("[-] param '$name' request failed", LineStream.STDOUT))
            }
        }
        if (vuln == 0) emit(ScanEvent.Line("No SQL injection detected.", LineStream.SYSTEM))
        emit(ScanEvent.Completed(0, System.currentTimeMillis() - start))
    }.flowOn(Dispatchers.IO)
}
