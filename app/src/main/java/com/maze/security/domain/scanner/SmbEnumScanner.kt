package com.maze.security.domain.scanner

import com.maze.security.domain.model.Finding
import com.maze.security.domain.model.LineStream
import com.maze.security.domain.model.ScanConfig
import com.maze.security.domain.model.ScanEvent
import com.maze.security.domain.model.Severity
import com.maze.security.domain.model.Target
import com.maze.security.domain.model.ToolType
import jcifs.CIFSContext
import jcifs.config.PropertyConfiguration
import jcifs.context.BaseContext
import jcifs.smb.SmbFile
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.flowOn
import java.util.Properties

/**
 * Enumerates SMB shares and their anonymous/guest accessibility over SMB2/3
 * using jcifs-ng — a pure-Java client, so no root. Great for auditing file
 * shares exposed by your own servers (Samba, NAS, Windows).
 */
class SmbEnumScanner : ScannerEngine {
    override val tool = ToolType.SMB_ENUM

    private val commonShares = listOf("IPC\$", "ADMIN\$", "C\$", "shared", "share", "public", "backup", "data", "files", "www", "home")

    override fun run(target: Target, config: ScanConfig): Flow<ScanEvent> = flow {
        val start = System.currentTimeMillis()
        emit(ScanEvent.Started)
        val host = target.hostForTools.substringAfter("://").substringBefore('/').substringBefore(':')
        emit(ScanEvent.Line("SMB enumeration on $host (SMB2/3, jcifs-ng)…", LineStream.SYSTEM))

        val props = Properties().apply {
            setProperty("jcifs.smb.client.minVersion", "SMB202")
            setProperty("jcifs.smb.client.maxVersion", "SMB311")
            setProperty("jcifs.smb.client.responseTimeout", "8000")
            setProperty("jcifs.smb.client.connTimeout", "8000")
            setProperty("jcifs.smb.client.dfs.disabled", "true")
        }
        val base: CIFSContext = try {
            BaseContext(PropertyConfiguration(props))
        } catch (e: Exception) { emit(ScanEvent.Failed("jcifs init failed: ${e.message}")); return@flow }

        val contexts = listOf(
            "anonymous" to base.withAnonymousCredentials(),
            "guest" to base.withGuestCrendentials()
        )

        var listed = false
        for ((label, ctx) in contexts) {
            val shares = runCatching {
                SmbFile("smb://$host/", ctx).listFiles()?.map { it.name.trimEnd('/') } ?: emptyList()
            }.getOrNull()
            if (shares != null) {
                listed = true
                emit(ScanEvent.Line("[$label] shares: ${shares.joinToString(", ").ifEmpty { "(none returned)" }}", LineStream.STDERR))
                for (share in shares) probeShare(host, share, ctx, label)
                break
            } else {
                emit(ScanEvent.Line("[$label] share listing denied/failed.", LineStream.STDOUT))
            }
        }

        if (!listed) {
            emit(ScanEvent.Line("Listing blocked — probing common share names…", LineStream.SYSTEM))
            val ctx = contexts.first().second
            for (share in commonShares) probeShare(host, share, ctx, "anon")
        }
        emit(ScanEvent.Completed(0, System.currentTimeMillis() - start))
    }.flowOn(Dispatchers.IO)

    private suspend fun kotlinx.coroutines.flow.FlowCollector<ScanEvent>.probeShare(
        host: String, share: String, ctx: CIFSContext, cred: String
    ) {
        if (share.isEmpty()) return
        val url = "smb://$host/$share/"
        val f = runCatching { SmbFile(url, ctx) }.getOrNull() ?: return
        val readable = runCatching { f.canRead() && f.exists() }.getOrDefault(false)
        if (!readable) {
            emit(ScanEvent.Line("   - $share : no access ($cred)", LineStream.STDOUT)); return
        }
        val entries = runCatching { f.listFiles()?.take(15)?.map { it.name } ?: emptyList() }.getOrDefault(emptyList())
        val writable = runCatching { f.canWrite() }.getOrDefault(false)
        emit(ScanEvent.Line("   + $share : READABLE${if (writable) " + WRITABLE" else ""} ($cred) — ${entries.size} item(s)", LineStream.STDERR))
        entries.forEach { emit(ScanEvent.Line("       $it", LineStream.STDOUT)) }
        val sev = if (writable || share.equals("C\$", true) || share.equals("ADMIN\$", true)) Severity.HIGH else Severity.MEDIUM
        emit(ScanEvent.FindingFound(Finding(tool.id,
            "Accessible SMB share: $share",
            "$cred access, ${if (writable) "read+write" else "read"} at $url", sev)))
    }
}
