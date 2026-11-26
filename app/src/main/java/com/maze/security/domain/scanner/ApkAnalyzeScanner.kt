package com.maze.security.domain.scanner

import android.content.Context
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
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
import java.util.zip.ZipFile

/**
 * Static analysis of a local .apk: package metadata, requested permissions,
 * exported components, debuggable/backup flags, signing certificate, and a
 * bounded secret-regex sweep over the archive. Uses the Android PackageManager —
 * no root, no external decompiler. (Full DEX decompilation is out of scope.)
 */
class ApkAnalyzeScanner(private val context: Context) : ScannerEngine {
    override val tool = ToolType.APK_ANALYZE

    private val dangerousPerms = setOf(
        "READ_SMS", "SEND_SMS", "RECEIVE_SMS", "READ_CONTACTS", "WRITE_CONTACTS",
        "ACCESS_FINE_LOCATION", "RECORD_AUDIO", "CAMERA", "READ_CALL_LOG",
        "WRITE_CALL_LOG", "READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE",
        "REQUEST_INSTALL_PACKAGES", "SYSTEM_ALERT_WINDOW", "READ_PHONE_STATE"
    )
    private val secretRes = mapOf(
        "Google API key" to Regex("""AIza[0-9A-Za-z_\-]{35}"""),
        "AWS access key" to Regex("""AKIA[0-9A-Z]{16}"""),
        "Slack token" to Regex("""xox[baprs]-[0-9A-Za-z\-]{10,}"""),
        "Private key" to Regex("""-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"""),
        "Firebase URL" to Regex("""https://[a-z0-9\-]+\.firebaseio\.com""")
    )

    override fun run(target: Target, config: ScanConfig): Flow<ScanEvent> = flow {
        val start = System.currentTimeMillis()
        emit(ScanEvent.Started)
        val path = target.hostForTools.trim()
        val file = File(path)
        if (!file.canRead()) { emit(ScanEvent.Failed("Can't read APK at '$path'. Give a full file path.")); return@flow }
        emit(ScanEvent.Line("Analysing ${file.name} (${file.length() / 1024} KB)…", LineStream.SYSTEM))

        val pm = context.packageManager
        var flags = PackageManager.GET_PERMISSIONS or PackageManager.GET_ACTIVITIES or
            PackageManager.GET_SERVICES or PackageManager.GET_RECEIVERS or PackageManager.GET_PROVIDERS
        flags = flags or if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P)
            PackageManager.GET_SIGNING_CERTIFICATES else @Suppress("DEPRECATION") PackageManager.GET_SIGNATURES

        val info: PackageInfo? = runCatching { pm.getPackageArchiveInfo(path, flags) }.getOrNull()
        if (info == null) { emit(ScanEvent.Failed("Not a parseable APK (bad/encrypted manifest?).")); return@flow }
        val app = info.applicationInfo

        emit(ScanEvent.Line("== Package ==", LineStream.SYSTEM))
        emit(ScanEvent.Line("package   ${info.packageName}", LineStream.STDOUT))
        emit(ScanEvent.Line("version   ${info.versionName} (${pkgVersionCode(info)})", LineStream.STDOUT))
        if (app != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.N)
            emit(ScanEvent.Line("sdk       min ${app.minSdkVersion}, target ${app.targetSdkVersion}", LineStream.STDOUT))

        // --- risky flags ---
        if (app != null) {
            val debuggable = (app.flags and android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE) != 0
            val allowBackup = (app.flags and android.content.pm.ApplicationInfo.FLAG_ALLOW_BACKUP) != 0
            if (debuggable) {
                emit(ScanEvent.Line("[!] android:debuggable=true", LineStream.STDERR))
                emit(ScanEvent.FindingFound(Finding(tool.id, "Debuggable build", "App ships with debuggable=true", Severity.HIGH)))
            }
            if (allowBackup) {
                emit(ScanEvent.Line("[i] android:allowBackup=true", LineStream.STDOUT))
                emit(ScanEvent.FindingFound(Finding(tool.id, "Backup allowed", "allowBackup=true (data extractable via adb)", Severity.LOW)))
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N && app.targetSdkVersion < 28) {
                emit(ScanEvent.FindingFound(Finding(tool.id, "Cleartext traffic likely",
                    "targetSdk ${app.targetSdkVersion} < 28 → HTTP allowed by default", Severity.MEDIUM)))
            }
        }

        // --- permissions ---
        val perms = info.requestedPermissions?.toList() ?: emptyList()
        emit(ScanEvent.Line("== Permissions (${perms.size}) ==", LineStream.SYSTEM))
        perms.forEach { p ->
            val short = p.substringAfterLast('.')
            val danger = short in dangerousPerms
            emit(ScanEvent.Line("${if (danger) "[!]" else "   "} $p", if (danger) LineStream.STDERR else LineStream.STDOUT))
        }
        val dangerCount = perms.count { it.substringAfterLast('.') in dangerousPerms }
        if (dangerCount > 0)
            emit(ScanEvent.FindingFound(Finding(tool.id, "$dangerCount dangerous permission(s)",
                perms.filter { it.substringAfterLast('.') in dangerousPerms }.joinToString(", ") { it.substringAfterLast('.') }, Severity.LOW)))

        // --- exported components ---
        emit(ScanEvent.Line("== Exported components ==", LineStream.SYSTEM))
        val exported = buildList {
            info.activities?.filter { it.exported }?.forEach { add("activity ${it.name}") }
            info.services?.filter { it.exported }?.forEach { add("service ${it.name}") }
            info.receivers?.filter { it.exported }?.forEach { add("receiver ${it.name}") }
            info.providers?.filter { it.exported }?.forEach { add("provider ${it.name}") }
        }
        if (exported.isEmpty()) emit(ScanEvent.Line("(none exported)", LineStream.STDOUT))
        exported.forEach { emit(ScanEvent.Line("[exported] $it", LineStream.STDERR)) }
        if (exported.isNotEmpty())
            emit(ScanEvent.FindingFound(Finding(tool.id, "${exported.size} exported component(s)",
                "Reachable by other apps: ${exported.take(6).joinToString("; ")}${if (exported.size > 6) " …" else ""}", Severity.MEDIUM)))

        // --- signing certificate ---
        signerSha256(info)?.let { sha ->
            emit(ScanEvent.Line("== Signing cert SHA-256 ==", LineStream.SYSTEM))
            emit(ScanEvent.Line(sha, LineStream.STDOUT))
            emit(ScanEvent.FindingFound(Finding(tool.id, "Signing cert", sha, Severity.INFO)))
        }

        // --- bounded secret sweep ---
        emit(ScanEvent.Line("== Secret sweep ==", LineStream.SYSTEM))
        val hits = secretSweep(file)
        if (hits.isEmpty()) emit(ScanEvent.Line("No hard-coded secrets matched.", LineStream.STDOUT))
        hits.forEach { (kind, sample) ->
            emit(ScanEvent.Line("[!] $kind: $sample", LineStream.STDERR))
            emit(ScanEvent.FindingFound(Finding(tool.id, "Hard-coded $kind", sample, Severity.HIGH)))
        }

        emit(ScanEvent.Completed(0, System.currentTimeMillis() - start))
    }.flowOn(Dispatchers.IO)

    @Suppress("DEPRECATION")
    private fun pkgVersionCode(info: PackageInfo): Long =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) info.longVersionCode else info.versionCode.toLong()

    @Suppress("DEPRECATION")
    private fun signerSha256(info: PackageInfo): String? {
        val sig = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P)
            info.signingInfo?.apkContentsSigners?.firstOrNull()
        else info.signatures?.firstOrNull()
        val bytes = sig?.toByteArray() ?: return null
        return MessageDigest.getInstance("SHA-256").digest(bytes).joinToString(":") { "%02X".format(it) }
    }

    /** Scan archive entries for secret patterns, capped to keep it fast. */
    private fun secretSweep(apk: File): List<Pair<String, String>> {
        val out = LinkedHashMap<String, String>()
        var budget = 24L * 1024 * 1024 // 24 MB total read cap
        runCatching {
            ZipFile(apk).use { zip ->
                val entries = zip.entries()
                while (entries.hasMoreElements() && budget > 0 && out.size < secretRes.size) {
                    val e = entries.nextElement()
                    if (e.isDirectory || e.size > 6L * 1024 * 1024) continue
                    val name = e.name
                    if (!(name.endsWith(".dex") || name.endsWith(".xml") || name.endsWith(".json") ||
                          name.endsWith(".arsc") || name.endsWith(".properties") || name.startsWith("assets/"))) continue
                    val text = zip.getInputStream(e).use { it.readBytes() }.also { budget -= it.size }
                        .toString(Charsets.ISO_8859_1)
                    for ((kind, re) in secretRes) {
                        if (kind in out) continue
                        re.find(text)?.let { out[kind] = it.value.take(50) }
                    }
                }
            }
        }
        return out.toList()
    }
}
