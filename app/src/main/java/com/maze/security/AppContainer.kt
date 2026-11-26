package com.maze.security

import android.content.Context
import com.maze.security.data.history.TargetHistoryRepository
import com.maze.security.data.prefs.SettingsRepository
import com.maze.security.data.wordlist.WordlistManager
import com.maze.security.domain.model.ToolType
import com.maze.security.domain.scanner.BleGattScanner
import com.maze.security.domain.scanner.BtScanScanner
import com.maze.security.domain.scanner.ApkAnalyzeScanner
import com.maze.security.domain.scanner.AttackSurfaceScanner
import com.maze.security.domain.scanner.CmdInjectScanner
import com.maze.security.domain.scanner.ContentFuzzScanner
import com.maze.security.domain.scanner.CookieScanner
import com.maze.security.domain.scanner.CorsScanner
import com.maze.security.domain.scanner.CveLookupScanner
import com.maze.security.domain.scanner.GraphQlScanner
import com.maze.security.domain.scanner.HashCrackScanner
import com.maze.security.domain.scanner.HashIdScanner
import com.maze.security.domain.scanner.JwtCrackScanner
import com.maze.security.domain.scanner.LbDetectScanner
import com.maze.security.domain.scanner.NetcatScanner
import com.maze.security.domain.scanner.NucleiScanner
import com.maze.security.domain.scanner.OpenRedirectScanner
import com.maze.security.domain.scanner.ParamDiscoverScanner
import com.maze.security.domain.scanner.PasswordStatsScanner
import com.maze.security.domain.scanner.PingSweepScanner
import com.maze.security.domain.scanner.PortScanScanner
import com.maze.security.domain.scanner.SecretFinderScanner
import com.maze.security.domain.scanner.ShodanDbScanner
import com.maze.security.domain.scanner.SmbEnumScanner
import com.maze.security.domain.scanner.SqliTestScanner
import com.maze.security.domain.scanner.SwaggerScanner
import com.maze.security.domain.scanner.UsernameEnumScanner
import com.maze.security.domain.scanner.WebCrawlerScanner
import com.maze.security.domain.scanner.WordlistGenScanner
import com.maze.security.domain.scanner.XssTestScanner
import com.maze.security.domain.scanner.DirScanScanner
import com.maze.security.domain.scanner.DnsRecordsScanner
import com.maze.security.domain.scanner.DnsblScanner
import com.maze.security.domain.scanner.EncoderScanner
import com.maze.security.domain.scanner.FaviconHashScanner
import com.maze.security.domain.scanner.GeoIpScanner
import com.maze.security.domain.scanner.HarvesterScanner
import com.maze.security.domain.scanner.HashScanner
import com.maze.security.domain.scanner.HibpScanner
import com.maze.security.domain.scanner.HttpHeadersScanner
import com.maze.security.domain.scanner.HttpMethodsScanner
import com.maze.security.domain.scanner.HydraScanner
import com.maze.security.domain.scanner.InfoGatheringScanner
import com.maze.security.domain.scanner.JwtScanner
import com.maze.security.domain.scanner.MailSecurityScanner
import com.maze.security.domain.scanner.MedusaScanner
import com.maze.security.domain.scanner.NmapScanner
import com.maze.security.domain.scanner.PasswordAnalyzerScanner
import com.maze.security.domain.scanner.ReverseIpScanner
import com.maze.security.domain.scanner.RogueApScanner
import com.maze.security.domain.scanner.WifiScanScanner
import com.maze.security.domain.scanner.SmtpRelayScanner
import com.maze.security.domain.scanner.SnmpScanner
import com.maze.security.domain.scanner.SslTlsScanner
import com.maze.security.domain.scanner.SubdomainScanner
import com.maze.security.domain.scanner.SubdomainTakeoverScanner
import com.maze.security.domain.scanner.TechDetectScanner
import com.maze.security.domain.scanner.WafDetectScanner
import com.maze.security.domain.scanner.WaybackScanner
import com.maze.security.domain.scanner.WhoisScanner
import com.maze.security.domain.scanner.WordPressScanner
import com.maze.security.domain.scanner.ZoneTransferScanner
import com.maze.security.domain.scanner.ScannerEngine
import com.maze.security.native.NativeBinaries
import com.maze.security.native.ProcessRunner

/** Manual dependency container held by the Application. Keeps the app Hilt-free. */
class AppContainer(context: Context) {

    private val appContext = context.applicationContext

    val settings = SettingsRepository(context)
    val history = TargetHistoryRepository(context)
    val wordlists = WordlistManager(context)

    private val binaries = NativeBinaries(context)
    private val runner = ProcessRunner()

    private val engines: Map<ToolType, ScannerEngine> = mapOf(
        ToolType.INFO_GATHERING to InfoGatheringScanner(),
        ToolType.WHOIS to WhoisScanner(),
        ToolType.DNS_RECORDS to DnsRecordsScanner(),
        ToolType.SUBDOMAINS to SubdomainScanner(),
        ToolType.GEOIP to GeoIpScanner(),
        ToolType.REVERSE_IP to ReverseIpScanner(),
        ToolType.WAYBACK to WaybackScanner(),
        ToolType.HARVESTER to HarvesterScanner(),
        ToolType.HTTP_HEADERS to HttpHeadersScanner(),
        ToolType.TECH_DETECT to TechDetectScanner(),
        ToolType.DIR_SCAN to DirScanScanner(),
        ToolType.SSL_TLS to SslTlsScanner(),
        ToolType.WAF_DETECT to WafDetectScanner(),
        ToolType.CORS to CorsScanner(),
        ToolType.HTTP_METHODS to HttpMethodsScanner(),
        ToolType.COOKIES to CookieScanner(),
        ToolType.WORDPRESS to WordPressScanner(),
        ToolType.TAKEOVER to SubdomainTakeoverScanner(),
        ToolType.FAVICON to FaviconHashScanner(),
        ToolType.MAIL_SEC to MailSecurityScanner(),
        ToolType.DNSBL to DnsblScanner(),
        ToolType.ZONE_TRANSFER to ZoneTransferScanner(),
        ToolType.NMAP to NmapScanner(binaries, runner),
        ToolType.CVE_LOOKUP to CveLookupScanner(),
        ToolType.SMTP_RELAY to SmtpRelayScanner(),
        ToolType.SNMP to SnmpScanner(),
        ToolType.HYDRA to HydraScanner(binaries, runner),
        ToolType.MEDUSA to MedusaScanner(binaries, runner),
        ToolType.WIFI_SCAN to WifiScanScanner(appContext),
        ToolType.ROGUE_AP to RogueApScanner(appContext),
        ToolType.BT_SCAN to BtScanScanner(appContext),
        ToolType.BLE_GATT to BleGattScanner(appContext),
        ToolType.USERNAME_ENUM to UsernameEnumScanner(),
        ToolType.XSS_TEST to XssTestScanner(),
        ToolType.SQLI_TEST to SqliTestScanner(),
        ToolType.CMD_INJECT to CmdInjectScanner(),
        ToolType.CONTENT_FUZZ to ContentFuzzScanner(),
        ToolType.WEB_CRAWLER to WebCrawlerScanner(),
        ToolType.LB_DETECT to LbDetectScanner(),
        ToolType.PORT_SCAN to PortScanScanner(),
        ToolType.PING_SWEEP to PingSweepScanner(),
        ToolType.NETCAT to NetcatScanner(),
        ToolType.HASH_CRACK to HashCrackScanner(),
        ToolType.HASH_ID to HashIdScanner(),
        ToolType.WORDLIST_GEN to WordlistGenScanner(),
        ToolType.PASSWORD_STATS to PasswordStatsScanner(),
        ToolType.SMB_ENUM to SmbEnumScanner(),
        ToolType.APK_ANALYZE to ApkAnalyzeScanner(appContext),
        ToolType.NUCLEI to NucleiScanner(binaries, runner),
        ToolType.SHODAN_DB to ShodanDbScanner(),
        ToolType.ATTACK_SURFACE to AttackSurfaceScanner(),
        ToolType.SWAGGER to SwaggerScanner(),
        ToolType.GRAPHQL to GraphQlScanner(),
        ToolType.JWT_CRACK to JwtCrackScanner(),
        ToolType.PARAM_DISCOVER to ParamDiscoverScanner(),
        ToolType.OPEN_REDIRECT to OpenRedirectScanner(),
        ToolType.SECRET_FINDER to SecretFinderScanner(),
        ToolType.HASH to HashScanner(),
        ToolType.ENCODER to EncoderScanner(),
        ToolType.PASSWORD_ANALYZER to PasswordAnalyzerScanner(),
        ToolType.JWT to JwtScanner(),
        ToolType.HIBP to HibpScanner()
    )

    fun scannerFor(tool: ToolType): ScannerEngine = engines.getValue(tool)

    fun isToolAvailable(tool: ToolType): Boolean = engines.getValue(tool).isAvailable()
}
