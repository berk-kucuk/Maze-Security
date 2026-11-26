package com.maze.security.domain.model

/** Broad grouping used for the dashboard filter chips. */
enum class ToolCategory(val label: String) {
    ALL("All"), RECON("Recon"), OSINT("OSINT"), WEB("Web"), API("API"), MAIL_DNS("Mail/DNS"),
    NETWORK("Network"), BRUTE("Brute"), WIRELESS("Wireless"), UTIL("Utility")
}

/** What the tool expects the user to enter as its target/input. */
enum class InputKind { HOST, TEXT, PASSWORD, NONE }

/** The scanning tools exposed on the dashboard. */
enum class ToolType(
    val id: String,
    val title: String,
    val subtitle: String,
    val category: ToolCategory,
    val requiresBinary: Boolean = false,
    val requiresWordlist: Boolean = false,
    val input: InputKind = InputKind.HOST
) {
    // ---- Recon ----
    INFO_GATHERING("info", "Information Gathering", "DNS, reverse DNS, HTTP, TLS, banners", ToolCategory.RECON),
    WHOIS("whois", "WHOIS Lookup", "Registration, registrar, dates (IANA chain)", ToolCategory.RECON),
    DNS_RECORDS("dns", "DNS Records", "A/AAAA/MX/NS/TXT/CNAME/SOA/CAA via DoH", ToolCategory.RECON),
    SUBDOMAINS("subdomains", "Subdomain Enumeration", "crt.sh + DNS brute", ToolCategory.RECON),
    GEOIP("geoip", "GeoIP & ASN", "Geolocation, ISP, ASN, organisation", ToolCategory.RECON),
    REVERSE_IP("revip", "Reverse IP", "Other domains sharing the IP", ToolCategory.RECON),
    WAYBACK("wayback", "Wayback URLs", "Archived URLs from the Wayback Machine", ToolCategory.RECON),
    HARVESTER("harvester", "Email & Link Harvester", "Collect emails and links from a page", ToolCategory.RECON),
    SHODAN_DB("shodandb", "Shodan InternetDB", "Open ports, CVEs, hostnames for an IP (no key)", ToolCategory.RECON),
    ATTACK_SURFACE("attacksurface", "Attack Surface", "Resolve + top ports + HTTP fingerprint pipeline", ToolCategory.RECON),

    // ---- Web ----
    HTTP_HEADERS("headers", "HTTP Security Headers", "HSTS/CSP audit + info leaks", ToolCategory.WEB),
    TECH_DETECT("tech", "Tech / CMS Detection", "Server, framework, WordPress fingerprint", ToolCategory.WEB),
    DIR_SCAN("dirscan", "Directory Scanner", "Common paths & sensitive files (soft-404 aware)", ToolCategory.WEB),
    SSL_TLS("ssltls", "SSL/TLS Deep Scan", "Protocols, ciphers, weak config, cert chain", ToolCategory.WEB),
    WAF_DETECT("waf", "WAF Detection", "Cloudflare/Akamai/Imperva fingerprint", ToolCategory.WEB),
    CORS("cors", "CORS Misconfiguration", "Reflective / wildcard ACAO test", ToolCategory.WEB),
    HTTP_METHODS("methods", "HTTP Methods", "OPTIONS/PUT/DELETE/TRACE test", ToolCategory.WEB),
    COOKIES("cookies", "Cookie Security", "Secure / HttpOnly / SameSite audit", ToolCategory.WEB),
    WORDPRESS("wpscan", "WordPress Scanner", "Users, version, xmlrpc, endpoints", ToolCategory.WEB),
    TAKEOVER("takeover", "Subdomain Takeover", "Dangling CNAME fingerprint check", ToolCategory.WEB),
    FAVICON("favicon", "Favicon Hash", "Shodan-style favicon fingerprint", ToolCategory.WEB),

    // ---- OSINT ----
    USERNAME_ENUM("usernenum", "Username Enumeration", "Check a username across popular sites (Sherlock-style)", ToolCategory.OSINT, input = InputKind.TEXT),

    // ---- Web (active testers) ----
    XSS_TEST("xsstest", "XSS Tester", "Reflected XSS probe on URL parameters", ToolCategory.WEB),
    SQLI_TEST("sqlitest", "SQLi Tester", "Error / boolean SQL injection probe", ToolCategory.WEB),
    CMD_INJECT("cmdi", "Command Injection", "Time/echo-based OS command injection probe", ToolCategory.WEB),
    CONTENT_FUZZ("fuzz", "Content Fuzzer (FUZZ)", "ffuf-style FUZZ-keyword fuzzing", ToolCategory.WEB, requiresWordlist = true),
    WEB_CRAWLER("crawler", "Web Crawler", "Spider links, forms & JS endpoints", ToolCategory.WEB),
    LB_DETECT("lbd", "Load Balancer Detect", "Server/Date/cookie-based LB fingerprint", ToolCategory.WEB),
    PARAM_DISCOVER("paramdisc", "Parameter Discovery", "Find hidden GET parameters (Arjun-style)", ToolCategory.WEB),
    OPEN_REDIRECT("openredir", "Open Redirect", "Test redirect params for off-site redirect", ToolCategory.WEB),
    SECRET_FINDER("secretfind", "Secret Finder", "Scan page + JS for API keys & tokens", ToolCategory.WEB),
    NUCLEI("nuclei", "Nuclei", "Template-based vulnerability scanner", ToolCategory.WEB, requiresBinary = true),

    // ---- API ----
    SWAGGER("swagger", "API / Swagger Parser", "Find & parse OpenAPI/Swagger specs, list endpoints", ToolCategory.API),
    GRAPHQL("graphql", "GraphQL Scanner", "Introspection + endpoint detection", ToolCategory.API),
    JWT_CRACK("jwtcrack", "JWT Secret Cracker", "Brute HS256/384/512 secret + alg:none", ToolCategory.API, requiresWordlist = true, input = InputKind.TEXT),

    // ---- Mail / DNS ----
    MAIL_SEC("mailsec", "Mail Security (SPF/DMARC/DKIM)", "Analyse email auth records", ToolCategory.MAIL_DNS),
    DNSBL("dnsbl", "DNSBL / Blacklist", "Check IP against spam blocklists", ToolCategory.MAIL_DNS),
    ZONE_TRANSFER("axfr", "Zone Transfer (AXFR)", "Test nameservers for open AXFR", ToolCategory.MAIL_DNS),

    // ---- Network / Service ----
    NMAP("nmap", "Nmap", "Connect scan (-sT) + service detection", ToolCategory.NETWORK, requiresBinary = true),
    CVE_LOOKUP("cve", "CVE Lookup", "Search known CVEs by product/keyword", ToolCategory.NETWORK, input = InputKind.TEXT),
    SMTP_RELAY("smtp", "SMTP Relay Test", "Banner, VRFY, open-relay check", ToolCategory.NETWORK),
    SNMP("snmp", "SNMP Community Check", "Try common community strings (UDP)", ToolCategory.NETWORK),
    PORT_SCAN("portscan", "TCP Port Scan (binary-free)", "Pure-Kotlin connect scan + banner grab", ToolCategory.NETWORK),
    PING_SWEEP("pingsweep", "Ping Sweep", "Discover live hosts in a /24 subnet (no root)", ToolCategory.NETWORK),
    NETCAT("netcat", "Netcat (connect)", "TCP connect, banner grab, send data", ToolCategory.NETWORK),
    SMB_ENUM("smbenum", "SMB Enumeration", "Shares, access & signing over SMB2/3 (jcifs)", ToolCategory.NETWORK),

    // ---- Brute ----
    HYDRA("hydra", "Hydra", "Parallel login brute-force", ToolCategory.BRUTE, requiresBinary = true, requiresWordlist = true),
    MEDUSA("medusa", "Medusa", "Modular brute-force (alt engine)", ToolCategory.BRUTE, requiresBinary = true, requiresWordlist = true),
    HASH_CRACK("hashcrack", "Hash Cracker (wordlist)", "Crack MD5/SHA1/256/512 with a wordlist", ToolCategory.BRUTE, requiresWordlist = true, input = InputKind.TEXT),

    // ---- Wireless (root-free, device radios) ----
    WIFI_SCAN("wifiscan", "WiFi Scanner & Audit", "Nearby APs, encryption, open/WEP/WPS/PMF audit", ToolCategory.WIRELESS, input = InputKind.NONE),
    ROGUE_AP("rogueap", "Rogue AP / Evil-Twin", "Duplicate SSIDs, mixed encryption, hidden SSIDs", ToolCategory.WIRELESS, input = InputKind.NONE),
    BT_SCAN("btscan", "Bluetooth / BLE Scanner", "Classic + BLE discovery, RSSI, services, vendor", ToolCategory.WIRELESS, input = InputKind.NONE),
    BLE_GATT("blegatt", "BLE GATT Explorer", "Connect by MAC, dump services & characteristics", ToolCategory.WIRELESS, input = InputKind.TEXT),

    // ---- Utility (offline) ----
    HASH("hash", "Hash Generator", "MD5/SHA1/SHA256/SHA512 of input", ToolCategory.UTIL, input = InputKind.TEXT),
    ENCODER("encoder", "Encode / Decode", "Base64, Hex, URL both ways", ToolCategory.UTIL, input = InputKind.TEXT),
    PASSWORD_ANALYZER("pwcheck", "Password Analyzer", "Entropy, charset, crack-time estimate", ToolCategory.UTIL, input = InputKind.PASSWORD),
    JWT("jwt", "JWT Decoder", "Decode & audit a JSON Web Token", ToolCategory.UTIL, input = InputKind.TEXT),
    HIBP("hibp", "Have I Been Pwned", "Password breach check (k-anonymity)", ToolCategory.UTIL, input = InputKind.PASSWORD),
    HASH_ID("hashid", "Hash Identifier", "Identify a hash's type by format & length", ToolCategory.UTIL, input = InputKind.TEXT),
    WORDLIST_GEN("wordgen", "Wordlist Generator", "Mutations, leetspeak & years from a base word", ToolCategory.UTIL, input = InputKind.TEXT),
    APK_ANALYZE("apk", "APK Analyzer", "Manifest, permissions, exported components, cert, secrets", ToolCategory.UTIL, input = InputKind.TEXT),
    PASSWORD_STATS("pwstats", "Password List Stats", "Pipal-style analysis of a wordlist", ToolCategory.UTIL, requiresWordlist = true, input = InputKind.NONE);

    companion object {
        fun fromId(id: String): ToolType = entries.first { it.id == id }
    }
}
