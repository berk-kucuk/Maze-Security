package com.maze.security.ui.screens.dashboard

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material.icons.filled.AccountTree
import androidx.compose.material.icons.filled.AlternateEmail
import androidx.compose.material.icons.filled.Android
import androidx.compose.material.icons.filled.Api
import androidx.compose.material.icons.filled.Badge
import androidx.compose.material.icons.filled.Balance
import androidx.compose.material.icons.filled.BarChart
import androidx.compose.material.icons.filled.Block
import androidx.compose.material.icons.filled.Bluetooth
import androidx.compose.material.icons.filled.BluetoothSearching
import androidx.compose.material.icons.filled.Bolt
import androidx.compose.material.icons.filled.BugReport
import androidx.compose.material.icons.filled.Cable
import androidx.compose.material.icons.filled.Code
import androidx.compose.material.icons.filled.Cookie
import androidx.compose.material.icons.filled.Dns
import androidx.compose.material.icons.filled.Email
import androidx.compose.material.icons.filled.Fingerprint
import androidx.compose.material.icons.filled.FolderOpen
import androidx.compose.material.icons.filled.FolderShared
import androidx.compose.material.icons.filled.FormatListBulleted
import androidx.compose.material.icons.filled.History
import androidx.compose.material.icons.filled.Http
import androidx.compose.material.icons.filled.Hub
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.Lan
import androidx.compose.material.icons.filled.Launch
import androidx.compose.material.icons.filled.ListAlt
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.LockOpen
import androidx.compose.material.icons.filled.ManageSearch
import androidx.compose.material.icons.filled.MarkEmailRead
import androidx.compose.material.icons.filled.Memory
import androidx.compose.material.icons.filled.Password
import androidx.compose.material.icons.filled.PersonSearch
import androidx.compose.material.icons.filled.Pin
import androidx.compose.material.icons.filled.Public
import androidx.compose.material.icons.filled.Radar
import androidx.compose.material.icons.filled.Router
import androidx.compose.material.icons.filled.Schema
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Sensors
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.SettingsEthernet
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Storage
import androidx.compose.material.icons.filled.SwapHoriz
import androidx.compose.material.icons.filled.SyncAlt
import androidx.compose.material.icons.filled.Tag
import androidx.compose.material.icons.filled.Terminal
import androidx.compose.material.icons.filled.Token
import androidx.compose.material.icons.filled.Transform
import androidx.compose.material.icons.filled.TravelExplore
import androidx.compose.material.icons.filled.Tune
import androidx.compose.material.icons.filled.VpnKey
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material.icons.filled.Wifi
import androidx.compose.material.icons.filled.WifiTethering
import androidx.compose.material.icons.filled.Wysiwyg
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.maze.security.AppContainer
import com.maze.security.domain.model.ToolCategory
import com.maze.security.domain.model.ToolType
import com.maze.security.ui.SessionViewModel
import com.maze.security.ui.components.GlassCard
import com.maze.security.ui.components.GlassIconTile
import com.maze.security.ui.components.NeutralPill
import com.maze.security.ui.components.Pill
import com.maze.security.ui.theme.MazeRed

/** Meaningful, recognisable icon per tool (monochrome — tinted by the theme). */
private fun iconFor(tool: ToolType): ImageVector = when (tool) {
    ToolType.INFO_GATHERING -> Icons.Filled.TravelExplore
    ToolType.WHOIS -> Icons.Filled.Badge
    ToolType.DNS_RECORDS -> Icons.Filled.Dns
    ToolType.SUBDOMAINS -> Icons.Filled.AccountTree
    ToolType.GEOIP -> Icons.Filled.Public
    ToolType.REVERSE_IP -> Icons.Filled.Lan
    ToolType.WAYBACK -> Icons.Filled.History
    ToolType.HARVESTER -> Icons.Filled.Email
    ToolType.SHODAN_DB -> Icons.Filled.Public
    ToolType.ATTACK_SURFACE -> Icons.Filled.Hub
    ToolType.USERNAME_ENUM -> Icons.Filled.PersonSearch
    ToolType.HTTP_HEADERS -> Icons.Filled.Http
    ToolType.TECH_DETECT -> Icons.Filled.Memory
    ToolType.DIR_SCAN -> Icons.Filled.FolderOpen
    ToolType.SSL_TLS -> Icons.Filled.Lock
    ToolType.WAF_DETECT -> Icons.Filled.Shield
    ToolType.CORS -> Icons.Filled.Security
    ToolType.HTTP_METHODS -> Icons.Filled.SwapHoriz
    ToolType.COOKIES -> Icons.Filled.Cookie
    ToolType.WORDPRESS -> Icons.Filled.Wysiwyg
    ToolType.TAKEOVER -> Icons.Filled.Warning
    ToolType.FAVICON -> Icons.Filled.Fingerprint
    ToolType.XSS_TEST -> Icons.Filled.Code
    ToolType.SQLI_TEST -> Icons.Filled.Storage
    ToolType.CMD_INJECT -> Icons.Filled.Terminal
    ToolType.CONTENT_FUZZ -> Icons.Filled.ManageSearch
    ToolType.WEB_CRAWLER -> Icons.Filled.Hub
    ToolType.LB_DETECT -> Icons.Filled.Balance
    ToolType.PARAM_DISCOVER -> Icons.Filled.Tune
    ToolType.OPEN_REDIRECT -> Icons.Filled.Launch
    ToolType.SECRET_FINDER -> Icons.Filled.VpnKey
    ToolType.NUCLEI -> Icons.Filled.Bolt
    ToolType.SWAGGER -> Icons.Filled.Api
    ToolType.GRAPHQL -> Icons.Filled.Schema
    ToolType.JWT_CRACK -> Icons.Filled.Key
    ToolType.MAIL_SEC -> Icons.Filled.MarkEmailRead
    ToolType.DNSBL -> Icons.Filled.Block
    ToolType.ZONE_TRANSFER -> Icons.Filled.SyncAlt
    ToolType.NMAP -> Icons.Filled.Radar
    ToolType.CVE_LOOKUP -> Icons.Filled.BugReport
    ToolType.SMTP_RELAY -> Icons.Filled.AlternateEmail
    ToolType.SNMP -> Icons.Filled.Router
    ToolType.PORT_SCAN -> Icons.Filled.SettingsEthernet
    ToolType.PING_SWEEP -> Icons.Filled.Sensors
    ToolType.NETCAT -> Icons.Filled.Cable
    ToolType.SMB_ENUM -> Icons.Filled.FolderShared
    ToolType.HYDRA -> Icons.Filled.Key
    ToolType.MEDUSA -> Icons.Filled.VpnKey
    ToolType.HASH_CRACK -> Icons.Filled.LockOpen
    ToolType.WIFI_SCAN -> Icons.Filled.Wifi
    ToolType.ROGUE_AP -> Icons.Filled.WifiTethering
    ToolType.BT_SCAN -> Icons.Filled.Bluetooth
    ToolType.BLE_GATT -> Icons.Filled.BluetoothSearching
    ToolType.HASH -> Icons.Filled.Tag
    ToolType.ENCODER -> Icons.Filled.Transform
    ToolType.PASSWORD_ANALYZER -> Icons.Filled.Password
    ToolType.JWT -> Icons.Filled.Token
    ToolType.HIBP -> Icons.Filled.Warning
    ToolType.HASH_ID -> Icons.Filled.Pin
    ToolType.WORDLIST_GEN -> Icons.Filled.FormatListBulleted
    ToolType.PASSWORD_STATS -> Icons.Filled.BarChart
    ToolType.APK_ANALYZE -> Icons.Filled.Android
}

@Composable
fun DashboardScreen(
    container: AppContainer,
    session: SessionViewModel,
    onToolSelected: () -> Unit,
    onOpenSettings: () -> Unit,
    onOpenWordlists: () -> Unit
) {
    var category by remember { mutableStateOf(ToolCategory.ALL) }
    var query by remember { mutableStateOf("") }
    val q = query.trim().lowercase()
    val tools = ToolType.entries.filter {
        // Hide tools whose native binary isn't bundled for this CPU (e.g. nuclei) —
        // they can only error out. hydra/medusa/nmap stay (their .so ships per-ABI).
        !(it.requiresBinary && !container.isToolAvailable(it)) &&
            (category == ToolCategory.ALL || it.category == category) &&
            (q.isEmpty() || it.title.lowercase().contains(q) || it.subtitle.lowercase().contains(q) ||
                it.category.label.lowercase().contains(q))
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background)
            .statusBarsPadding()
    ) {
        // Header
        Row(
            modifier = Modifier.fillMaxWidth().padding(start = 20.dp, end = 12.dp, top = 20.dp, bottom = 6.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Row(Modifier.weight(1f), verticalAlignment = Alignment.CenterVertically) {
                Icon(
                    painter = painterResource(id = com.maze.security.R.drawable.ic_onyx_logo),
                    contentDescription = "ONYX",
                    tint = MaterialTheme.colorScheme.onBackground,
                    modifier = Modifier.size(42.dp)
                )
                Spacer(Modifier.width(12.dp))
                Column {
                    Text("ONYX",
                        style = MaterialTheme.typography.headlineSmall.copy(letterSpacing = 3.sp),
                        color = MaterialTheme.colorScheme.onBackground, fontWeight = FontWeight.SemiBold)
                    Text("for Maze Linux · ${ToolType.entries.size} tools",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
            HeaderButton(Icons.Filled.ListAlt, "Wordlists", onOpenWordlists)
            Spacer(Modifier.width(4.dp))
            HeaderButton(Icons.Filled.Settings, "Settings", onOpenSettings)
        }

        // Search
        GlassCard(
            corner = 14.dp,
            modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp)
        ) {
            Row(Modifier.padding(horizontal = 14.dp, vertical = 12.dp), verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Filled.Search, contentDescription = null,
                    tint = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.size(20.dp))
                Spacer(Modifier.width(10.dp))
                androidx.compose.foundation.text.BasicTextField(
                    value = query,
                    onValueChange = { query = it },
                    singleLine = true,
                    textStyle = MaterialTheme.typography.bodyLarge.copy(color = MaterialTheme.colorScheme.onBackground),
                    cursorBrush = androidx.compose.ui.graphics.SolidColor(MaterialTheme.colorScheme.onBackground),
                    modifier = Modifier.weight(1f),
                    decorationBox = { inner ->
                        if (query.isEmpty()) Text("Search ${ToolType.entries.size} tools…",
                            style = MaterialTheme.typography.bodyLarge,
                            color = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.7f))
                        inner()
                    }
                )
            }
        }

        // Category chips
        Row(
            modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 4.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            ToolCategory.entries.forEach { cat ->
                CategoryChip(cat.label, category == cat) { category = cat }
            }
        }

        Text("${tools.size} tools", style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(start = 20.dp, top = 8.dp, bottom = 2.dp))

        LazyColumn(
            contentPadding = androidx.compose.foundation.layout.PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            items(tools) { tool ->
                ToolCard(tool, container.isToolAvailable(tool)) {
                    session.selectTool(tool); onToolSelected()
                }
            }
        }
    }
}

@Composable
private fun HeaderButton(icon: ImageVector, desc: String, onClick: () -> Unit) {
    GlassIconTile(size = 42.dp, corner = 12.dp) {
        Box(Modifier.size(42.dp).clickable(onClick = onClick), contentAlignment = Alignment.Center) {
            Icon(icon, contentDescription = desc, tint = MaterialTheme.colorScheme.onBackground,
                modifier = Modifier.size(20.dp))
        }
    }
}

@Composable
private fun CategoryChip(label: String, selected: Boolean, onClick: () -> Unit) {
    val shape = RoundedCornerShape(50)
    val fg = MaterialTheme.colorScheme.onBackground
    val bg = if (selected) fg else fg.copy(alpha = 0.05f)
    val textColor = if (selected) MaterialTheme.colorScheme.background else fg
    Box(
        Modifier
            .clip(shape)
            .background(bg)
            .border(1.dp, fg.copy(alpha = if (selected) 0f else 0.12f), shape)
            .clickable(onClick = onClick)
            .padding(horizontal = 16.dp, vertical = 8.dp)
    ) {
        Text(label, style = MaterialTheme.typography.labelLarge, color = textColor,
            fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium)
    }
}

@Composable
private fun ToolCard(tool: ToolType, available: Boolean, onClick: () -> Unit) {
    GlassCard(modifier = Modifier.fillMaxWidth(), onClick = onClick) {
        Row(modifier = Modifier.padding(14.dp), verticalAlignment = Alignment.CenterVertically) {
            GlassIconTile(size = 46.dp) {
                Icon(iconFor(tool), contentDescription = null,
                    tint = MaterialTheme.colorScheme.onBackground, modifier = Modifier.size(22.dp))
            }
            Spacer(Modifier.width(14.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(tool.title, style = MaterialTheme.typography.titleMedium,
                    color = MaterialTheme.colorScheme.onBackground)
                Spacer(Modifier.height(2.dp))
                Text(tool.subtitle, style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant)
                Spacer(Modifier.height(8.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    NeutralPill("NO ROOT")
                    if (tool.requiresBinary) {
                        if (available) NeutralPill("BINARY READY") else Pill("BINARY MISSING", MazeRed)
                    }
                    if (tool.requiresWordlist) NeutralPill("WORDLIST")
                }
            }
            Icon(Icons.AutoMirrored.Filled.KeyboardArrowRight, contentDescription = null,
                tint = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}
