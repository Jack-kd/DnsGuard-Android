package com.jackkd.dnsguard.ui.screens

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.jackkd.dnsguard.data.RuleEngine
import com.jackkd.dnsguard.data.CaptureStore
import com.jackkd.dnsguard.data.AppFilterStore
import com.jackkd.dnsguard.data.AppRepository
import com.jackkd.dnsguard.data.AppInfo
import com.jackkd.dnsguard.log.FileLogger
import com.jackkd.dnsguard.data.SettingsStore
import com.jackkd.dnsguard.util.RuleLoader
import kotlinx.coroutines.launch
import kotlinx.coroutines.flow.first
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun MainScreen(
    isRunningProvider: () -> Boolean,
    blockedProvider: () -> Int,
    onToggle: () -> Unit,
    onOpenSettings: () -> Unit,
    hasVpnPermission: () -> Boolean,
    hasNotifPermission: () -> Boolean
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val settings = remember { SettingsStore(context) }
    val appFilter = remember { AppFilterStore(context) }

    var tab by remember { mutableIntStateOf(0) }
    var running by remember { mutableStateOf(isRunningProvider()) }
    var blocked by remember { mutableIntStateOf(blockedProvider()) }
    var ruleCount by remember { mutableIntStateOf(RuleEngine.get().ruleCount()) }
    var logVersion by remember { mutableIntStateOf(0) }
    var captureVersion by remember { mutableIntStateOf(0) }

    // auto-refresh status while composed
    LaunchedEffect(Unit) {
        while (true) {
            running = isRunningProvider()
            blocked = blockedProvider()
            logVersion++
            captureVersion++
            kotlinx.coroutines.delay(1000)
        }
    }

    var autostart by remember { mutableStateOf(false) }
    var useBuiltin by remember { mutableStateOf(true) }
    var dnsServer by remember { mutableStateOf("1.1.1.1") }
    var userRules by remember { mutableStateOf("") }
    var showRuleEditor by remember { mutableStateOf(false) }
    var toast by remember { mutableStateOf<String?>(null) }
    var selectedApps by remember { mutableStateOf<Set<String>>(emptySet()) }
    var recording by remember { mutableStateOf(FileLogger.isRecording) }

    LaunchedEffect(Unit) {
        autostart = kotlinx.coroutines.runBlocking { settings.autostart.first() }
        useBuiltin = kotlinx.coroutines.runBlocking { settings.useBuiltin.first() }
        dnsServer = kotlinx.coroutines.runBlocking { settings.dnsServer.first() }
        userRules = RuleLoader.loadUser(context).joinToString("\n")
        ruleCount = RuleEngine.get().ruleCount()
        selectedApps = appFilter.selectedPackages.first()
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("DnsGuard", fontWeight = FontWeight.Bold) },
                actions = {
                    IconButton(onClick = {
                        if (recording) { FileLogger.stopRecording(); toast = "已停止记录" }
                        else { FileLogger.startRecording(); toast = "开始全量记录 → Download/DnsGuard" }
                        recording = FileLogger.isRecording
                    }) {
                        Icon(if (recording) Icons.Default.Stop else Icons.Default.FiberManualRecord,
                            contentDescription = if (recording) "停止记录" else "开始记录",
                            tint = if (recording) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface)
                    }
                    IconButton(onClick = onOpenSettings) {
                        Icon(Icons.Default.Settings, contentDescription = "权限设置")
                    }
                    IconButton(onClick = { showRuleEditor = true }) {
                        Icon(Icons.Default.Edit, contentDescription = "编辑规则")
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.surface
                )
            )
        },
        floatingActionButton = {
            FloatingActionButton(
                onClick = { onToggle(); running = !running },
                containerColor = if (running) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary
            ) {
                Icon(
                    if (running) Icons.Default.Stop else Icons.Default.PlayArrow,
                    contentDescription = if (running) "停止" else "开启"
                )
            }
        },
        bottomBar = {
            NavigationBar {
                NavigationBarItem(
                    selected = tab == 0,
                    onClick = { tab = 0 },
                    icon = { Icon(Icons.Default.Shield, contentDescription = null) },
                    label = { Text("状态") }
                )
                NavigationBarItem(
                    selected = tab == 1,
                    onClick = { tab = 1 },
                    icon = { Icon(Icons.Default.List, contentDescription = null) },
                    label = { Text("查询日志") }
                )
                NavigationBarItem(
                    selected = tab == 2,
                    onClick = { tab = 2 },
                    icon = { Icon(Icons.Default.Wifi, contentDescription = null) },
                    label = { Text("抓包") }
                )
                NavigationBarItem(
                    selected = tab == 3,
                    onClick = { tab = 3 },
                    icon = { Icon(Icons.Default.Apps, contentDescription = null) },
                    label = { Text("应用") }
                )
                NavigationBarItem(
                    selected = tab == 4,
                    onClick = { tab = 4 },
                    icon = { Icon(Icons.Default.Settings, contentDescription = null) },
                    label = { Text("设置") }
                )
            }
        }
    ) { padding ->
        Column(modifier = Modifier.fillMaxSize().padding(padding)) {
        // Permission warning banner
        val vpnOk = hasVpnPermission()
        val notifOk = hasNotifPermission()
        if (!vpnOk || !notifOk) {
            Card(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 6.dp)
                    .clip(RoundedCornerShape(8.dp)),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer)
            ) {
                Row(modifier = Modifier.padding(12.dp), verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text("权限未授予", style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onErrorContainer, fontWeight = FontWeight.Bold)
                        val missing = buildList {
                            if (!vpnOk) add("VPN 连接")
                            if (!notifOk) add("通知")
                        }.joinToString("、")
                        Text("缺少：$missing，点击前往授权", style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onErrorContainer)
                    }
                    Spacer(Modifier.width(8.dp))
                    Button(onClick = onOpenSettings) { Text("去授权") }
                }
            }
        }
        when (tab) {
            0 -> StatusTab(padding, running, blocked, ruleCount)
            1 -> LogTab(padding, logVersion)
            2 -> CaptureTab(padding, captureVersion,
                onClear = { CaptureStore.get().clear(); captureVersion++ },
                onExport = {
                    val text = CaptureStore.get().exportText()
                    val cm = context.getSystemService(android.content.ClipboardManager::class.java)
                    cm?.setPrimaryClip(android.content.ClipData.newPlainText("DnsGuard capture", text))
                    toast = "已导出 ${CaptureStore.get().all.size} 条抓包记录到剪贴板"
                }
            )
            3 -> AppFilterTab(
                padding, selectedApps,
                onChanged = { newSet ->
                    selectedApps = newSet
                    scope.launch { appFilter.setSelected(newSet) }
                },
                onToast = { toast = it }
            )
            4 -> SettingsTab(
                padding, autostart, useBuiltin, dnsServer,
                onAutostart = { v -> autostart = v; scope.launch { settings.setAutostart(v) } },
                onBuiltin = { v -> useBuiltin = v; scope.launch { settings.setUseBuiltin(v) } },
                onDns = { v -> dnsServer = v; scope.launch { settings.setDnsServer(v) } },
                onExport = {
                    val text = RuleLoader.exportRules(context)
                    toast = "已导出 ${text.lines().size} 行规则到剪贴板"
                    val cm = context.getSystemService(android.content.ClipboardManager::class.java)
                    cm?.setPrimaryClip(android.content.ClipData.newPlainText("DnsGuard rules", text))
                }
            )
        }
        } // end Column
    }

    if (showRuleEditor) {
        RuleEditorDialog(
            initial = userRules,
            onDismiss = { showRuleEditor = false },
            onSave = { text ->
                RuleLoader.saveUser(context, text.lines())
                val builtin = useBuiltin
                val lines = buildList {
                    if (builtin) addAll(RuleLoader.loadBuiltin(context).toList())
                    addAll(text.lines())
                }
                RuleEngine.get().load(lines.asSequence())
                ruleCount = RuleEngine.get().ruleCount()
                userRules = text
                showRuleEditor = false
                toast = "规则已保存并生效（${ruleCount} 条）"
            }
        )
    }

    toast?.let { msg ->
        LaunchedEffect(msg) {
            android.widget.Toast.makeText(context, msg, android.widget.Toast.LENGTH_SHORT).show()
        }
    }
}

@Composable
private fun StatusTab(padding: PaddingValues, running: Boolean, blocked: Int, ruleCount: Int) {
    Column(
        modifier = Modifier.fillMaxSize().padding(padding).padding(24.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Spacer(Modifier.height(24.dp))
        Box(
            modifier = Modifier.size(140.dp).clip(CircleShape)
                .background(if (running) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.surfaceVariant),
            contentAlignment = Alignment.Center
        ) {
            Icon(
                Icons.Default.Shield,
                contentDescription = null,
                modifier = Modifier.size(72.dp),
                tint = if (running) MaterialTheme.colorScheme.onPrimary else MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
        Spacer(Modifier.height(20.dp))
        Text(
            if (running) "过滤已开启" else "过滤未开启",
            style = MaterialTheme.typography.headlineMedium,
            fontWeight = FontWeight.Bold
        )
        Text(
            if (running) "DNS 查询正在被本地拦截与过滤" else "点击下方按钮开启 DNS 过滤",
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        Spacer(Modifier.height(32.dp))
        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            StatCard("已拦截", blocked.toString(), Icons.Default.Block, Modifier.weight(1f))
            StatCard("规则数", ruleCount.toString(), Icons.Default.List, Modifier.weight(1f))
        }
        Spacer(Modifier.height(12.dp))
        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            StatCard("模式", "本地 DNS", Icons.Default.Language, Modifier.weight(1f))
            StatCard("权限", "无需 Root", Icons.Default.VerifiedUser, Modifier.weight(1f))
        }
        Spacer(Modifier.height(24.dp))
        Card(
            modifier = Modifier.fillMaxWidth(),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
        ) {
            Text(
                "工作原理：通过 Android VpnService 建立本地隧道，仅接管 DNS（UDP/53）查询。" +
                "命中规则的域名由本机直接应答（0.0.0.0 返回 NXDOMAIN 令解析失败，127.0.0.1 返回本地黑洞），其余查询转发到上游 DNS。" +
                "不接管普通网络流量，不影响非 DNS 连接，无需 Root。",
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.padding(16.dp)
            )
        }
    }
}

@Composable
private fun StatCard(label: String, value: String, icon: ImageVector, modifier: Modifier = Modifier) {
    Card(modifier = modifier, colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.primaryContainer)) {
        Column(modifier = Modifier.padding(16.dp), horizontalAlignment = Alignment.Start) {
            Icon(icon, contentDescription = null, tint = MaterialTheme.colorScheme.onPrimaryContainer)
            Spacer(Modifier.height(8.dp))
            Text(value, style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold,
                color = MaterialTheme.colorScheme.onPrimaryContainer)
            Text(label, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onPrimaryContainer)
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun LogTab(padding: PaddingValues, version: Int) {
    val logs = remember(version) { RuleEngine.get().log }
    Column(modifier = Modifier.fillMaxSize().padding(padding)) {
        if (logs.isEmpty()) {
            Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                Text("暂无查询记录\n开启过滤后将显示域名查询结果", style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant, textAlign = androidx.compose.ui.text.style.TextAlign.Center)
            }
        } else {
            LazyColumn(modifier = Modifier.fillMaxSize(), contentPadding = PaddingValues(12.dp)) {
                items(logs) { q ->
                    Card(modifier = Modifier.fillMaxWidth().padding(vertical = 3.dp),
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)) {
                        Row(modifier = Modifier.padding(12.dp), verticalAlignment = Alignment.CenterVertically) {
                            val color = when (q.action) {
                                "BLOCKED", "NXDOMAIN" -> MaterialTheme.colorScheme.error
                                "REDIRECT" -> MaterialTheme.colorScheme.tertiary
                                else -> MaterialTheme.colorScheme.primary
                            }
                            Box(Modifier.size(8.dp).clip(CircleShape).background(color))
                            Spacer(Modifier.width(12.dp))
                            Column(Modifier.weight(1f)) {
                                Text(q.domain, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)
                                Text(q.action + (q.ip?.let { " → $it" } ?: ""), style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                            Text(SimpleDateFormat("HH:mm:ss", Locale.getDefault()).format(Date(q.time)),
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun CaptureTab(padding: PaddingValues, version: Int, onClear: () -> Unit, onExport: () -> Unit) {
    val entries = remember(version) { CaptureStore.get().all }
    Column(modifier = Modifier.fillMaxSize().padding(padding)) {
        Row(
            modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 8.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text("抓包记录 (${entries.size})", style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.Bold, modifier = Modifier.weight(1f))
            IconButton(onClick = onExport) { Icon(Icons.Default.Share, contentDescription = "导出") }
            IconButton(onClick = onClear) { Icon(Icons.Default.Delete, contentDescription = "清空") }
        }
        Text("记录 DNS 域名解析（哪个App查询、是否被屏蔽）。当前版本为 DNS 层记录，不含HTTP正文。",
            style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(horizontal = 12.dp))
        if (entries.isEmpty()) {
            Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                Text("暂无记录\n开启过滤后访问网络即可看到域名解析",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    textAlign = androidx.compose.ui.text.style.TextAlign.Center)
            }
        } else {
            LazyColumn(modifier = Modifier.fillMaxSize(), contentPadding = PaddingValues(12.dp)) {
                items(entries) { e ->
                    Card(modifier = Modifier.fillMaxWidth().padding(vertical = 3.dp),
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)) {
                        Row(modifier = Modifier.padding(12.dp), verticalAlignment = Alignment.Top) {
                            val tagColor = when (e.type) {
                                "HTTP" -> MaterialTheme.colorScheme.primary
                                "SNI" -> MaterialTheme.colorScheme.tertiary
                                else -> MaterialTheme.colorScheme.onSurfaceVariant
                            }
                            Surface(color = tagColor, shape = RoundedCornerShape(4.dp)) {
                                Text(e.type, style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onPrimary,
                                    modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp))
                            }
                            Spacer(Modifier.width(10.dp))
                            Column(Modifier.weight(1f)) {
                                Text(e.host, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)
                                Text(e.detail, style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 2)
                            }
                            Text(SimpleDateFormat("HH:mm:ss", Locale.getDefault()).format(Date(e.time)),
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun AppFilterTab(
    padding: PaddingValues,
    selected: Set<String>,
    onChanged: (Set<String>) -> Unit,
    onToast: (String) -> Unit
) {
    val context = LocalContext.current
    var query by remember { mutableStateOf("") }
    var showSystem by remember { mutableStateOf(true) }
    var refresh by remember { mutableIntStateOf(0) }
    val apps = remember(refresh) { AppRepository.list(context) }
    val filtered = apps.filter { app ->
        (showSystem || !app.isSystem) &&
        (query.isBlank() || app.label.contains(query, true) || app.packageName.contains(query, true))
    }

    Column(modifier = Modifier.fillMaxSize().padding(padding)) {
        Text(
            "只记录勾选应用的域名解析（未勾选任何应用=记录全部）。勾选后需重启过滤生效。",
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp)
        )
        OutlinedTextField(
            value = query, onValueChange = { query = it },
            label = { Text("搜索应用") }, singleLine = true,
            modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp)
        )
        Row(modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 4.dp),
            verticalAlignment = Alignment.CenterVertically) {
            Text("显示系统应用（共 ${apps.size} 个）", style = MaterialTheme.typography.bodySmall, modifier = Modifier.weight(1f))
            IconButton(onClick = { refresh++ }) { Icon(Icons.Default.Refresh, contentDescription = "刷新") }
            Switch(checked = showSystem, onCheckedChange = { showSystem = it })
        }
        Row(modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(onClick = { onChanged(apps.filter { !it.isSystem }.map { it.packageName }.toSet())
                onToast("已全选 ${apps.count { !it.isSystem }} 个应用") }, modifier = Modifier.weight(1f)) {
                Text("全选")
            }
            Button(onClick = { onChanged(emptySet()); onToast("已删除全部选择（恢复抓取全部）") },
                modifier = Modifier.weight(1f), colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error)) {
                Text("删除全部")
            }
        }
        Text("已选 ${selected.size} 个", style = MaterialTheme.typography.labelMedium,
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 4.dp))
        LazyColumn(modifier = Modifier.fillMaxSize(), contentPadding = PaddingValues(12.dp)) {
            items(filtered, key = { it.packageName }) { app ->
                val checked = app.packageName in selected
                Row(
                    modifier = Modifier.fillMaxWidth()
                        .padding(vertical = 2.dp)
                        .clip(RoundedCornerShape(8.dp))
                        .background(if (checked) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.surfaceVariant)
                        .padding(horizontal = 10.dp, vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Checkbox(checked = checked, onCheckedChange = {
                        val next = if (it) selected + app.packageName else selected - app.packageName
                        onChanged(next)
                    })
                    Spacer(Modifier.width(6.dp))
                    Column(Modifier.weight(1f)) {
                        Text(app.label, style = MaterialTheme.typography.bodyMedium)
                        Text(app.packageName + (if (app.isSystem) " · 系统" else "") + " · uid=${app.uid}",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    if (checked) {
                        IconButton(onClick = { onChanged(selected - app.packageName) }) {
                            Icon(Icons.Default.Delete, contentDescription = "移除")
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun SettingsTab(
    padding: PaddingValues, autostart: Boolean, useBuiltin: Boolean, dnsServer: String,
    onAutostart: (Boolean) -> Unit, onBuiltin: (Boolean) -> Unit, onDns: (String) -> Unit, onExport: () -> Unit
) {
    var dnsText by remember(dnsServer) { mutableStateOf(dnsServer) }
    Column(modifier = Modifier.fillMaxSize().padding(padding).padding(16.dp)) {
        Text("常规", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
        SwitchRow("开机自动启动", "重启后自动恢复过滤", autostart, onAutostart)
        SwitchRow("使用内置规则", "加载内置的 419 条域名规则", useBuiltin, onBuiltin)
        Spacer(Modifier.height(16.dp))
        Text("上游 DNS", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
        OutlinedTextField(
            value = dnsText, onValueChange = { dnsText = it; onDns(it) },
            label = { Text("DNS 服务器地址") }, singleLine = true,
            modifier = Modifier.fillMaxWidth()
        )
        Spacer(Modifier.height(16.dp))
        Text("规则", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
        Button(onClick = onExport, modifier = Modifier.fillMaxWidth()) {
            Icon(Icons.Default.Share, contentDescription = null); Spacer(Modifier.width(8.dp)); Text("导出全部规则到剪贴板")
        }
        Spacer(Modifier.height(24.dp))
        Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)) {
            Text("DnsGuard 是一个本地 DNS 过滤工具。无遥测、无云端、无动态代码加载。\n规则格式与 hosts / AdGuard 兼容：<IP> <域名>",
                style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(16.dp))
        }
    }
}

@Composable
private fun SwitchRow(title: String, subtitle: String, checked: Boolean, onChange: (Boolean) -> Unit) {
    Row(modifier = Modifier.fillMaxWidth().padding(vertical = 8.dp), verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.bodyLarge)
            Text(subtitle, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Switch(checked = checked, onCheckedChange = onChange)
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun RuleEditorDialog(initial: String, onDismiss: () -> Unit, onSave: (String) -> Unit) {
    var text by remember { mutableStateOf(initial) }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("编辑用户规则") },
        text = {
            Column {
                Text("每行一条：<IP> <域名>，# 开头为注释。保存后立即生效。",
                    style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(
                    value = text, onValueChange = { text = it },
                    modifier = Modifier.fillMaxWidth().height(300.dp),
                    label = { Text("规则（hosts 格式）") }
                )
            }
        },
        confirmButton = { TextButton(onClick = { onSave(text) }) { Text("保存") } },
        dismissButton = { TextButton(onClick = onDismiss) { Text("取消") } }
    )
}
