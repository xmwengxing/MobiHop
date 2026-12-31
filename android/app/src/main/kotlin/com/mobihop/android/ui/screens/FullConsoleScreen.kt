package com.mobihop.android.ui.screens

import android.annotation.SuppressLint
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.webkit.ValueCallback
import android.webkit.WebChromeClient
import android.webkit.WebResourceRequest
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material.icons.outlined.Close
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Checkbox
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import java.net.URI

internal object ConsoleLoopbackGuard {
    /**
     * 只允许加载本机回环控制面的同源 URL（禁止将含 localStorage 令牌的 WebView 跳往外域）。
     */
    fun isAllowedLoopbackConsoleUrl(candidate: String, expectedBaseUrl: String): Boolean {
        val base = runCatching { URI(expectedBaseUrl.trimEnd('/') + "/") }.getOrNull() ?: return false
        if (base.scheme?.lowercase() != "http") return false
        val baseHost = base.host?.lowercase() ?: return false
        if (!isLoopbackHost(baseHost)) return false
        val target = runCatching { URI(candidate) }.getOrNull() ?: return false
        val scheme = target.scheme?.lowercase() ?: return false
        if (scheme != "http") return false
        val host = target.host?.lowercase() ?: return false
        if (host != baseHost) return false
        // 同源 URL 不应携带 userinfo（避免 `http://a@127.0.0.1:port/` 这类歧义写法）。
        if (!target.userInfo.isNullOrEmpty()) return false
        val targetPort = if (target.port > 0) target.port else 80
        val basePort = if (base.port > 0) base.port else 80
        return targetPort == basePort
    }

    private fun isLoopbackHost(host: String): Boolean =
        host == "127.0.0.1" || host == "localhost" || host == "::1" || host == "[::1]"

    /**
     * 判定是否允许交给系统浏览器打开的外部 / 远程 WebUI 地址（与控制面 WebView 隔离）：
     * - `https://...`：公网或外部文档链接
     * - `http://rh-<id>.localhost:<port>/...`：MobiHop 临时远程 WebUI 回环子域隧道
     * - `http://<mesh-private-ipv4>[:port]/...`：组网网格内直连 WebUI
     */
    fun isAllowedExternalBrowserUrl(candidate: String): Boolean {
        val target = runCatching { URI(candidate) }.getOrNull() ?: return false
        val scheme = target.scheme?.lowercase() ?: return false
        val host = target.host?.lowercase() ?: return false
        if (host.isBlank()) return false
        if (scheme == "https") return true
        if (scheme != "http") return false
        if (host.startsWith("rh-") && host.endsWith(".localhost")) {
            val label = host.removeSuffix(".localhost")
            return label.length > 3 && label.all { it in 'a'..'z' || it in '0'..'9' || it == '-' }
        }
        return isPrivateOrMeshIpv4(host)
    }

    private fun isPrivateOrMeshIpv4(host: String): Boolean {
        val parts = host.split('.')
        if (parts.size != 4) return false
        val octets = parts.map { it.toIntOrNull() ?: return false }
        if (octets.any { it !in 0..255 }) return false
        val (a, b, _, _) = octets
        return a == 10 ||
            (a == 172 && b in 16..31) ||
            (a == 192 && b == 168) ||
            (a == 100 && b in 64..127)
    }

    internal fun jsQuote(raw: String): String = buildString(raw.length + 2) {
        append('"')
        for (ch in raw) {
            when (ch) {
                '\\' -> append("\\\\")
                '"' -> append("\\\"")
                '\n' -> append("\\n")
                '\r' -> append("\\r")
                '<' -> append("\\u003c")
                '>' -> append("\\u003e")
                '&' -> append("\\u0026")
                '\u2028' -> append("\\u2028")
                '\u2029' -> append("\\u2029")
                else -> if (ch.code < 0x20 || ch.code == 0x7f) {
                    append("\\u").append(ch.code.toString(16).padStart(4, '0'))
                } else {
                    append(ch)
                }
            }
        }
        append('"')
    }

    internal fun buildBootstrapHtml(baseUrl: String, token: String): String {
        val rootUrl = baseUrl.trimEnd('/') + "/"
        val quotedToken = jsQuote(token)
        val quotedUrl = jsQuote(rootUrl)
        return """
            <!doctype html>
            <html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"></head>
            <body><script>
            try { window.localStorage.setItem('mhop.token', $quotedToken); } catch (e) {}
            window.location.replace($quotedUrl);
            </script></body></html>
        """.trimIndent()
    }
}

/** Android 文件选择器只接受 MIME 类型：把扩展名/空列表规整成合法 MIME，避免 launch 抛异常或过滤不到文件。 */
internal fun normalizeFileChooserMimeTypes(acceptTypes: List<String>?): Array<String> {
    val mimes = acceptTypes.orEmpty()
        .map { it.trim() }
        .filter { it.contains('/') && !it.contains(' ') && !it.contains(',') }
        .distinct()
    return if (mimes.isEmpty()) arrayOf("*/*") else mimes.toTypedArray()
}

private class FileChooserHolder {
    var callback: ValueCallback<Array<Uri>>? = null
}

@OptIn(ExperimentalMaterial3Api::class)
@SuppressLint("SetJavaScriptEnabled")
@Composable
fun FullConsoleScreen(
    baseUrl: String,
    token: String,
    disallowedPackages: Set<String>,
    onToggleDisallowedPackage: (String) -> Unit,
    onClose: () -> Unit,
) {
    val context = LocalContext.current
    val normalizedRoot = remember(baseUrl) { baseUrl.trimEnd('/') + "/" }
    var progress by remember { mutableIntStateOf(0) }
    var canGoBack by remember { mutableStateOf(false) }
    var showSplitTunnel by remember { mutableStateOf(false) }
    val fileChooserHolder = remember { FileChooserHolder() }
    val openDocumentsLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenMultipleDocuments(),
    ) { uris ->
        val cb = fileChooserHolder.callback
        fileChooserHolder.callback = null
        if (uris.isEmpty()) {
            cb?.onReceiveValue(null)
        } else {
            cb?.onReceiveValue(uris.toTypedArray())
        }
    }

    val webView = remember(baseUrl, token) {
        WebView(context).apply {
            settings.javaScriptEnabled = true
            settings.domStorageEnabled = true
            settings.databaseEnabled = true
            settings.allowFileAccess = false
            settings.allowContentAccess = false
            settings.mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
            settings.useWideViewPort = true
            settings.loadWithOverviewMode = true
            // 保持 1:1 文本缩放，避免系统字体倍率把已适配手机宽度的控制台撑出横向滚动。
            settings.textZoom = 100
            // 前端 downloadText/downloadBlob 经此桥保存到「下载/MobiHop」，解决 WebView 不支持 blob 下载。
            addJavascriptInterface(ConsoleDownloadBridge(context.applicationContext), "MobiHopAndroid")

            webChromeClient = object : WebChromeClient() {
                override fun onProgressChanged(view: WebView?, newProgress: Int) {
                    progress = newProgress
                }

                override fun onShowFileChooser(
                    webView: WebView?,
                    filePathCallback: ValueCallback<Array<Uri>>?,
                    fileChooserParams: FileChooserParams?,
                ): Boolean {
                    if (filePathCallback == null) return false
                    fileChooserHolder.callback?.onReceiveValue(null)
                    fileChooserHolder.callback = filePathCallback
                    val acceptTypes = normalizeFileChooserMimeTypes(fileChooserParams?.acceptTypes?.toList())
                    return runCatching {
                        openDocumentsLauncher.launch(acceptTypes)
                        true
                    }.getOrElse {
                        fileChooserHolder.callback = null
                        filePathCallback.onReceiveValue(null)
                        false
                    }
                }
            }

            webViewClient = object : WebViewClient() {
                override fun shouldOverrideUrlLoading(
                    view: WebView?,
                    request: WebResourceRequest?,
                ): Boolean {
                    val uri = request?.url ?: return true
                    val urlStr = uri.toString()
                    if (ConsoleLoopbackGuard.isAllowedLoopbackConsoleUrl(urlStr, normalizedRoot)) {
                        return false
                    }
                    // 外链与远程 WebUI（https / rh-*.localhost 隧道 / 网内私网 HTTP）交给系统浏览器打开，
                    // 绝不在携带本地回环令牌的 WebView 内跳转。
                    if (ConsoleLoopbackGuard.isAllowedExternalBrowserUrl(urlStr)) {
                        runCatching {
                            context.startActivity(Intent(Intent.ACTION_VIEW, uri))
                        }
                    }
                    return true
                }

                override fun onPageFinished(view: WebView?, url: String?) {
                    canGoBack = view?.canGoBack() == true
                    // 确保页面重新加载后 localStorage 仍保持同源令牌一致，并同步可视高度变量。
                    if (url != null && ConsoleLoopbackGuard.isAllowedLoopbackConsoleUrl(url, normalizedRoot)) {
                        val quotedToken = ConsoleLoopbackGuard.jsQuote(token)
                        view?.evaluateJavascript(
                            "try{if(!localStorage.getItem('mhop.token')){localStorage.setItem('mhop.token',$quotedToken);}" +
                                "if(window.__mhSyncAppHeight){window.__mhSyncAppHeight();}" +
                                "else{document.documentElement.style.setProperty('--mh-app-height',(window.innerHeight||document.documentElement.clientHeight||0)+'px');}}" +
                                "catch(e){}",
                            null,
                        )
                    }
                }
            }

            loadDataWithBaseURL(
                normalizedRoot,
                ConsoleLoopbackGuard.buildBootstrapHtml(normalizedRoot, token),
                "text/html",
                "utf-8",
                null,
            )
        }
    }

    DisposableEffect(webView) {
        onDispose {
            fileChooserHolder.callback?.onReceiveValue(null)
            fileChooserHolder.callback = null
            runCatching {
                webView.stopLoading()
                webView.destroy()
            }
        }
    }

    BackHandler {
        if (webView.canGoBack()) {
            webView.goBack()
        } else {
            onClose()
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("完整控制台", fontWeight = FontWeight.SemiBold) },
                navigationIcon = {
                    IconButton(
                        onClick = {
                            if (webView.canGoBack()) {
                                webView.goBack()
                            } else {
                                onClose()
                            }
                        },
                    ) {
                        Icon(Icons.AutoMirrored.Outlined.ArrowBack, contentDescription = "返回上一页")
                    }
                },
                actions = {
                    TextButton(onClick = { showSplitTunnel = true }) {
                        Text(
                            if (disallowedPackages.isEmpty()) "分流" else "分流(${disallowedPackages.size})",
                        )
                    }
                    IconButton(onClick = { webView.reload() }) {
                        Icon(Icons.Outlined.Refresh, contentDescription = "刷新控制台")
                    }
                    IconButton(onClick = onClose) {
                        Icon(Icons.Outlined.Close, contentDescription = "返回快速面板")
                    }
                },
            )
        },
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding),
        ) {
            if (progress in 1..99) {
                LinearProgressIndicator(
                    progress = { progress / 100f },
                    modifier = Modifier.fillMaxWidth(),
                )
            }
            Box(modifier = Modifier.fillMaxSize()) {
                AndroidView(
                    factory = { webView },
                    modifier = Modifier.fillMaxSize(),
                )
            }
        }
    }

    if (showSplitTunnel) {
        SplitTunnelDialog(
            disallowedPackages = disallowedPackages,
            onTogglePackage = onToggleDisallowedPackage,
            onDismiss = { showSplitTunnel = false },
        )
    }
}

private data class LaunchableAppItem(
    val packageName: String,
    val label: String,
    val isSystem: Boolean,
)

@Composable
private fun SplitTunnelDialog(
    disallowedPackages: Set<String>,
    onTogglePackage: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    val context = LocalContext.current
    var query by remember { mutableStateOf("") }
    val apps = remember(context) {
        val pm = context.packageManager
        val intent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
        val resolved = runCatching {
            pm.queryIntentActivities(intent, PackageManager.MATCH_ALL)
        }.getOrDefault(emptyList())
        resolved.mapNotNull { info ->
            val pkg = info.activityInfo?.packageName ?: return@mapNotNull null
            if (pkg == context.packageName) return@mapNotNull null
            val label = info.loadLabel(pm)?.toString()?.takeIf { it.isNotBlank() } ?: pkg
            val appInfo = info.activityInfo?.applicationInfo
            val isSys = appInfo != null && (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0
            LaunchableAppItem(pkg, label, isSys)
        }
            .distinctBy { it.packageName }
            .sortedWith(compareBy<LaunchableAppItem> { it.isSystem }.thenBy { it.label.lowercase() })
    }
    // 排序依赖勾选状态：勾选的应用置顶；不能把它一起 capture 进 remember(context)，
    // 否则勾选后列表顺序不会更新。
    val sortedApps = remember(apps, disallowedPackages) {
        apps.sortedWith(
            compareBy<LaunchableAppItem> { !disallowedPackages.contains(it.packageName) }
                .thenBy { it.isSystem }
                .thenBy { it.label.lowercase() },
        )
    }

    val filtered = remember(sortedApps, query) {
        val q = query.trim().lowercase()
        if (q.isEmpty()) {
            sortedApps
        } else {
            sortedApps.filter { it.label.lowercase().contains(q) || it.packageName.lowercase().contains(q) }
        }
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("按应用分流（绕过 MobiHop VPN）") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    text = "勾选的应用流量将直连物理网卡，不进入 MobiHop 虚拟隧道；切换后自动无缝重建 TUN。",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                OutlinedTextField(
                    value = query,
                    onValueChange = { query = it },
                    label = { Text("搜索应用名或包名") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                LazyColumn(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(max = 320.dp),
                ) {
                    items(filtered, key = { it.packageName }) { app ->
                        val checked = disallowedPackages.contains(app.packageName)
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable { onTogglePackage(app.packageName) }
                                .padding(vertical = 6.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Checkbox(
                                checked = checked,
                                onCheckedChange = { onTogglePackage(app.packageName) },
                            )
                            Column(modifier = Modifier.weight(1f)) {
                                Text(app.label, style = MaterialTheme.typography.bodyMedium)
                                Text(
                                    text = app.packageName,
                                    style = MaterialTheme.typography.bodySmall,
                                    fontFamily = FontFamily.Monospace,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) {
                Text("完成")
            }
        },
    )
}
