package com.mobihop.android.ui.components

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.ContentPaste
import androidx.compose.material.icons.outlined.QrCodeScanner
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import com.mobihop.android.api.NetworkSpec

@Composable
fun CreateNetworkDialog(
    suggestedVirtualIpv4: String?,
    busy: Boolean,
    serverError: String?,
    onClearServerError: () -> Unit,
    onDismiss: () -> Unit,
    onConfirm: (NetworkSpec) -> Unit,
) {
    val initial = remember { NetworkSpec.defaults(suggestedVirtualIpv4) }
    var networkName by remember { mutableStateOf(initial.networkName) }
    var psk by remember { mutableStateOf(initial.psk) }
    var port by remember { mutableStateOf(initial.listenPort.toString()) }
    var virtualIp by remember { mutableStateOf(initial.virtualIpv4Cidr) }
    var localError by remember { mutableStateOf<String?>(null) }

    AlertDialog(
        onDismissRequest = { if (!busy) onDismiss() },
        title = { Text("创建网络") },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Text(
                    text = "四项已预填系统生成值，可直接确认；固定 UDP 端口便于对端稳定接入。",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                OutlinedTextField(
                    value = networkName,
                    onValueChange = { networkName = it; localError = null; onClearServerError() },
                    label = { Text("网络名") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = psk,
                    onValueChange = { psk = it; localError = null; onClearServerError() },
                    label = { Text("入网凭据（PSK）") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                    textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                )
                OutlinedTextField(
                    value = port,
                    onValueChange = { port = it; localError = null; onClearServerError() },
                    label = { Text("UDP 监听端口") },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = virtualIp,
                    onValueChange = { virtualIp = it; localError = null; onClearServerError() },
                    label = { Text("虚拟 IP（CIDR）") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                TextButton(
                    onClick = {
                        val next = NetworkSpec.defaults(suggestedVirtualIpv4)
                        networkName = next.networkName
                        psk = next.psk
                        port = next.listenPort.toString()
                        virtualIp = next.virtualIpv4Cidr
                        localError = null
                        onClearServerError()
                    },
                    enabled = !busy,
                ) {
                    Icon(Icons.Outlined.Refresh, contentDescription = null)
                    Text(" 重新随机生成")
                }
                val visibleError = localError ?: serverError
                if (!visibleError.isNullOrBlank()) {
                    Text(
                        text = visibleError,
                        color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
            }
        },
        confirmButton = {
            Button(
                enabled = !busy,
                onClick = {
                    val parsed = NetworkSpec.validate(networkName, psk, port, virtualIp)
                    parsed.onSuccess { spec ->
                        onConfirm(spec)
                    }.onFailure { err ->
                        localError = err.message ?: "输入有误"
                    }
                },
            ) {
                Text(if (busy) "创建中…" else "确认创建")
            }
        },
        dismissButton = {
            TextButton(enabled = !busy, onClick = onDismiss) {
                Text("取消")
            }
        },
    )
}

@Composable
fun JoinNetworkDialog(
    initialLink: String,
    busy: Boolean,
    serverError: String?,
    onClearServerError: () -> Unit,
    onDismiss: () -> Unit,
    onOpenScanner: () -> Unit,
    onConfirm: (link: String, virtualIpv4Override: String?) -> Unit,
) {
    val clipboard = LocalClipboardManager.current
    var link by remember(initialLink) { mutableStateOf(initialLink) }
    var showOverride by remember { mutableStateOf(false) }
    var virtualOverride by remember { mutableStateOf("") }
    var localError by remember { mutableStateOf<String?>(null) }

    AlertDialog(
        onDismissRequest = { if (!busy) onDismiss() },
        title = { Text("加入网络") },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Text(
                    text = "粘贴桌面端生成的邀请链接（mobihop://join/v1/…），或直接扫描邀请二维码。",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                OutlinedTextField(
                    value = link,
                    onValueChange = { link = it; localError = null; onClearServerError() },
                    label = { Text("邀请链接（必填）") },
                    placeholder = { Text("mobihop://join/v1/…") },
                    maxLines = 4,
                    modifier = Modifier.fillMaxWidth(),
                    textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    OutlinedButton(
                        enabled = !busy,
                        onClick = {
                            val pasted = clipboard.getText()?.text?.trim().orEmpty()
                            if (pasted.isNotEmpty()) {
                                link = pasted
                                localError = null
                                onClearServerError()
                            } else {
                                localError = "剪贴板为空"
                            }
                        },
                        modifier = Modifier.weight(1f),
                    ) {
                        Icon(Icons.Outlined.ContentPaste, contentDescription = null)
                        Text(" 粘贴")
                    }
                    OutlinedButton(
                        enabled = !busy,
                        onClick = onOpenScanner,
                        modifier = Modifier.weight(1f),
                    ) {
                        Icon(Icons.Outlined.QrCodeScanner, contentDescription = null)
                        Text(" 扫码")
                    }
                }
                TextButton(
                    onClick = { showOverride = !showOverride },
                    enabled = !busy,
                ) {
                    Text(if (showOverride) "收起可选虚拟 IP" else "可选：自定义虚拟 IP")
                }
                if (showOverride) {
                    OutlinedTextField(
                        value = virtualOverride,
                        onValueChange = { virtualOverride = it; localError = null; onClearServerError() },
                        label = { Text("虚拟 IP（可选 CIDR，留空自动）") },
                        placeholder = { Text("10.66.12.2/24") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
                val visibleError = localError ?: serverError
                if (!visibleError.isNullOrBlank()) {
                    Text(
                        text = visibleError,
                        color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
            }
        },
        confirmButton = {
            Button(
                enabled = !busy,
                onClick = {
                    val trimmed = link.trim()
                    if (trimmed.isEmpty()) {
                        localError = "请粘贴或扫描邀请链接"
                        return@Button
                    }
                    val overrideCidr = virtualOverride.trim()
                    if (overrideCidr.isNotEmpty() && NetworkSpec.parseVirtualIpv4Cidr(overrideCidr) == null) {
                        localError = "虚拟 IP 格式应为 IPv4/掩码（前缀 /16–/30），例如 10.66.12.2/24"
                        return@Button
                    }
                    onConfirm(trimmed, overrideCidr.ifEmpty { null })
                },
            ) {
                Text(if (busy) "加入中…" else "确认加入")
            }
        },
        dismissButton = {
            TextButton(enabled = !busy, onClick = onDismiss) {
                Text("取消")
            }
        },
    )
}
