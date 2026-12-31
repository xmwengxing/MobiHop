package com.mobihop.android.remotedesktop.session

import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp

/** 连接页使用的同网设备模型（由对端列表传入，不持久化）。 */
data class DesktopPeerOption(
    val name: String,
    val host: String,
    val online: Boolean,
    val pathLabel: String?,
)

/** 最近直连记录（仅保存 host/port/transport，不保存密码或协助码）。 */
data class RecentDesktopConnection(
    val host: String,
    val port: Int,
    val transport: String,
)

/** 连接页顶部状态提示。 */
data class ConnectNotice(
    val message: String,
    val isError: Boolean,
)

@Composable
fun RemoteDesktopConnectScreen(
    initialInvite: String,
    initialHost: String,
    initialPort: String,
    initialTransport: String,
    peers: List<DesktopPeerOption>,
    recents: List<RecentDesktopConnection>,
    notice: ConnectNotice?,
    busy: Boolean,
    onInviteChange: (String) -> Unit,
    onHostChange: (String) -> Unit,
    onPortChange: (String) -> Unit,
    onConnectInvite: (String) -> Unit,
    onConnectDirect: (host: String, port: String, password: String, transport: String) -> Unit,
    onRemoveRecent: (RecentDesktopConnection) -> Unit,
    onBack: () -> Unit,
) {
    var invite by remember {
        mutableStateOf(initialInvite)
    }
    var host by remember {
        mutableStateOf(initialHost)
    }
    var port by remember {
        mutableStateOf(initialPort.ifBlank { "47900" })
    }
    var password by remember {
        mutableStateOf("")
    }
    var transport by remember {
        mutableStateOf(initialTransport.lowercase().takeIf { it == "quic" || it == "tcp" } ?: "quic")
    }
    val clipboard = LocalClipboardManager.current

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background)
            .imePadding()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text("远程桌面", style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.SemiBold)
                Text(
                    "Android 主控端 · 查看并控制已安装远程桌面插件的桌面 Host",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            TextButton(onClick = onBack) { Text("返回") }
        }

        if (notice != null && notice.message.isNotBlank()) {
            Surface(
                color = if (notice.isError) MaterialTheme.colorScheme.errorContainer else MaterialTheme.colorScheme.primaryContainer,
                contentColor = if (notice.isError) MaterialTheme.colorScheme.onErrorContainer else MaterialTheme.colorScheme.onPrimaryContainer,
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(
                    notice.message,
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                    style = MaterialTheme.typography.bodySmall,
                )
            }
        }

        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(16.dp),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        ) {
            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("协助码连接", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                Text(
                    "粘贴桌面 Host 生成的 mrd1.… 协助码，自动使用其中携带的 SPKI 指纹与传输方式（QUIC / TCP）。",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                OutlinedTextField(
                    value = invite,
                    onValueChange = {
                        invite = it
                        onInviteChange(it)
                    },
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text("协助码 mrd1.…") },
                    minLines = 2,
                    maxLines = 4,
                    enabled = !busy,
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                    OutlinedButton(
                        onClick = {
                            val text = clipboard.getText()?.text.orEmpty().trim()
                            if (text.isNotBlank()) {
                                invite = text
                                onInviteChange(text)
                            }
                        },
                        enabled = !busy,
                    ) {
                        Text("粘贴协助码")
                    }
                    Button(
                        onClick = { onConnectInvite(invite) },
                        enabled = !busy,
                        modifier = Modifier.weight(1f),
                    ) {
                        Text(if (busy) "正在连接…" else "用协助码连接")
                    }
                }
            }
        }

        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(16.dp),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        ) {
            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("同网设备", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                val usablePeers = peers.filter { it.host.isNotBlank() }
                if (usablePeers.isEmpty()) {
                    Text(
                        "暂无在线同网设备。启动节点并连通对端后，这里会显示已分配虚拟 IP 的设备。",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                } else {
                    Row(
                        modifier = Modifier.horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        usablePeers.forEach { peer ->
                            FilterChip(
                                selected = host == peer.host,
                                onClick = {
                                    host = peer.host
                                    onHostChange(peer.host)
                                },
                                enabled = !busy,
                                label = {
                                    Text(
                                        buildString {
                                            append(peer.name.ifBlank { peer.host })
                                            append(" · ")
                                            append(peer.host)
                                            if (!peer.online) append("（离线）")
                                            else if (!peer.pathLabel.isNullOrBlank()) append(" · ${peer.pathLabel}")
                                        },
                                        style = MaterialTheme.typography.labelSmall,
                                    )
                                },
                            )
                        }
                    }
                    Text(
                        "点击设备会自动填入主机地址；端口与访问密码请在下方按 Host 配置填写。",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }

        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(16.dp),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        ) {
            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("同网直连", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                    OutlinedTextField(
                        value = host,
                        onValueChange = {
                            host = it
                            onHostChange(it)
                        },
                        modifier = Modifier.weight(1f),
                        label = { Text("主机地址") },
                        placeholder = { Text("如 10.77.0.2") },
                        singleLine = true,
                        enabled = !busy,
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri),
                    )
                    OutlinedTextField(
                        value = port,
                        onValueChange = {
                            port = it.filter { ch -> ch.isDigit() }.take(5)
                            onPortChange(port)
                        },
                        modifier = Modifier.width(96.dp),
                        label = { Text("端口") },
                        singleLine = true,
                        enabled = !busy,
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                    )
                }
                OutlinedTextField(
                    value = password,
                    onValueChange = { password = it },
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text("访问密码（留空则走组网互信免密）") },
                    singleLine = true,
                    enabled = !busy,
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    Text("直连传输", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    FilterChip(
                        selected = transport == "quic",
                        onClick = { transport = "quic" },
                        enabled = !busy,
                        label = { Text("QUIC（推荐）") },
                    )
                    FilterChip(
                        selected = transport == "tcp",
                        onClick = { transport = "tcp" },
                        enabled = !busy,
                        label = { Text("TCP（回退）") },
                    )
                }
                Text(
                    "直连使用 TOFU（首次信任）：首次连接会记录 Host 的证书 SPKI 指纹，之后指纹变化会要求重新确认。",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Button(
                    onClick = { onConnectDirect(host, port, password, transport) },
                    enabled = !busy,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(if (busy) "正在连接…" else "直连")
                }
            }
        }

        if (recents.isNotEmpty()) {
            Card(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(16.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
            ) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("最近连接", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                    recents.forEach { recent ->
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    "${recent.host}:${recent.port}",
                                    style = MaterialTheme.typography.bodyMedium,
                                    fontFamily = FontFamily.Monospace,
                                )
                                Text(
                                    "${recent.transport.uppercase()} 直连 · 不保存密码",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                            TextButton(
                                onClick = {
                                    host = recent.host
                                    port = recent.port.toString()
                                    transport = recent.transport
                                    onHostChange(recent.host)
                                    onPortChange(recent.port.toString())
                                },
                                enabled = !busy,
                            ) {
                                Text("填入")
                            }
                            TextButton(
                                onClick = { onRemoveRecent(recent) },
                                enabled = !busy,
                            ) {
                                Text("移除")
                            }
                        }
                    }
                }
            }
        }

        Text(
            "能力与权限说明：Android 端仅作为远程桌面主控端（查看器），不托管被控端 Host，也不采集本机桌面；" +
                "会话中能否输入由 Host 授予的 control 权限决定，未授予时自动降级为只读查看。" +
                "查看器直接连接 Host（QUIC 默认使用 UDP，TCP 作为回退），不经过浏览器中转；" +
                "连接后可在会话页切换鼠标模式、预设与虚拟按键布局，并支持布局导入/导出。",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Spacer(modifier = Modifier.height(12.dp))
    }
}
