package com.mobihop.android.vpn

import com.mobihop.android.api.NodeConfigSnapshot
import com.mobihop.android.api.RouteEntry
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress

private const val DEFAULT_VIRTUAL_IPV4_CIDR = "10.77.0.1/24"

data class CidrRoute(
    val address: String,
    val prefix: Int,
)

data class TunRoutingPlan(
    val primaryIpv4: String,
    val primaryIpv4Prefix: Int,
    val primaryIpv6: String?,
    val primaryIpv6Prefix: Int?,
    val mtu: Int,
    val ipv4Routes: List<CidrRoute>,
    val ipv6Routes: List<CidrRoute>,
    val dnsServers: List<String>,
    val disallowedPackages: List<String>,
    val exitNodeActive: Boolean,
) {
    val signature: String = buildString {
        append(primaryIpv4).append('/').append(primaryIpv4Prefix)
        append('|').append(primaryIpv6 ?: "").append('/').append(primaryIpv6Prefix ?: 0)
        append('|').append(mtu)
        append('|').append(exitNodeActive)
        append('|').append(ipv4Routes.joinToString(",") { "${it.address}/${it.prefix}" })
        append('|').append(ipv6Routes.joinToString(",") { "${it.address}/${it.prefix}" })
        append('|').append(dnsServers.joinToString(","))
        append('|').append(disallowedPackages.joinToString(","))
    }

    companion object {
        fun build(
            config: NodeConfigSnapshot,
            routes: List<RouteEntry>,
            disallowedPackages: Set<String>,
        ): TunRoutingPlan {
            val rawV4 = config.virtualIpv4?.takeIf { it.isNotBlank() }
            val (addr4, prefix4) = parseIpv4Cidr(rawV4 ?: DEFAULT_VIRTUAL_IPV4_CIDR, 24)
                ?: parseIpv4Cidr(DEFAULT_VIRTUAL_IPV4_CIDR, 24)!!
            val primaryIpv4 = addr4.hostAddress ?: "10.77.0.1"
            val base4 = maskIpv4(addr4, prefix4)
            val mtu = config.mtu.coerceIn(576, 1500)

            val v4Set = linkedMapOf<String, CidrRoute>()
            v4Set["$base4/$prefix4"] = CidrRoute(base4, prefix4)

            val rawV6 = config.virtualIpv6?.takeIf { it.isNotBlank() }
            val v6Pair = rawV6?.let { parseIpv6Cidr(it, 64) }
            val v6Primary = v6Pair?.first?.hostAddress
            val v6Set = linkedMapOf<String, CidrRoute>()
            if (v6Pair != null && v6Primary != null) {
                val base6 = maskIpv6(v6Pair.first, v6Pair.second)
                v6Set["$base6/${v6Pair.second}"] = CidrRoute(base6, v6Pair.second)
            }

            // 合并节点静态导入 routes 与动态学到的子网路由（kind == "subnet"）
            val subnetCidrs = buildList {
                addAll(config.staticRoutes)
                routes.filter { it.kind.equals("subnet", ignoreCase = true) }
                    .forEach { add(it.prefix) }
            }
            for (cidr in subnetCidrs) {
                val parsed = parseNormalizedRoute(cidr) ?: continue
                if (parsed.first) {
                    val key = "${parsed.second.address}/${parsed.second.prefix}"
                    v4Set.putIfAbsent(key, parsed.second)
                } else {
                    val key = "${parsed.second.address}/${parsed.second.prefix}"
                    v6Set.putIfAbsent(key, parsed.second)
                }
            }

            val exitActive = !config.exitNode.isNullOrBlank()
            if (exitActive) {
                v4Set["0.0.0.0/0"] = CidrRoute("0.0.0.0", 0)
                if (v6Primary != null) {
                    v6Set["::/0"] = CidrRoute("::", 0)
                }
            }

            val dns = config.dnsUpstreams
                .map { it.trim() }
                .filter { isValidLiteralIp(it) }
                .distinct()

            val disallowed = disallowedPackages
                .map { it.trim() }
                .filter { it.isNotEmpty() }
                .distinct()
                .sorted()

            return TunRoutingPlan(
                primaryIpv4 = primaryIpv4,
                primaryIpv4Prefix = prefix4,
                primaryIpv6 = v6Primary,
                primaryIpv6Prefix = v6Pair?.second,
                mtu = mtu,
                ipv4Routes = v4Set.values.toList(),
                ipv6Routes = v6Set.values.toList(),
                dnsServers = dns,
                disallowedPackages = disallowed,
                exitNodeActive = exitActive,
            )
        }

        private fun parseNormalizedRoute(rawCidr: String): Pair<Boolean, CidrRoute>? {
            val trimmed = rawCidr.trim()
            val idx = trimmed.indexOf('/')
            if (idx <= 0 || idx != trimmed.lastIndexOf('/')) return null
            val ipText = trimmed.substring(0, idx).trim()
            val prefix = trimmed.substring(idx + 1).trim().toIntOrNull() ?: return null
            // 只接受纯字面 IP，避免 InetAddress.getByName 把主机名交给 DNS。
            val v4 = parseIpv4Literal(ipText)
            if (v4 != null) {
                if (v4.isLoopbackAddress || v4.isMulticastAddress || prefix !in 0..32) return null
                return true to CidrRoute(maskIpv4(v4, prefix), prefix)
            }
            val v6 = parseIpv6Literal(ipText) ?: return null
            if (v6.isLoopbackAddress || v6.isMulticastAddress || prefix !in 0..128) return null
            return false to CidrRoute(maskIpv6(v6, prefix), prefix)
        }

        private fun isValidLiteralIp(text: String): Boolean {
            if (text.isEmpty()) return false
            return parseIpv4Literal(text) != null || parseIpv6Literal(text) != null
        }
    }
}

/** 解析纯数字点分 IPv4 字面量；绝不触发 DNS，也不接受越界/前导零写法。 */
internal fun parseIpv4Literal(text: String): Inet4Address? {
    val trimmed = text.trim()
    if (trimmed.isEmpty()) return null
    val parts = trimmed.split('.')
    if (parts.size != 4) return null
    val bytes = ByteArray(4)
    for ((index, part) in parts.withIndex()) {
        if (part.isEmpty() || (part.length > 1 && part[0] == '0')) return null
        val value = part.toIntOrNull() ?: return null
        if (value !in 0..255) return null
        bytes[index] = value.toByte()
    }
    return InetAddress.getByAddress(bytes) as? Inet4Address
}

/** 解析 IPv6 字面量；含冒号的字符串不会触发 DNS，并拒绝 zone id。 */
internal fun parseIpv6Literal(text: String): Inet6Address? {
    val trimmed = text.trim()
    if (trimmed.isEmpty() || !trimmed.contains(':') || trimmed.contains('%')) return null
    val addr = runCatching { InetAddress.getByName(trimmed) }.getOrNull() ?: return null
    return addr as? Inet6Address
}

internal fun maskIpv4(addr: Inet4Address, prefix: Int): String {
    val p = prefix.coerceIn(0, 32)
    val value = addr.address.fold(0L) { acc, b -> (acc shl 8) or (b.toLong() and 0xffL) }
    val mask = if (p == 0) 0L else (0xffffffffL shl (32 - p)) and 0xffffffffL
    val base = value and mask
    return "${(base ushr 24) and 0xff}.${(base ushr 16) and 0xff}.${(base ushr 8) and 0xff}.${base and 0xff}"
}

internal fun maskIpv6(addr: Inet6Address, prefix: Int): String {
    val p = prefix.coerceIn(0, 128)
    val bytes = addr.address.copyOf()
    for (i in bytes.indices) {
        val bitStart = i * 8
        val keep = (p - bitStart).coerceIn(0, 8)
        val mask = if (keep == 0) 0 else (0xff shl (8 - keep)) and 0xff
        bytes[i] = (bytes[i].toInt() and mask).toByte()
    }
    val base = runCatching { InetAddress.getByAddress(bytes) }.getOrNull() ?: return "::"
    return base.hostAddress ?: "::"
}

internal fun parseIpv4Cidr(raw: String, defaultPrefix: Int): Pair<Inet4Address, Int>? {
    val trimmed = raw.trim()
    if (trimmed.isEmpty()) return null
    val slash = trimmed.indexOf('/')
    val ipPart: String
    val prefix: Int
    if (slash < 0) {
        ipPart = trimmed
        prefix = defaultPrefix
    } else {
        if (slash != trimmed.lastIndexOf('/')) return null
        ipPart = trimmed.substring(0, slash).trim()
        prefix = trimmed.substring(slash + 1).trim().toIntOrNull() ?: return null
    }
    if (prefix !in 0..32) return null
    val addr = parseIpv4Literal(ipPart) ?: return null
    return addr to prefix
}

internal fun parseIpv6Cidr(raw: String, defaultPrefix: Int): Pair<Inet6Address, Int>? {
    val trimmed = raw.trim()
    if (trimmed.isEmpty()) return null
    val slash = trimmed.indexOf('/')
    val ipPart: String
    val prefix: Int
    if (slash < 0) {
        ipPart = trimmed
        prefix = defaultPrefix
    } else {
        if (slash != trimmed.lastIndexOf('/')) return null
        ipPart = trimmed.substring(0, slash).trim()
        prefix = trimmed.substring(slash + 1).trim().toIntOrNull() ?: return null
    }
    if (prefix !in 0..128) return null
    val addr = parseIpv6Literal(ipPart) ?: return null
    return addr to prefix
}