package com.mobihop.android.api

import java.security.SecureRandom

/**
 * 手机端「创建网络」弹窗四项参数及校验规则。
 *
 * 与 `mobihop-node` 服务端规则对齐：
 * 创建网络时直接预填四项（网络名、入网凭据、UDP 端口、虚拟 IP），
 * 用户可一个字不改直接确认，也可按需微调；实际写入由控制 API 完成。
 *
 * 校验口径：UDP 端口（1024–65535）、凭据上限（256 字符）与虚拟网段前缀（/16–/30）
 * 与服务端 `parse_virtual_ipv4` 保持一致；网络名采用更严格的 3–32 位友好标识，
 * 服务端本身只限制最长 128 字符。
 */
data class NetworkSpec(
    val networkName: String,
    val psk: String,
    val listenPort: Int,
    val virtualIpv4Cidr: String,
) {
    fun address(): String = virtualIpv4Cidr.substringBefore('/')

    fun prefix(): Int = virtualIpv4Cidr.substringAfter('/', "24").toIntOrNull() ?: 24

    fun routeBase(): String {
        val addr = address()
        val pfx = prefix().coerceIn(0, 32)
        val parts = addr.split('.')
        if (parts.size != 4) return addr
        var ip = 0L
        for (part in parts) {
            val octet = part.toIntOrNull()?.takeIf { it in 0..255 } ?: return addr
            ip = (ip shl 8) or octet.toLong()
        }
        val mask = if (pfx == 0) 0L else (-1L shl (32 - pfx)) and 0xffffffffL
        val base = ip and mask
        return "${(base ushr 24) and 0xff}.${(base ushr 16) and 0xff}.${(base ushr 8) and 0xff}.${base and 0xff}"
    }

    companion object {
        private val NAME_REGEX = Regex("^[a-zA-Z0-9][a-zA-Z0-9_-]{2,31}$")
        private val HEX_CHARS = "0123456789abcdef".toCharArray()
        private val random = SecureRandom()

        fun defaults(suggestedVirtualIpv4: String? = null): NetworkSpec {
            val subnet = 2 + random.nextInt(253)
            val virtual = suggestedVirtualIpv4
                ?.takeIf { parseVirtualIpv4Cidr(it) != null }
                ?: "10.66.$subnet.1/24"
            return NetworkSpec(
                networkName = "mobi-${randomHex(6)}",
                psk = randomHex(32),
                listenPort = 52018,
                virtualIpv4Cidr = virtual,
            )
        }

        fun validate(
            networkNameRaw: String,
            pskRaw: String,
            listenPortRaw: String,
            virtualIpv4Raw: String,
        ): Result<NetworkSpec> {
            val networkName = networkNameRaw.trim()
            if (!NAME_REGEX.matches(networkName)) {
                return Result.failure(
                    IllegalArgumentException("网络名需为 3–32 位字母、数字、- 或 _，且以字母或数字开头"),
                )
            }
            val psk = pskRaw.trim()
            if (psk.length < 8) {
                return Result.failure(IllegalArgumentException("入网凭据至少需要 8 个字符"))
            }
            if (psk.codePointCount(0, psk.length) > 256) {
                return Result.failure(IllegalArgumentException("入网凭据最多 256 个字符"))
            }
            val port = listenPortRaw.trim().toIntOrNull()
                ?: return Result.failure(IllegalArgumentException("UDP 端口必须是 1024–65535 的整数"))
            if (port !in 1024..65535) {
                return Result.failure(IllegalArgumentException("UDP 端口范围应为 1024–65535"))
            }
            val cidr = parseVirtualIpv4Cidr(virtualIpv4Raw.trim())
                ?: return Result.failure(IllegalArgumentException("虚拟 IP 需为 IPv4/掩码（前缀 /16–/30），例如 10.66.12.1/24"))
            return Result.success(NetworkSpec(networkName, psk, port, cidr))
        }

        fun parseVirtualIpv4Cidr(raw: String): String? {
            val parts = raw.trim().split('/')
            if (parts.size != 2) return null
            val octets = parts[0].split('.')
            if (octets.size != 4) return null
            val parsed = octets.map { it.toIntOrNull() ?: return null }
            if (parsed.any { it !in 0..255 }) return null
            val prefix = parts[1].toIntOrNull() ?: return null
            // 服务端 parse_virtual_ipv4 只接受 /16..=/30：更宽的段会与太多物理网段冲突。
            if (prefix !in 16..30) return null
            if (parsed[0] == 0 || parsed[0] >= 224 || parsed[0] == 127) return null
            val last = parsed[3]
            if (prefix == 24 && (last == 0 || last == 255)) return null
            return "${parsed[0]}.${parsed[1]}.${parsed[2]}.${parsed[3]}/$prefix"
        }

        private fun randomHex(chars: Int): String {
            val out = CharArray(chars)
            for (i in 0 until chars) {
                out[i] = HEX_CHARS[random.nextInt(16)]
            }
            return String(out)
        }
    }
}
