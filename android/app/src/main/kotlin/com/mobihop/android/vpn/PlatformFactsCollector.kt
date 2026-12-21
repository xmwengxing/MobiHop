package com.mobihop.android.vpn

import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import com.mobihop.android.core.PlatformFactsPayload
import com.mobihop.android.core.PlatformInterfaceFact

/**
 * 通过 Android `ConnectivityManager` 采集物理网卡与网段信息，
 * 供嵌入式 `mobihop-node` 在跳过系统命令探测后动态计算候选地址与占用网段。
 */
object PlatformFactsCollector {
    fun collect(cm: ConnectivityManager?): PlatformFactsPayload {
        if (cm == null) return PlatformFactsPayload()
        val interfaces = mutableListOf<PlatformInterfaceFact>()
        val seenNames = HashSet<String>()

        @Suppress("DEPRECATION")
        val networks = cm.allNetworks
        for (network in networks) {
            val caps = cm.getNetworkCapabilities(network) ?: continue
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue
            if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) continue

            val linkProps = cm.getLinkProperties(network) ?: continue
            val name = linkProps.interfaceName?.trim().orEmpty()
            if (name.isEmpty() || name.startsWith("tun") || name.startsWith("lo")) continue
            if (!seenNames.add(name)) continue

            val cidrs = linkProps.linkAddresses.mapNotNull { la ->
                val addr = la.address ?: return@mapNotNull null
                if (addr.isLoopbackAddress || addr.isLinkLocalAddress || addr.isMulticastAddress) {
                    return@mapNotNull null
                }
                val host = addr.hostAddress?.substringBefore('%') ?: return@mapNotNull null
                "$host/${la.prefixLength}"
            }
            if (cidrs.isNotEmpty()) {
                interfaces += PlatformInterfaceFact(
                    name = name,
                    up = true,
                    addresses = cidrs,
                )
            }
        }
        return PlatformFactsPayload(interfaces = interfaces)
    }
}
