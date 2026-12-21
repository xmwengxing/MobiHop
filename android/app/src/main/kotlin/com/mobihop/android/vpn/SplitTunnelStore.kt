package com.mobihop.android.vpn

import android.content.Context
import android.content.SharedPreferences

/**
 * 持久化按应用分流绕过列表（`VpnService.Builder.addDisallowedApplication`）。
 */
class SplitTunnelStore(context: Context) {
    private val prefs: SharedPreferences =
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    fun getDisallowedPackages(): Set<String> {
        val raw = prefs.getStringSet(KEY_DISALLOWED, emptySet()) ?: emptySet()
        return raw.map { it.trim() }.filter { it.isNotEmpty() }.toSortedSet()
    }

    fun setDisallowedPackages(packages: Set<String>): Set<String> {
        val normalized = packages.map { it.trim() }.filter { it.isNotEmpty() }.toSortedSet()
        prefs.edit().putStringSet(KEY_DISALLOWED, normalized).apply()
        return normalized
    }

    fun togglePackage(packageName: String): Set<String> {
        val pkg = packageName.trim()
        if (pkg.isEmpty()) return getDisallowedPackages()
        val current = getDisallowedPackages().toMutableSet()
        if (!current.add(pkg)) {
            current.remove(pkg)
        }
        return setDisallowedPackages(current)
    }

    companion object {
        private const val PREFS_NAME = "mobihop_split_tunnel"
        private const val KEY_DISALLOWED = "disallowed_packages"
    }
}
