package com.mobihop.android.vpn

import android.content.Context
import android.content.res.AssetManager
import android.util.Log
import java.io.File
import java.io.FileOutputStream

/**
 * 将 APK `assets/bundled-plugins/` 中的声明式轻插件目录释放到应用私有目录，
 * 供 `mobihop-node` 通过 `bundled_plugins_dir` 作为内置目录发现。
 *
 * 只写应用私有目录、不覆盖用户的插件安装目录；失败不阻断节点启动。
 */
object BundledPlugins {
    private const val TAG = "MobiHopPlugins"
    private const val ASSET_ROOT = "bundled-plugins"

    fun materialize(context: Context, targetRoot: File): Int {
        val assets = context.assets
        val roots = assets.list(ASSET_ROOT).orEmpty()
        if (roots.isEmpty()) return 0
        targetRoot.mkdirs()
        var copied = 0
        for (name in roots) {
            copied += copyAsset(assets, "$ASSET_ROOT/$name", File(targetRoot, name))
        }
        Log.i(TAG, "已释放 $copied 个内置插件资源到 ${targetRoot.absolutePath}")
        return copied
    }

    private fun copyAsset(assets: AssetManager, assetPath: String, dest: File): Int {
        val children = assets.list(assetPath).orEmpty()
        if (children.isNotEmpty()) {
            if (!dest.exists()) dest.mkdirs()
            var count = 0
            for (child in children) {
                count += copyAsset(assets, "$assetPath/$child", File(dest, child))
            }
            return count
        }
        dest.parentFile?.mkdirs()
        assets.open(assetPath).use { input ->
            FileOutputStream(dest).use { output ->
                input.copyTo(output)
            }
        }
        return 1
    }
}
