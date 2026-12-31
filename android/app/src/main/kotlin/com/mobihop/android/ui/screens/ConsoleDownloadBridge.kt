package com.mobihop.android.ui.screens

import android.content.ContentValues
import android.content.Context
import android.os.Build
import android.os.Environment
import android.os.Handler
import android.os.Looper
import android.provider.MediaStore
import android.util.Base64
import android.webkit.JavascriptInterface
import android.widget.Toast
import java.io.File

/**
 * 完整控制台 WebView 的下载桥：把前端 `downloadText` / `downloadBlob` 生成的
 * blob/data 文件保存到系统「下载/MobiHop」目录（Android 10+ 走 MediaStore，无需存储权限）。
 *
 * 仅由本地回环控制台页面调用；文件名会强制清洗，避免路径穿越。
 */
class ConsoleDownloadBridge(context: Context) {
    private val appContext = context.applicationContext
    private val mainHandler = Handler(Looper.getMainLooper())

    @JavascriptInterface
    fun saveBase64Download(filename: String, mime: String, base64: String) {
        val safeName = sanitizeDownloadFileName(filename)
        val safeMime = sanitizeMimeType(mime)
        if (base64.length > MAX_BASE64_CHARS) {
            toast("文件过大，未保存（上限 24 MB）")
            return
        }
        val bytes = runCatching { Base64.decode(base64, Base64.DEFAULT) }.getOrNull()
        if (bytes == null || bytes.isEmpty()) {
            toast("下载失败：文件内容为空或编码无效")
            return
        }
        if (bytes.size > MAX_DOWNLOAD_BYTES) {
            toast("文件过大，未保存（上限 24 MB）")
            return
        }
        val saved = runCatching { saveToDownloads(safeName, safeMime, bytes) }.getOrNull()
        if (saved != null) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                toast("已保存到 下载/MobiHop/$safeName")
            } else {
                toast("已保存到应用下载目录：$safeName")
            }
        } else {
            toast("保存失败，请检查存储空间")
        }
    }

    private fun saveToDownloads(fileName: String, mime: String, bytes: ByteArray): String? {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val resolver = appContext.contentResolver
            val values = ContentValues().apply {
                put(MediaStore.Downloads.DISPLAY_NAME, fileName)
                put(MediaStore.Downloads.MIME_TYPE, mime)
                put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS + "/MobiHop")
                put(MediaStore.Downloads.IS_PENDING, 1)
            }
            val uri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values) ?: return null
            try {
                resolver.openOutputStream(uri)?.use { it.write(bytes) } ?: return null
                val done = ContentValues().apply { put(MediaStore.Downloads.IS_PENDING, 0) }
                resolver.update(uri, done, null, null)
                return uri.toString()
            } catch (err: Throwable) {
                runCatching { resolver.delete(uri, null, null) }
                throw err
            }
        }
        // Android 8/9：写入应用专属外部下载目录（无需存储权限）。
        val dir = File(appContext.getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS) ?: appContext.filesDir, "MobiHop")
        if (!dir.exists() && !dir.mkdirs()) return null
        val out = File(dir, fileName)
        out.writeBytes(bytes)
        return out.absolutePath
    }

    private fun toast(message: String) {
        mainHandler.post { Toast.makeText(appContext, message, Toast.LENGTH_LONG).show() }
    }

    companion object {
        const val MAX_DOWNLOAD_BYTES = 24 * 1024 * 1024
        const val MAX_BASE64_CHARS = 34 * 1024 * 1024

        /** 清洗文件名：去路径分隔符、控制字符与首尾空白；空文件名回退到默认名。 */
        fun sanitizeDownloadFileName(raw: String): String {
            val base = raw.substringAfterLast('/').substringAfterLast('\\')
            val cleaned = buildString {
                for (ch in base) {
                    if (ch.code < 0x20 || ch.code == 0x7f || ch == ':' || ch == '*' || ch == '?' || ch == '"' || ch == '<' || ch == '>' || ch == '|') continue
                    append(ch)
                }
            }.trim().trim('.')
            val bounded = cleaned.take(120)
            return bounded.ifBlank { "mobihop-download.bin" }
        }

        fun sanitizeMimeType(raw: String): String {
            val trimmed = raw.trim()
            if (trimmed.isEmpty() || trimmed.length > 100 || !trimmed.contains('/') || trimmed.any { it.isWhitespace() || it == ';' }) {
                return "application/octet-stream"
            }
            return trimmed
        }
    }
}
