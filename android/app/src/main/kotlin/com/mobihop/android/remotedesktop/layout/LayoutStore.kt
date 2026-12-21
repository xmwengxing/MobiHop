package com.mobihop.android.remotedesktop.layout

import java.io.File

/** 布局持久化：校验后写入临时文件再原子替换；损坏文件备份为 `.corrupt` 并回退内置预设。 */
class LayoutStore(private val file: File) {
    fun load(): LayoutFile {
        if (!file.isFile) return Presets.defaultFile
        val raw = runCatching { file.readText(Charsets.UTF_8) }.getOrNull()
        if (raw == null) return Presets.defaultFile
        val parsed = LayoutValidator.parseAndValidate(raw)
        return parsed.getOrElse {
            runCatching {
                val backup = File(file.parentFile, file.name + ".corrupt")
                if (backup.exists()) backup.delete()
                file.copyTo(backup, overwrite = true)
                file.delete()
            }
            Presets.defaultFile
        }
    }

    fun save(layout: LayoutFile): Result<Unit> = runCatching {
        val errors = LayoutValidator.validate(layout)
        require(errors.isEmpty()) { errors.joinToString("; ") { "${it.path}: ${it.message}" } }
        val encoded = LayoutCodec.encode(layout)
        require(encoded.toByteArray(Charsets.UTF_8).size <= LayoutLimits.MAX_BYTES) { "布局文件过大" }
        file.parentFile?.mkdirs()
        val tmp = File(file.parentFile, file.name + ".tmp")
        tmp.writeText(encoded, Charsets.UTF_8)
        if (file.exists()) file.delete()
        if (!tmp.renameTo(file)) {
            tmp.copyTo(file, overwrite = true)
            tmp.delete()
        }
    }

    fun import(raw: String): Result<LayoutFile> = LayoutValidator.parseAndValidate(raw)

    fun export(layout: LayoutFile): String = LayoutCodec.encode(layout)
}