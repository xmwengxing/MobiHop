package com.mobihop.android.remotedesktop.layout

import kotlinx.serialization.KSerializer
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.descriptors.StructureKind
import kotlinx.serialization.descriptors.buildSerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder
import kotlinx.serialization.json.Json
import kotlinx.serialization.modules.SerializersModule

@Serializable(with = NormalizedRectSerializer::class)
data class NormalizedRect(
    val x: Float,
    val y: Float,
    val w: Float,
    val h: Float,
) {
    val right: Float get() = x + w
    val bottom: Float get() = y + h
    fun contains(nx: Float, ny: Float): Boolean =
        nx >= x - 1e-4f && nx <= right + 1e-4f && ny >= y - 1e-4f && ny <= bottom + 1e-4f
}

object NormalizedRectSerializer : KSerializer<NormalizedRect> {
    private val delegate = ListSerializer(Float.serializer())
    override val descriptor: SerialDescriptor = delegate.descriptor

    override fun serialize(encoder: Encoder, value: NormalizedRect) {
        delegate.serialize(encoder, listOf(value.x, value.y, value.w, value.h))
    }

    override fun deserialize(decoder: Decoder): NormalizedRect {
        val values = delegate.deserialize(decoder)
        require(values.size == 4) { "rect 必须为 [x,y,w,h] 四个数值" }
        return NormalizedRect(values[0], values[1], values[2], values[3])
    }
}

@Serializable
enum class ElementType {
    @SerialName("button") BUTTON,
    @SerialName("dpad") DPAD,
    @SerialName("stick") STICK,
    @SerialName("trigger") TRIGGER,
}

@Serializable
sealed interface ControlBinding {
    @Serializable
    @SerialName("key")
    data class Key(val code: String) : ControlBinding

    @Serializable
    @SerialName("combo")
    data class Combo(val mods: List<String>, val code: String) : ControlBinding

    @Serializable
    @SerialName("mouse_button")
    data class MouseButton(val button: String) : ControlBinding

    @Serializable
    @SerialName("mouse_wheel")
    data class MouseWheel(val direction: String) : ControlBinding

    @Serializable
    @SerialName("gamepad_button")
    data class GamepadButton(val bit: Int) : ControlBinding

    @Serializable
    @SerialName("gamepad_axis")
    data class GamepadAxis(val axis: String) : ControlBinding

    @Serializable
    @SerialName("gamepad_trigger")
    data class GamepadTrigger(val trigger: String) : ControlBinding

    @Serializable
    @SerialName("dpad")
    data class Dpad(
        val output: String = "gamepad",
        val up: String = "KeyW",
        val down: String = "KeyS",
        val left: String = "KeyA",
        val right: String = "KeyD",
    ) : ControlBinding

    @Serializable
    @SerialName("mouse_look")
    data class MouseLook(val sensitivity: Float = 1.0f) : ControlBinding
}

@Serializable
data class ControlElement(
    val id: String,
    val type: ElementType,
    val label: String = "",
    val rect: NormalizedRect,
    val opacity: Float = 0.55f,
    val layer: Int = 0,
    val toggle: Boolean = false,
    val binding: ControlBinding,
)

@Serializable
data class ControlProfile(
    val id: String,
    val name: String,
    val orientation: String = "landscape",
    val revision: Int = 1,
    val elements: List<ControlElement> = emptyList(),
)

@Serializable
data class LayoutFile(
    val schemaVersion: Int = 1,
    val profiles: List<ControlProfile> = emptyList(),
)

data class LayoutValidationError(val path: String, val message: String)

object LayoutLimits {
    const val MAX_BYTES = 64 * 1024
    const val MAX_PROFILES = 32
    const val MAX_ELEMENTS_PER_PROFILE = 64
    const val MAX_ID_LENGTH = 32
    const val MAX_LABEL_LENGTH = 16
    const val MIN_ELEMENT_SIZE = 0.02f
    const val MIN_OPACITY = 0.1f
    const val MAX_OPACITY = 1.0f
    const val MAX_LAYER = 100
    const val SCHEMA_VERSION = 1
    const val MAX_MODS = 3
    const val MAX_LOOK_SENSITIVITY = 4.0f
    const val MIN_LOOK_SENSITIVITY = 0.1f
}

object LayoutCodec {
    /** 布局 JSON 使用 `kind` 作为 sealed 绑定判别字段，严格拒绝未知字段。 */
    val json: Json = Json {
        classDiscriminator = "kind"
        ignoreUnknownKeys = false
        isLenient = false
        encodeDefaults = true
        serializersModule = SerializersModule {}
    }

    fun encode(file: LayoutFile): String = json.encodeToString(LayoutFile.serializer(), file)

    fun decode(raw: String): LayoutFile {
        require(raw.toByteArray(Charsets.UTF_8).size <= LayoutLimits.MAX_BYTES) {
            "布局文件超过 ${LayoutLimits.MAX_BYTES} 字节上限"
        }
        return try {
            json.decodeFromString(LayoutFile.serializer(), raw)
        } catch (e: SerializationException) {
            throw IllegalArgumentException("布局 JSON 解析失败: ${e.message}", e)
        }
    }
}

object LayoutValidator {
    private val ID_RE = Regex("^[A-Za-z0-9_.-]{1,${LayoutLimits.MAX_ID_LENGTH}}$")
    private val CODE_RE = Regex("^[A-Za-z0-9]{1,32}$")
    private val MOUSE_BUTTONS = setOf("left", "right", "middle")
    private val WHEEL_DIRECTIONS = setOf("up", "down")
    private val AXES = setOf("left", "right")
    private val TRIGGERS = setOf("lt", "rt")

    fun parseAndValidate(raw: String): Result<LayoutFile> {
        val decoded = runCatching { LayoutCodec.decode(raw) }
        return decoded.mapCatching { file ->
            val errors = validate(file)
            if (errors.isNotEmpty()) {
                throw IllegalArgumentException(errors.joinToString("; ") { "${it.path}: ${it.message}" })
            }
            file
        }
    }

    fun validate(file: LayoutFile): List<LayoutValidationError> {
        val errors = mutableListOf<LayoutValidationError>()
        fun err(path: String, message: String) {
            errors += LayoutValidationError(path, message)
        }
        if (file.schemaVersion != LayoutLimits.SCHEMA_VERSION) {
            err("schemaVersion", "只支持 schemaVersion=${LayoutLimits.SCHEMA_VERSION}")
        }
        if (file.profiles.size > LayoutLimits.MAX_PROFILES) {
            err("profiles", "配置数量超过 ${LayoutLimits.MAX_PROFILES}")
        }
        val profileIds = mutableSetOf<String>()
        file.profiles.forEachIndexed { pi, profile ->
            val pp = "profiles[$pi]"
            if (!ID_RE.matches(profile.id)) err("$pp.id", "非法 id")
            if (!profileIds.add(profile.id)) err("$pp.id", "id 重复")
            if (profile.name.isBlank() || profile.name.length > 40) err("$pp.name", "名称需为 1..40 字符")
            if (profile.orientation !in setOf("landscape", "portrait")) err("$pp.orientation", "仅支持 landscape/portrait")
            if (profile.revision < 0) err("$pp.revision", "revision 不能为负")
            if (profile.elements.size > LayoutLimits.MAX_ELEMENTS_PER_PROFILE) {
                err("$pp.elements", "元素数量超过 ${LayoutLimits.MAX_ELEMENTS_PER_PROFILE}")
            }
            val ids = mutableSetOf<String>()
            profile.elements.forEachIndexed { ei, el ->
                val ep = "$pp.elements[$ei]"
                if (!ID_RE.matches(el.id)) err("$ep.id", "非法 id")
                if (!ids.add(el.id)) err("$ep.id", "元素 id 重复")
                if (el.label.length > LayoutLimits.MAX_LABEL_LENGTH) err("$ep.label", "label 超过 ${LayoutLimits.MAX_LABEL_LENGTH} 字符")
                if (el.opacity !in LayoutLimits.MIN_OPACITY..LayoutLimits.MAX_OPACITY) {
                    err("$ep.opacity", "opacity 需在 ${LayoutLimits.MIN_OPACITY}..${LayoutLimits.MAX_OPACITY}")
                }
                if (el.layer !in 0..LayoutLimits.MAX_LAYER) err("$ep.layer", "layer 需在 0..${LayoutLimits.MAX_LAYER}")
                with(el.rect) {
                    if (x !in 0f..1f || y !in 0f..1f || w !in 0f..1f || h !in 0f..1f) {
                        err("$ep.rect", "rect 各值需在 0..1")
                    }
                    if (w < LayoutLimits.MIN_ELEMENT_SIZE || h < LayoutLimits.MIN_ELEMENT_SIZE) {
                        err("$ep.rect", "元素尺寸不能小于 ${LayoutLimits.MIN_ELEMENT_SIZE}")
                    }
                    if (x + w > 1.0001f || y + h > 1.0001f) err("$ep.rect", "元素超出画面范围")
                }
                validateBinding(el, ep, ::err)
            }
        }
        return errors
    }

    private fun validateBinding(
        el: ControlElement,
        ep: String,
        err: (String, String) -> Unit,
    ) {
        fun codeOk(code: String, path: String) {
            if (!CODE_RE.matches(code)) err(path, "键码需匹配 [A-Za-z0-9]{1,32}（DOM KeyboardEvent.code）")
        }
        val b = el.binding
        when (el.type) {
            ElementType.BUTTON -> {
                if (el.toggle && b !is ControlBinding.Key && b !is ControlBinding.GamepadButton) {
                    err("$ep.toggle", "toggle 仅支持单一键盘键或手柄键")
                }
                when (b) {
                    is ControlBinding.Key -> codeOk(b.code, "$ep.binding.code")
                    is ControlBinding.Combo -> {
                        if (b.mods.isEmpty() || b.mods.size > LayoutLimits.MAX_MODS) err("$ep.binding.mods", "组合键修饰键数量需在 1..${LayoutLimits.MAX_MODS}")
                        b.mods.forEachIndexed { i, m -> codeOk(m, "$ep.binding.mods[$i]") }
                        codeOk(b.code, "$ep.binding.code")
                        if (b.code in b.mods) err("$ep.binding", "主键不能与修饰键相同")
                    }
                    is ControlBinding.MouseButton -> if (b.button !in MOUSE_BUTTONS) err("$ep.binding.button", "未知鼠标键: ${b.button}")
                    is ControlBinding.MouseWheel -> if (b.direction !in WHEEL_DIRECTIONS) err("$ep.binding.direction", "未知滚轮方向: ${b.direction}")
                    is ControlBinding.GamepadButton -> if (b.bit !in 0..16) err("$ep.binding.bit", "手柄位需在 0..16")
                    else -> err("$ep.binding", "button 不支持绑定类型 ${b::class.simpleName}")
                }
            }
            ElementType.DPAD -> {
                if (b !is ControlBinding.Dpad) {
                    err("$ep.binding", "dpad 必须使用 dpad 绑定")
                } else if (b.output !in setOf("gamepad", "key")) {
                    err("$ep.binding.output", "dpad 输出仅支持 gamepad/key")
                } else if (b.output == "key") {
                    codeOk(b.up, "$ep.binding.up")
                    codeOk(b.down, "$ep.binding.down")
                    codeOk(b.left, "$ep.binding.left")
                    codeOk(b.right, "$ep.binding.right")
                }
            }
            ElementType.STICK -> when (b) {
                is ControlBinding.GamepadAxis -> if (b.axis !in AXES) err("$ep.binding.axis", "axis 仅支持 left/right")
                is ControlBinding.MouseLook -> if (b.sensitivity !in LayoutLimits.MIN_LOOK_SENSITIVITY..LayoutLimits.MAX_LOOK_SENSITIVITY) {
                    err("$ep.binding.sensitivity", "sensitivity 需在 ${LayoutLimits.MIN_LOOK_SENSITIVITY}..${LayoutLimits.MAX_LOOK_SENSITIVITY}")
                }
                else -> err("$ep.binding", "stick 仅支持 gamepad_axis / mouse_look 绑定")
            }
            ElementType.TRIGGER -> when (b) {
                is ControlBinding.GamepadTrigger -> if (b.trigger !in TRIGGERS) err("$ep.binding.trigger", "trigger 仅支持 lt/rt")
                is ControlBinding.GamepadButton -> if (b.bit !in 0..16) err("$ep.binding.bit", "手柄位需在 0..16")
                else -> err("$ep.binding", "trigger 仅支持 gamepad_trigger / gamepad_button 绑定")
            }
        }
    }
}
