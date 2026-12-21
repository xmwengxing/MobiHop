package com.mobihop.android.remotedesktop.input

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject

/**
 * 远程桌面插件既有控制协议的 Android 侧编解码（与
 * `plugins/remote-desktop/companion/src/session.rs` 的 `ControlMsg` /
 * `input.rs::InputEvent` / `peripherals.rs::GamepadState` 逐字段一致）。
 *
 * 这里只覆盖输入相关消息：不引入新字段，v1 不要求宿主改动。
 */
sealed interface WireInputEvent {
    data class MouseMove(val x: Double, val y: Double) : WireInputEvent
    data class MouseMoveRel(val dx: Int, val dy: Int) : WireInputEvent
    data class MouseButton(val button: String, val down: Boolean) : WireInputEvent
    data class MouseWheel(val dx: Int, val dy: Int) : WireInputEvent
    data class Key(val code: String, val down: Boolean) : WireInputEvent
}

data class WireGamepadState(
    val index: Int = 0,
    val buttons: Int = 0,
    val lx: Int = 0,
    val ly: Int = 0,
    val rx: Int = 0,
    val ry: Int = 0,
    val lt: Int = 0,
    val rt: Int = 0,
) {
    fun isNeutral(): Boolean =
        buttons == 0 && lx == 0 && ly == 0 && rx == 0 && ry == 0 && lt == 0 && rt == 0
}

object WireProtocol {
    private val json = Json { encodeDefaults = true }

    fun encodeInput(events: List<WireInputEvent>): String = buildJsonObject {
        put("type", "input")
        putJsonArray("events") {
            for (event in events) add(eventToJson(event))
        }
    }.toString()

    fun encodeGamepad(state: WireGamepadState): String = buildJsonObject {
        put("type", "gamepad_input")
        putJsonObject("state") {
            put("index", state.index)
            put("buttons", state.buttons)
            put("lx", state.lx)
            put("ly", state.ly)
            put("rx", state.rx)
            put("ry", state.ry)
            put("lt", state.lt)
            put("rt", state.rt)
        }
    }.toString()

    fun encodeReleaseAll(): String = """{"type":"release_all"}"""

    private fun eventToJson(event: WireInputEvent): JsonObject = when (event) {
        is WireInputEvent.MouseMove -> buildJsonObject {
            put("kind", "mouse_move")
            put("x", JsonPrimitive(event.x))
            put("y", JsonPrimitive(event.y))
        }
        is WireInputEvent.MouseMoveRel -> buildJsonObject {
            put("kind", "mouse_move_rel")
            put("dx", event.dx)
            put("dy", event.dy)
        }
        is WireInputEvent.MouseButton -> buildJsonObject {
            put("kind", "mouse_button")
            put("button", event.button)
            put("down", event.down)
        }
        is WireInputEvent.MouseWheel -> buildJsonObject {
            put("kind", "mouse_wheel")
            put("dx", event.dx)
            put("dy", event.dy)
        }
        is WireInputEvent.Key -> buildJsonObject {
            put("kind", "key")
            put("code", event.code)
            put("down", event.down)
        }
    }
}

/** 输入能力快照：由远程桌面会话层按 Welcome/PermissionsUpdated/HostCapabilities 更新。 */
data class InputCapabilities(
    val controlEnabled: Boolean = true,
    val watchOnly: Boolean = false,
    val gamepadSupported: Boolean = true,
    val displayWidth: Int = 1920,
    val displayHeight: Int = 1080,
) {
    val canControl: Boolean get() = controlEnabled && !watchOnly
}

/**
 * Android 远程桌面会话的唯一输入出口。
 * 实现方负责线程切换与网络发送；[sendInput]/[sendGamepad]/[releaseAll] 可被主线程调用但不得阻塞。
 */
interface RemoteInputSink {
    fun sendInput(events: List<WireInputEvent>)
    fun sendGamepad(state: WireGamepadState)
    fun releaseAll()
}

/** 调试/单测用回环 sink：把协议 JSON 原样记录下来，便于 golden 对照与真机日志验收。 */
class LoopbackInputSink(
    private val onMessage: ((String, List<WireInputEvent>) -> Unit)? = null,
) : RemoteInputSink {
    private val _messages = mutableListOf<String>()
    val messages: List<String> get() = _messages.toList()
    var gamepadFrames: Int = 0
        private set
    var releaseAllCount: Int = 0
        private set

    override fun sendInput(events: List<WireInputEvent>) {
        val encoded = WireProtocol.encodeInput(events)
        _messages += encoded
        if (_messages.size > MAX_KEEP) _messages.removeAt(0)
        onMessage?.invoke(encoded, events)
    }

    override fun sendGamepad(state: WireGamepadState) {
        gamepadFrames++
        val encoded = WireProtocol.encodeGamepad(state)
        _messages += encoded
        if (_messages.size > MAX_KEEP) _messages.removeAt(0)
        onMessage?.invoke(encoded, emptyList())
    }

    override fun releaseAll() {
        releaseAllCount++
        val encoded = WireProtocol.encodeReleaseAll()
        _messages += encoded
        if (_messages.size > MAX_KEEP) _messages.removeAt(0)
        onMessage?.invoke(encoded, emptyList())
    }

    private companion object {
        const val MAX_KEEP = 200
    }
}