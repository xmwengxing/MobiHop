package com.mobihop.android.remotedesktop

import com.mobihop.android.remotedesktop.layout.ControlBinding
import com.mobihop.android.remotedesktop.layout.ControlElement
import com.mobihop.android.remotedesktop.layout.ControlProfile
import com.mobihop.android.remotedesktop.layout.ElementType
import com.mobihop.android.remotedesktop.layout.LayoutCodec
import com.mobihop.android.remotedesktop.layout.LayoutFile
import com.mobihop.android.remotedesktop.layout.LayoutLimits
import com.mobihop.android.remotedesktop.layout.LayoutValidator
import com.mobihop.android.remotedesktop.layout.NormalizedRect
import com.mobihop.android.remotedesktop.layout.Presets
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class LayoutTest {
    @Test
    fun builtinPresetsAreValid() {
        val file = Presets.defaultFile
        val errors = LayoutValidator.validate(file)
        assertTrue("内置预设应通过校验: $errors", errors.isEmpty())
        assertEquals(LayoutLimits.SCHEMA_VERSION, file.schemaVersion)
        assertTrue(file.profiles.any { it.id == "fps_swipe_keyboard" })
        assertTrue(file.profiles.any { it.id == "fps_gamepad" })
    }

    @Test
    fun codecRoundTripKeepsBindingShape() {
        val raw = LayoutCodec.encode(Presets.defaultFile)
        assertTrue(raw.contains("\"kind\":\"key\""))
        assertTrue(raw.contains("\"rect\":["))
        assertTrue(raw.contains("\"schemaVersion\":1"))
        val decoded = LayoutValidator.parseAndValidate(raw).getOrThrow()
        assertEquals(Presets.defaultFile, decoded)
    }

    @Test
    fun strictDecodeRejectsUnknownFieldsAndBadRect() {
        val badField = """{"schemaVersion":1,"profiles":[],"script":"alert(1)"}"""
        assertTrue(LayoutValidator.parseAndValidate(badField).isFailure)
        val badRect = """{"schemaVersion":1,"profiles":[{"id":"p","name":"P","orientation":"landscape","revision":1,"elements":[{"id":"e1","type":"button","label":"W","rect":[0.1,0.1,0.5],"opacity":0.5,"layer":1,"binding":{"kind":"key","code":"KeyW"}}]}]}"""
        assertTrue(LayoutValidator.parseAndValidate(badRect).isFailure)
        val badBinding = """{"schemaVersion":1,"profiles":[{"id":"p","name":"P","orientation":"landscape","revision":1,"elements":[{"id":"e1","type":"button","label":"W","rect":[0.1,0.1,0.2,0.2],"opacity":0.5,"layer":1,"binding":{"kind":"evil","code":"KeyW"}}]}]}"""
        assertTrue(LayoutValidator.parseAndValidate(badBinding).isFailure)
    }

    @Test
    fun validatorRejectsBoundsAndMismatchedBinding() {
        fun fileWith(el: ControlElement) = LayoutFile(
            profiles = listOf(ControlProfile("p", "P", elements = listOf(el))),
        )
        val base = ControlElement("e1", ElementType.BUTTON, "W", NormalizedRect(0.1f, 0.1f, 0.2f, 0.2f), binding = ControlBinding.Key("KeyW"))
        assertTrue(LayoutValidator.validate(fileWith(base)).isEmpty())

        val tooSmall = base.copy(rect = NormalizedRect(0.1f, 0.1f, 0.01f, 0.2f))
        assertTrue(LayoutValidator.validate(fileWith(tooSmall)).isNotEmpty())
        val outOfBounds = base.copy(rect = NormalizedRect(0.9f, 0.1f, 0.2f, 0.2f))
        assertTrue(LayoutValidator.validate(fileWith(outOfBounds)).isNotEmpty())
        val wrongBinding = base.copy(type = ElementType.STICK, binding = ControlBinding.Key("KeyW"))
        assertTrue(LayoutValidator.validate(fileWith(wrongBinding)).isNotEmpty())
        val badOpacity = base.copy(opacity = 0.05f)
        assertTrue(LayoutValidator.validate(fileWith(badOpacity)).isNotEmpty())
        val badCombo = base.copy(binding = ControlBinding.Combo(emptyList(), "KeyE"))
        assertTrue(LayoutValidator.validate(fileWith(badCombo)).isNotEmpty())
    }

    @Test
    fun oversizedDocumentRejected() {
        val big = "{\"schemaVersion\":1,\"profiles\":[]}" + " ".repeat(LayoutLimits.MAX_BYTES + 10)
        val result = LayoutValidator.parseAndValidate(big)
        assertTrue(result.isFailure)
        assertNotNull(result.exceptionOrNull())
    }
}

class WireProtocolTest {
    @Test
    fun encodesExactHostFieldNames() {
        val input = com.mobihop.android.remotedesktop.input.WireProtocol.encodeInput(
            listOf(
                com.mobihop.android.remotedesktop.input.WireInputEvent.MouseMoveRel(dx = 12, dy = -7),
                com.mobihop.android.remotedesktop.input.WireInputEvent.Key("KeyW", true),
                com.mobihop.android.remotedesktop.input.WireInputEvent.MouseButton("left", false),
                com.mobihop.android.remotedesktop.input.WireInputEvent.MouseWheel(0, 120),
            ),
        )
        assertEquals(
            """{"type":"input","events":[{"kind":"mouse_move_rel","dx":12,"dy":-7},{"kind":"key","code":"KeyW","down":true},{"kind":"mouse_button","button":"left","down":false},{"kind":"mouse_wheel","dx":0,"dy":120}]}""",
            input,
        )
        val pad = com.mobihop.android.remotedesktop.input.WireProtocol.encodeGamepad(
            com.mobihop.android.remotedesktop.input.WireGamepadState(buttons = 1 or (1 shl 5), lx = -32768, lt = 255),
        )
        assertEquals(
            """{"type":"gamepad_input","state":{"index":0,"buttons":33,"lx":-32768,"ly":0,"rx":0,"ry":0,"lt":255,"rt":0}}""",
            pad,
        )
        assertEquals("""{"type":"release_all"}""", com.mobihop.android.remotedesktop.input.WireProtocol.encodeReleaseAll())
    }

    @Test
    fun inputDispatcherMergesSplitsAndOrders() {
        var now = 0L
        val sent = mutableListOf<List<com.mobihop.android.remotedesktop.input.WireInputEvent>>()
        val d = com.mobihop.android.remotedesktop.input.InputDispatcher(4L, 2000, { now }) { sent += it }
        d.enqueueRel(0.4f, 0f)
        assertTrue(sent.isEmpty()) // 不足 1px，保留余数
        now = 4
        d.enqueueRel(0.7f, 0f) // 累计 1.1 → 发送 1
        assertEquals(listOf(com.mobihop.android.remotedesktop.input.WireInputEvent.MouseMoveRel(1, 0)), sent.single())
        now = 8
        d.enqueueRel(4500f, -2500f)
        val rels = sent.last().filterIsInstance<com.mobihop.android.remotedesktop.input.WireInputEvent.MouseMoveRel>()
        assertEquals(4500, rels.sumOf { it.dx })
        assertEquals(-2500, rels.sumOf { it.dy })
        assertTrue(rels.all { kotlin.math.abs(it.dx) <= 2000 && kotlin.math.abs(it.dy) <= 2000 })
        assertTrue(rels.size >= 3)
        now = 10
        d.enqueueRel(10f, 0f) // 待发
        d.enqueue(com.mobihop.android.remotedesktop.input.WireInputEvent.Key("KeyW", true))
        val last = sent.last()
        assertEquals(com.mobihop.android.remotedesktop.input.WireInputEvent.Key("KeyW", true), last.last())
        assertTrue(last.dropLast(1).all { it is com.mobihop.android.remotedesktop.input.WireInputEvent.MouseMoveRel })
    }
}
