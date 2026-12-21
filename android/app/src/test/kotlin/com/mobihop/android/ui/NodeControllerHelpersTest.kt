package com.mobihop.android.ui

import org.junit.Assert.assertEquals
import org.junit.Test

class NodeControllerHelpersTest {
    @Test
    fun diagnosticsFileNameIsSanitizedAgainstTraversal() {
        assertEquals("mobihop-diag-test.tar", sanitizeDiagnosticsFileName("mobihop-diag-test.tar"))
        assertEquals("b_c.tar", sanitizeDiagnosticsFileName("../../a/b?c.tar"))
        assertEquals("evil.tar", sanitizeDiagnosticsFileName("C:\\temp\\evil.tar"))
        assertEquals("mobihop-diag.tar", sanitizeDiagnosticsFileName(".."))
        assertEquals("mobihop-diag.tar", sanitizeDiagnosticsFileName("   "))
        assertEquals("mobihop-diag.tar", sanitizeDiagnosticsFileName(""))
        assertEquals("hidden.tar", sanitizeDiagnosticsFileName(".hidden.tar"))
        assertEquals(128, sanitizeDiagnosticsFileName("a".repeat(300)).length)
    }
}