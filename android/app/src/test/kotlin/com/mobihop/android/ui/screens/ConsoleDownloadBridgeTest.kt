package com.mobihop.android.ui.screens

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ConsoleDownloadBridgeTest {
    @Test
    fun sanitizeFileNameStripsPathAndIllegalCharacters() {
        assertEquals("passwd", ConsoleDownloadBridge.sanitizeDownloadFileName("../../etc/passwd"))
        assertEquals("diag.tar", ConsoleDownloadBridge.sanitizeDownloadFileName("C:\\temp\\diag.tar"))
        assertEquals("badname.json", ConsoleDownloadBridge.sanitizeDownloadFileName("bad:name*?\"<>|.json"))
        assertEquals("mobihop-download.bin", ConsoleDownloadBridge.sanitizeDownloadFileName("   "))
        assertEquals("mobihop-download.bin", ConsoleDownloadBridge.sanitizeDownloadFileName("..."))
        assertEquals("a".repeat(120), ConsoleDownloadBridge.sanitizeDownloadFileName("a".repeat(300)))
    }

    @Test
    fun sanitizeMimeFallsBackToOctetStreamWhenInvalid() {
        assertEquals("application/json", ConsoleDownloadBridge.sanitizeMimeType("application/json"))
        assertEquals("text/plain", ConsoleDownloadBridge.sanitizeMimeType(" text/plain "))
        assertEquals("application/octet-stream", ConsoleDownloadBridge.sanitizeMimeType(""))
        assertEquals("application/octet-stream", ConsoleDownloadBridge.sanitizeMimeType("not-a-mime"))
        assertEquals("application/octet-stream", ConsoleDownloadBridge.sanitizeMimeType("text/plain; charset=utf-8"))
        assertTrue(ConsoleDownloadBridge.sanitizeDownloadFileName("x".repeat(200)).length <= 120)
    }
}
