package com.mobihop.android.ui.screens

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class FullConsoleOriginGuardTest {
    @Test
    fun allowsSameLoopbackOriginAndRejectsExternalOrMismatchedPort() {
        val base = "http://127.0.0.1:36905"
        assertTrue(ConsoleLoopbackGuard.isAllowedLoopbackConsoleUrl("http://127.0.0.1:36905/", base))
        assertTrue(ConsoleLoopbackGuard.isAllowedLoopbackConsoleUrl("http://127.0.0.1:36905/#relay", base))
        assertFalse(ConsoleLoopbackGuard.isAllowedLoopbackConsoleUrl("http://127.0.0.1:19900/", base))
        assertFalse(ConsoleLoopbackGuard.isAllowedLoopbackConsoleUrl("https://127.0.0.1:36905/", base))
        assertFalse(ConsoleLoopbackGuard.isAllowedLoopbackConsoleUrl("https://evil.example.com/", base))
        assertFalse(ConsoleLoopbackGuard.isAllowedLoopbackConsoleUrl("file:///etc/passwd", base))
        assertFalse(ConsoleLoopbackGuard.isAllowedLoopbackConsoleUrl("javascript:alert(1)", base))
        // 只允许回环控制面作为基准源，且拒绝携带 userinfo 的伪装同源 URL。
        assertFalse(ConsoleLoopbackGuard.isAllowedLoopbackConsoleUrl("http://192.168.1.2:36905/", "http://192.168.1.2:36905"))
        assertFalse(ConsoleLoopbackGuard.isAllowedLoopbackConsoleUrl("http://user@127.0.0.1:36905/", base))
        assertFalse(ConsoleLoopbackGuard.isAllowedLoopbackConsoleUrl("http://localhost:36905/", base))
    }

    @Test
    fun fileChooserMimeTypesAreNormalized() {
        org.junit.Assert.assertArrayEquals(
            arrayOf("image/*", "application/pdf"),
            normalizeFileChooserMimeTypes(listOf("image/*", ".pdf", "image/*", "application/pdf", ""))
        )
        org.junit.Assert.assertArrayEquals(arrayOf("*/*"), normalizeFileChooserMimeTypes(listOf(".pdf", ".txt")))
        org.junit.Assert.assertArrayEquals(arrayOf("*/*"), normalizeFileChooserMimeTypes(null))
    }

    @Test
    fun jsQuoteEscapesControlCharacters() {
        org.junit.Assert.assertEquals("\"a\\u0001b\\u007f\"", ConsoleLoopbackGuard.jsQuote("a\u0001b\u007f"))
    }

    @Test
    fun bootstrapHtmlInjectsTokenWithoutUrlQuery() {
        val html = ConsoleLoopbackGuard.buildBootstrapHtml("http://127.0.0.1:36905", "tok\"123")
        assertTrue(html.contains("localStorage.setItem('mhop.token'"))
        assertTrue(html.contains("window.location.replace(\"http://127.0.0.1:36905/\")"))
        assertFalse(html.contains("?token="))
    }

    @Test
    fun externalBrowserUrlAllowsHttpsRemoteTunnelAndMeshIpv4Only() {
        assertTrue(ConsoleLoopbackGuard.isAllowedExternalBrowserUrl("https://docs.example.com/guide"))
        assertTrue(ConsoleLoopbackGuard.isAllowedExternalBrowserUrl("http://rh-abc123def456.localhost:36905/"))
        assertTrue(ConsoleLoopbackGuard.isAllowedExternalBrowserUrl("http://10.77.2.1:8080/"))
        assertTrue(ConsoleLoopbackGuard.isAllowedExternalBrowserUrl("http://100.64.0.2:3000/"))
        assertTrue(ConsoleLoopbackGuard.isAllowedExternalBrowserUrl("http://192.168.1.50:9000/"))
        assertFalse(ConsoleLoopbackGuard.isAllowedExternalBrowserUrl("http://127.0.0.1:19900/"))
        assertFalse(ConsoleLoopbackGuard.isAllowedExternalBrowserUrl("http://localhost:19900/"))
        assertFalse(ConsoleLoopbackGuard.isAllowedExternalBrowserUrl("http://evil.example.com/"))
        assertFalse(ConsoleLoopbackGuard.isAllowedExternalBrowserUrl("http://rh-.localhost:36905/"))
        assertFalse(ConsoleLoopbackGuard.isAllowedExternalBrowserUrl("file:///sdcard/test.html"))
        assertFalse(ConsoleLoopbackGuard.isAllowedExternalBrowserUrl("javascript:alert(1)"))
    }
}
