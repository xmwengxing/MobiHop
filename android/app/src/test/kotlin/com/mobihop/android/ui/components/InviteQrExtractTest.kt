package com.mobihop.android.ui.components

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class InviteQrExtractTest {
    @Test
    fun extractsValidInviteUriAndRejectsOthers() {
        val sample = "mobihop://join/v1/eyJ2IjoxLCJuZXR3b3JrX25hbWUiOiJtb2JpLW1lc2gifQ"
        assertEquals(sample, extractInviteUri("  $sample  "))
        assertEquals(sample, extractInviteUri("MobiHop 邀请：$sample\n点击加入"))
        assertNull(extractInviteUri("https://example.com/hello"))
        assertNull(extractInviteUri("mobihop://join/v1/"))
    }
}
