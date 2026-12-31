package com.mobihop.android.vpn

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class NetworkChangePolicyTest {
    @Test
    fun reconnectsOnlyWhenTunIsActiveAndPhysicalFactsChanged() {
        assertTrue(NetworkChangePolicy.shouldReconnect(tunAttached = true, starting = false, factsChanged = true))
        assertFalse(NetworkChangePolicy.shouldReconnect(tunAttached = false, starting = false, factsChanged = true))
        assertFalse(NetworkChangePolicy.shouldReconnect(tunAttached = true, starting = true, factsChanged = true))
        assertFalse(NetworkChangePolicy.shouldReconnect(tunAttached = true, starting = false, factsChanged = false))
    }

    @Test
    fun stunProbeIsThrottledAndRequiresAttachedTun() {
        assertTrue(NetworkChangePolicy.shouldTriggerStunProbe(true, 3_000L, 3_000L))
        assertFalse(NetworkChangePolicy.shouldTriggerStunProbe(true, 2_999L, 3_000L))
        assertFalse(NetworkChangePolicy.shouldTriggerStunProbe(false, 9_999L, 3_000L))
    }
}
