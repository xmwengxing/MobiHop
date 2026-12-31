package com.mobihop.android.vpn

/**
 * Android 物理网络变化后的重连/重探测决策。
 *
 * 只做纯决策，便于单测；实际停止/重启节点与 STUN 探测由 [NodeVpnService] 串行执行。
 */
internal object NetworkChangePolicy {
    /** 合并 Wi-Fi/蜂窝回调抖动，避免切换瞬间连续重建 TUN。 */
    const val EVENT_DEBOUNCE_MS = 1_200L

    /** 仅回调但接口地址未变时，STUN 重探测的最小间隔。 */
    const val STUN_PROBE_MIN_INTERVAL_MS = 3_000L

    fun shouldReconnect(
        tunAttached: Boolean,
        starting: Boolean,
        factsChanged: Boolean,
    ): Boolean = tunAttached && !starting && factsChanged

    fun shouldTriggerStunProbe(
        tunAttached: Boolean,
        elapsedMs: Long,
        minIntervalMs: Long = STUN_PROBE_MIN_INTERVAL_MS,
    ): Boolean = tunAttached && elapsedMs >= minIntervalMs
}
