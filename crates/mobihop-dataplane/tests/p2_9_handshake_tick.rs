// ---------------------------------------------------------------------------
// P2.9：握手 tick 决策（纯函数）
// ---------------------------------------------------------------------------

use mobihop_dataplane::session::{initiator_tick, InitiatorTick};
use std::time::Duration;

/// 未到重试节拍 ⇒ Wait；到节拍且仍有额度 ⇒ Retry。
#[test]
fn initiator_tick_waits_before_retry_interval() {
    assert_eq!(
        initiator_tick(Duration::from_millis(100), Duration::from_secs(1), 1),
        InitiatorTick::Wait
    );
    assert_eq!(
        initiator_tick(Duration::from_secs(5), Duration::from_secs(6), 1),
        InitiatorTick::Retry
    );
}

/// **P2.9 核心**：路由缺失时 `attempts` 不增长 ⇒ 不会因抖动耗尽额度而必然超时。
/// 即「等满 60s 绝对上限」之前，只要还有额度就会继续重试。
#[test]
fn initiator_tick_retries_while_attempts_not_exhausted() {
    // 模拟：已过去 40s，期间多次 tick 但每次都没真发出去（attempts 仍为 0/1）。
    assert_eq!(
        initiator_tick(Duration::from_secs(5), Duration::from_secs(40), 0),
        InitiatorTick::Retry,
        "无路由的无效尝试不得让握手提前放弃"
    );
    assert_eq!(
        initiator_tick(Duration::from_secs(5), Duration::from_secs(40), 1),
        InitiatorTick::Retry
    );
}

/// 额度耗尽 ⇒ 等完最后一次应答窗口后放弃。
#[test]
fn initiator_tick_abandons_after_attempts_exhausted() {
    assert_eq!(
        initiator_tick(Duration::from_secs(1), Duration::from_secs(10), 4),
        InitiatorTick::Wait,
        "刚发完第 4 次仍应等应答窗口，不应立刻放弃"
    );
    assert_eq!(
        initiator_tick(Duration::from_secs(5), Duration::from_secs(20), 4),
        InitiatorTick::Abandon
    );
}

/// 绝对上限（60s）⇒ 无论额度如何都放弃（防止 pending 无界停留）。
#[test]
fn initiator_tick_abandons_at_total_timeout() {
    assert_eq!(
        initiator_tick(Duration::from_secs(5), Duration::from_secs(61), 0),
        InitiatorTick::Abandon,
        "路由长期缺失时必须由绝对上限兜底"
    );
}
