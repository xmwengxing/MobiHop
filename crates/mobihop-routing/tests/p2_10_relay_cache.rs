// ---------------------------------------------------------------------------
// P2.10：中继下一跳缓存（路由重算窗口兜底）
// ---------------------------------------------------------------------------

use mobihop_routing::router::{relay_hop_cache_usable, RELAY_HOP_CACHE_TTL};
use std::time::Duration;

/// 缓存有效期内可用（覆盖 gossip 重算的毫秒级窗口）。
#[test]
fn relay_hop_cache_usable_within_ttl() {
    assert!(relay_hop_cache_usable(Duration::from_millis(1)));
    assert!(relay_hop_cache_usable(Duration::from_millis(500)));
    assert!(relay_hop_cache_usable(RELAY_HOP_CACHE_TTL));
}

/// 超过有效期**不得**再用过期下一跳（避免把帧发到早已失效的邻居）。
#[test]
fn relay_hop_cache_expires_after_ttl() {
    assert!(!relay_hop_cache_usable(
        RELAY_HOP_CACHE_TTL + Duration::from_millis(1)
    ));
    assert!(!relay_hop_cache_usable(Duration::from_secs(30)));
}
