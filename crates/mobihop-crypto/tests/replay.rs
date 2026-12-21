//! 防重放窗口测试：重复拒绝、窗口内乱序接受、窗口外旧包拒绝、边界与重置。

use mobihop_crypto::replay::{ReplayWindow, WINDOW_BITS};

#[test]
fn replay_rejects_duplicate() {
    let mut w = ReplayWindow::new();
    assert!(w.check_and_update(1));
    assert!(!w.check_and_update(1), "同一 counter 第二次必须拒绝");
    assert!(w.check_and_update(2));
    assert!(!w.check_and_update(2));
}

#[test]
fn replay_accepts_reorder_within_2048() {
    let mut w = ReplayWindow::new();
    let top = 3000u64;
    assert!(w.check_and_update(top));
    // 窗口内乱序到达（最高之下 1..=2047）全部接受。
    for c in (top - 2047..top).rev() {
        assert!(w.check_and_update(c), "counter {c} 应在窗口内被接受");
    }
    // 乱序包重复到达则拒绝。
    assert!(!w.check_and_update(1500));
    assert!(!w.check_and_update(2999));
}

#[test]
fn below_window_rejected() {
    let mut w = ReplayWindow::new();
    assert!(w.check_and_update(5000));
    // diff = 5000 - 2953 = 2047 → 窗口内最旧一格，接受。
    assert!(w.check_and_update(2953));
    // diff = 5000 - 2952 = 2048 → 恰好越界，拒绝。
    assert!(!w.check_and_update(2952));
    assert!(!w.check_and_update(0));
}

#[test]
fn window_edge_exact() {
    let mut w = ReplayWindow::new();
    let top = WINDOW_BITS as u64; // 2048
    assert!(w.check_and_update(top));
    assert!(w.check_and_update(1), "diff=2047 应接受");
    assert!(!w.check_and_update(0), "diff=2048 应拒绝");
}

#[test]
fn sequential_accept() {
    let mut w = ReplayWindow::new();
    for c in 0..5000u64 {
        assert!(w.check_and_update(c), "单调递增 counter {c} 应接受");
    }
    assert_eq!(w.highest(), 4999);
    assert!(!w.check_and_update(4999));
}

#[test]
fn large_jump_clears_old_state() {
    let mut w = ReplayWindow::new();
    assert!(w.check_and_update(10));
    assert!(w.check_and_update(5));
    // 跳到远超窗口的位置，旧位图应被清空。
    assert!(w.check_and_update(100_000));
    assert!(!w.check_and_update(10), "旧 counter 已远在窗口外");
    // 新窗口内的乱序仍可接受。
    assert!(w.check_and_update(99_000));
    assert!(!w.check_and_update(99_000));
}

#[test]
fn reset_clears_window() {
    let mut w = ReplayWindow::new();
    assert!(w.check_and_update(42));
    assert!(!w.check_and_update(42));
    w.reset();
    assert_eq!(w.highest(), 0);
    assert!(
        w.check_and_update(42),
        "重置后同一 counter 可再次接受（新 epoch）"
    );
}

#[test]
fn counter_zero_accepted_once() {
    let mut w = ReplayWindow::new();
    assert!(w.check_and_update(0));
    assert!(!w.check_and_update(0));
    assert!(w.check_and_update(1));
}

/// 与参考位模型对拍：原地移位（`shift`）在任意跳跃步长下必须与「朴素位集合」语义一致。
///
/// 参考模型直接维护「已接受 counter 的集合」：接受条件 = counter 比已接受最大值新，
/// 或落在 `[max-2047, max]` 内且未出现过。
#[test]
fn in_place_shift_matches_reference_model() {
    let mut w = ReplayWindow::new();
    let mut accepted: std::collections::BTreeSet<u64> = Default::default();
    let mut top: Option<u64> = None;

    // 确定性 LCG（xorshift64*），不依赖 rand 版本。
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };

    for step in 0..20_000 {
        let c = match step % 4 {
            // 顺序推进（最常见：n=1）
            0 => top.map_or(0, |t| t + 1),
            // 小步跳跃（跨字边界：n ∈ [1, 200]）
            1 => top.map_or(1, |t| t + 1 + next() % 200),
            // 窗口内乱序
            2 => top.map_or(0, |t| t.saturating_sub(next() % 2048)),
            // 大跳跃（含 >= 2048 的清空路径）
            _ => top.map_or(0, |t| t + 1 + next() % 5000),
        };
        let expected = match top {
            None => true,
            Some(t) => {
                if c > t {
                    true
                } else {
                    let diff = t - c;
                    diff < WINDOW_BITS as u64 && !accepted.contains(&c)
                }
            }
        };
        assert_eq!(
            w.check_and_update(c),
            expected,
            "step {step}: counter {c} 的判定与参考模型不一致"
        );
        if c > top.unwrap_or(0) || top.is_none() {
            top = Some(c);
            let floor = c.saturating_sub(WINDOW_BITS as u64 - 1);
            accepted.retain(|&x| x >= floor);
        }
        if expected {
            accepted.insert(c);
        }
        assert_eq!(w.highest(), top.unwrap());
    }
}
