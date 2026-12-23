//! Phase 3：动态分辨率跟随的纯逻辑（跨平台可测，不依赖 Win32）。

/// 根据当前目标尺寸与源显示器新旧尺寸，计算动态分辨率跟随后的新目标。
///
/// - 旧目标恰好等于旧源（处于跟随状态，按 3840x2160 钳制取偶数）：源尺寸变化时自动跟随；
/// - 用户固定了较低档位：源变大不改用户选择；
/// - 源降到低于当前目标：无论是否跟随，都把目标钳回新源尺寸以避免无意义放大。
pub fn follow_target_on_source_change(
    target: (u32, u32),
    old_source: (u32, u32),
    new_source: (u32, u32),
) -> Option<(u32, u32)> {
    if old_source.0 == 0 || old_source.1 == 0 || new_source.0 < 320 || new_source.1 < 240 {
        return None;
    }
    let cap = |w: u32, h: u32| ((w.clamp(320, 3840)) & !1, (h.clamp(240, 2160)) & !1);
    let old_cap = cap(old_source.0, old_source.1);
    let new_cap = cap(new_source.0, new_source.1);
    if target == old_cap && new_cap != old_cap {
        Some(new_cap)
    } else if target.0 > new_source.0 || target.1 > new_source.1 {
        Some((target.0.min(new_cap.0), target.1.min(new_cap.1)))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn following_target_tracks_source_only_when_previously_following() {
        // 目标等于旧源（1080p）→ 源切到 1440p 时自动跟随并取偶数。
        assert_eq!(
            follow_target_on_source_change((1920, 1080), (1920, 1080), (2560, 1440)),
            Some((2560, 1440))
        );
        // 用户固定 720p 档位，源切 4K 不改变用户选择。
        assert_eq!(
            follow_target_on_source_change((1280, 720), (1920, 1080), (3840, 2160)),
            None
        );
        // 源降到 1280x720，固定 1080p 目标应被钳回源尺寸。
        assert_eq!(
            follow_target_on_source_change((1920, 1080), (2560, 1440), (1280, 720)),
            Some((1280, 720))
        );
        // 无效尺寸直接忽略。
        assert_eq!(
            follow_target_on_source_change((1920, 1080), (1920, 1080), (0, 0)),
            None
        );
    }
}
