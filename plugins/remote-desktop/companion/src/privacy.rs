//! RD11 隐私屏（防窥模式）、被控端防入镜智能让位悬浮条与本地键鼠锁定状态机（平台无关核心）。
//!
//! 设计要点：
//! - 隐私屏与悬浮条在 Windows 上均通过原生 `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` 实现，
//!   零内核驱动、零分辨率闪屏，且被控端物理屏黑屏时 DXGI 采集仍能看到正常桌面；
//! - 智能让位悬浮条（参考 GT 远程）：展示 5 秒后自动贴边收起，当远端鼠标落入悬浮条矩形（+16px 边距）时，
//!   瞬移让位至屏幕对角，绝不遮挡远端点击与滚轮操作；
//! - 任何断线、撤权或停止路径必须无条件销毁隐私屏并解除本地键鼠锁定。

use serde::{Deserialize, Serialize};

/// 防窥隐私屏模式（Phase 2：关闭 / 关闭显示 / 隐私屏保）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivacyScreenMode {
    /// 关闭隐私屏（正常显示）。
    #[default]
    Off,
    /// 关闭显示：全屏纯黑防窥遮罩（`WDA_EXCLUDEFROMCAPTURE`），无任何文字与图案，远端采集不受影响。
    DisplayOff,
    /// 隐私屏保：全屏深色防窥保护屏保（`WDA_EXCLUDEFROMCAPTURE`），展示状态提示与时钟，远端采集不受影响。
    Screensaver,
}

impl PrivacyScreenMode {
    pub fn is_active(self) -> bool {
        self != Self::Off
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::DisplayOff => "display_off",
            Self::Screensaver => "screensaver",
        }
    }

    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "off" | "none" | "false" => Some(Self::Off),
            "display_off" | "black" | "blank" | "curtain" => Some(Self::DisplayOff),
            "screensaver" | "privacy_screensaver" | "saver" => Some(Self::Screensaver),
            _ => None,
        }
    }

    /// 兼容旧版只发 `privacy_screen: bool` 的查看器：若显式提供 `privacy_mode` 则以其为准，
    /// 否则 `privacy_screen = true` 映射为 `DisplayOff`。
    pub fn resolve(privacy_screen: bool, privacy_mode: Option<Self>) -> Self {
        match privacy_mode {
            Some(mode) => mode,
            None if privacy_screen => Self::DisplayOff,
            None => Self::Off,
        }
    }

    pub fn to_u8(self) -> u8 {
        match self {
            Self::Off => 0,
            Self::DisplayOff => 1,
            Self::Screensaver => 2,
        }
    }

    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::DisplayOff,
            2 => Self::Screensaver,
            _ => Self::Off,
        }
    }
}

/// 悬浮条停靠四角位置。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BannerCorner {
    BottomRight,
    BottomLeft,
    TopRight,
    TopLeft,
}

impl BannerCorner {
    /// 让位到屏幕对角，确保瞬间脱离远端鼠标操作区。
    pub fn opposite(self) -> Self {
        match self {
            Self::BottomRight => Self::TopLeft,
            Self::TopLeft => Self::BottomRight,
            Self::BottomLeft => Self::TopRight,
            Self::TopRight => Self::BottomLeft,
        }
    }
}

/// 悬浮条矩形区域（像素）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BannerRect {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
}

/// 被控端智能让位悬浮条状态机。
#[derive(Debug, Clone)]
pub struct SmartYieldBanner {
    pub corner: BannerCorner,
    pub expanded_w: i32,
    pub expanded_h: i32,
    pub collapsed_w: i32,
    pub collapsed_h: i32,
    pub margin: i32,
    pub auto_collapse_ms: u64,
    pub last_activity_ms: u64,
    pub collapsed: bool,
}

impl SmartYieldBanner {
    pub fn new(now_ms: u64) -> Self {
        Self {
            corner: BannerCorner::BottomRight,
            expanded_w: 220,
            expanded_h: 34,
            collapsed_w: 68,
            collapsed_h: 24,
            margin: 16,
            auto_collapse_ms: 5_000,
            last_activity_ms: now_ms,
            collapsed: false,
        }
    }

    /// 计算当前状态下悬浮条在目标屏幕坐标系中的像素矩形。
    pub fn rect(&self, screen_x: i32, screen_y: i32, screen_w: u32, screen_h: u32) -> BannerRect {
        let (w, h) = if self.collapsed {
            (self.collapsed_w, self.collapsed_h)
        } else {
            (self.expanded_w, self.expanded_h)
        };
        let sw = screen_w as i32;
        let sh = screen_h as i32;
        let (x, y) = match self.corner {
            BannerCorner::BottomRight => (screen_x + sw - w - self.margin, screen_y + sh - h - 48),
            BannerCorner::BottomLeft => (screen_x + self.margin, screen_y + sh - h - 48),
            BannerCorner::TopRight => (screen_x + sw - w - self.margin, screen_y + self.margin),
            BannerCorner::TopLeft => (screen_x + self.margin, screen_y + self.margin),
        };
        BannerRect { x, y, w, h }
    }

    /// 5 秒无交互后自动收起为迷你标签，释放屏幕角落区域；状态变化返回 `true`。
    pub fn tick(&mut self, now_ms: u64) -> bool {
        if !self.collapsed && now_ms.saturating_sub(self.last_activity_ms) >= self.auto_collapse_ms
        {
            self.collapsed = true;
            return true;
        }
        false
    }

    /// 远端鼠标移动时检测是否落入悬浮条碰撞盒（含 16px 缓冲）；若命中则让位到对角并返回 `true`。
    pub fn on_remote_cursor(
        &mut self,
        norm_x: f64,
        norm_y: f64,
        screen_w: u32,
        screen_h: u32,
    ) -> bool {
        let px = (norm_x.clamp(0.0, 1.0) * screen_w.max(1) as f64).round() as i32;
        let py = (norm_y.clamp(0.0, 1.0) * screen_h.max(1) as f64).round() as i32;
        let r = self.rect(0, 0, screen_w, screen_h);
        let pad = 16;
        let hit =
            px >= r.x - pad && px <= r.x + r.w + pad && py >= r.y - pad && py <= r.y + r.h + pad;
        if hit {
            self.corner = self.corner.opposite();
            return true;
        }
        false
    }
}

/// 本地键鼠锁定后端抽象（Windows 走 `BlockInput`，测试用内存桩）。
pub trait InputLockBackend: Send {
    fn set_locked(&self, locked: bool) -> Result<(), String>;
}

/// RAII 本地键鼠锁定守护：Drop 或 `unlock()` 时无条件解锁，防止目标机卡死。
pub struct LocalInputLockGuard<B: InputLockBackend> {
    backend: B,
    locked: bool,
}

impl<B: InputLockBackend> LocalInputLockGuard<B> {
    pub fn engage(backend: B) -> Result<Self, String> {
        backend.set_locked(true)?;
        Ok(Self {
            backend,
            locked: true,
        })
    }

    pub fn unlock(&mut self) {
        if self.locked {
            self.locked = false;
            let _ = self.backend.set_locked(false);
        }
    }
}

impl<B: InputLockBackend> Drop for LocalInputLockGuard<B> {
    fn drop(&mut self) {
        self.unlock();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    #[test]
    fn smart_yield_banner_auto_collapses_and_yields_on_cursor_hit() {
        let mut b = SmartYieldBanner::new(1_000);
        assert_eq!(b.corner, BannerCorner::BottomRight);
        assert!(!b.collapsed);

        // 4 秒未到不收起；满 5 秒自动收起
        assert!(!b.tick(5_000));
        assert!(b.tick(6_000));
        assert!(b.collapsed);

        // 远端鼠标落入右下角悬浮条区域 → 瞬移让位至左上角
        assert!(b.on_remote_cursor(0.97, 0.94, 1920, 1080));
        assert_eq!(b.corner, BannerCorner::TopLeft);

        // 远端鼠标在屏幕中央 → 不触发让位
        assert!(!b.on_remote_cursor(0.5, 0.5, 1920, 1080));
        assert_eq!(b.corner, BannerCorner::TopLeft);

        // 远端鼠标落入左上角 → 让位回右下角
        assert!(b.on_remote_cursor(0.02, 0.02, 1920, 1080));
        assert_eq!(b.corner, BannerCorner::BottomRight);
    }

    #[test]
    fn input_lock_guard_always_unlocks_on_drop() {
        struct MockLock(Arc<AtomicBool>);
        impl InputLockBackend for MockLock {
            fn set_locked(&self, locked: bool) -> Result<(), String> {
                self.0.store(locked, Ordering::Release);
                Ok(())
            }
        }
        let state = Arc::new(AtomicBool::new(false));
        {
            let _g = LocalInputLockGuard::engage(MockLock(state.clone())).unwrap();
            assert!(state.load(Ordering::Acquire));
        }
        assert!(!state.load(Ordering::Acquire), "must unlock on drop");
    }

    #[test]
    fn privacy_screen_mode_resolve_and_serde_roundtrip() {
        assert_eq!(
            PrivacyScreenMode::resolve(false, None),
            PrivacyScreenMode::Off
        );
        assert_eq!(
            PrivacyScreenMode::resolve(true, None),
            PrivacyScreenMode::DisplayOff
        );
        assert_eq!(
            PrivacyScreenMode::resolve(false, Some(PrivacyScreenMode::Screensaver)),
            PrivacyScreenMode::Screensaver
        );
        assert_eq!(
            PrivacyScreenMode::resolve(true, Some(PrivacyScreenMode::Off)),
            PrivacyScreenMode::Off
        );
        for mode in [
            PrivacyScreenMode::Off,
            PrivacyScreenMode::DisplayOff,
            PrivacyScreenMode::Screensaver,
        ] {
            let json = serde_json::to_string(&mode).unwrap();
            let back: PrivacyScreenMode = serde_json::from_str(&json).unwrap();
            assert_eq!(back, mode);
            assert_eq!(PrivacyScreenMode::parse_str(mode.as_str()), Some(mode));
            assert_eq!(PrivacyScreenMode::from_u8(mode.to_u8()), mode);
        }
    }
}
