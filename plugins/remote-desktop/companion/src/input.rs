//! 平台无关的输入事件模型、坐标映射、按住状态追踪与 `release_all`。
//!
//! 安全不变量（`安全边界说明` §5）：
//! - 断线、停止、权限收回时必须释放所有按下的键盘键与鼠标键，避免目标机卡键。
//! - 鼠标坐标为所选显示器内的归一化 `[0.0, 1.0]`，由 Host 映射到真实虚拟桌面像素。

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MouseButton {
    Left,
    Right,
    Middle,
    Back,
    Forward,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PointerKind {
    Touch,
    Pen,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PointerPhase {
    Down,
    Move,
    Up,
    Cancel,
    /// Wave 4：笔悬停（未接触）移动，`pressure == 0 && buttons == 0`。
    Hover,
    /// Wave 4：笔离开感应范围（未接触 pointerleave）。
    HoverEnd,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum InputEvent {
    /// 归一化到所选显示器的 `[0.0, 1.0]`。
    MouseMove {
        x: f64,
        y: f64,
    },
    /// RD8：相对鼠标位移（像素增量，用于 Pointer Lock / 3D 游戏场景）。
    MouseMoveRel {
        dx: i32,
        dy: i32,
    },
    MouseButton {
        button: MouseButton,
        down: bool,
    },
    /// 滚轮/触控板增量（正值向上/向右，单位：常见浏览器 wheel notch，±120 为一格）。
    MouseWheel {
        dx: i32,
        dy: i32,
    },
    /// Phase 3：高精度平滑滚动增量（CSS 像素，正值向右/向下，匹配浏览器 WheelEvent）。
    /// 宿主累积为整数滚轮单位后分片注入，避免整格跳变。
    WheelSmooth {
        dx: f64,
        dy: f64,
    },
    /// Phase 3：原生触控 / 笔输入（归一化显示器坐标 `[0.0, 1.0]`）。
    Pointer {
        pointer_kind: PointerKind,
        pointer_id: u32,
        phase: PointerPhase,
        x: f64,
        y: f64,
        /// 压力 `[0.0, 1.0]`（鼠标/无压感设备为 0）。
        pressure: f64,
        /// 笔倾角（度，范围约 -90..90；触控为 0）。
        tilt_x: f64,
        tilt_y: f64,
    },
    /// DOM `KeyboardEvent.code`（例如 `"KeyA"`, `"Enter"`, `"ControlLeft"`）。
    Key {
        code: String,
        down: bool,
    },
    /// IME 提交或 Unicode 文本输入（如中文输入法上屏字符，UTF-8，注入端按 UTF-16 `KEYEVENTF_UNICODE` 处理）。
    Text {
        text: String,
    },
}

/// 目标显示器与虚拟桌面的矩形，用于精确的多显示器 + DPI 坐标映射。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DisplayGeometry {
    /// 目标显示器在虚拟桌面中的左上角与宽高（物理像素）。
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
    /// 整个虚拟桌面的原点与宽高（`SM_XVIRTUALSCREEN`..`SM_CYVIRTUALSCREEN`）。
    pub virtual_x: i32,
    pub virtual_y: i32,
    pub virtual_width: u32,
    pub virtual_height: u32,
}

impl DisplayGeometry {
    /// 把虚拟桌面坐标系下的物理像素 `(px, py)` 映射为 Windows `SendInput`
    /// `MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK` 使用的 `[0, 65535]` 坐标。
    ///
    /// `bounds` 必须是**当前桌面真实虚拟屏幕** `(x, y, width, height)`（物理像素，即
    /// `PER_MONITOR_AWARE_V2` 上下文下的 `SM_X/Y/CXVIRTUALSCREEN`）：`SendInput` 内部正是
    /// 按这个矩形归一化。若传入由 DXGI 输出列表自行求并集得到的更大矩形（例如把未参与
    /// 桌面的虚拟/停用显示器算进来），归一化坐标会被整体压缩，远端光标落在目标点左上方。
    pub fn pixel_to_virtual_abs(px: i32, py: i32, bounds: (i32, i32, u32, u32)) -> (i32, i32) {
        let vw = bounds.2.max(1) as f64;
        let vh = bounds.3.max(1) as f64;
        let ax = ((px - bounds.0) as f64 * 65535.0 / (vw - 1.0).max(1.0))
            .round()
            .clamp(0.0, 65535.0) as i32;
        let ay = ((py - bounds.1) as f64 * 65535.0 / (vh - 1.0).max(1.0))
            .round()
            .clamp(0.0, 65535.0) as i32;
        (ax, ay)
    }

    /// 把所选显示器内的归一化 `[0.0, 1.0]` 映射为 `[0, 65535]` 绝对坐标（使用自身
    /// 记录的虚拟桌面边界；运行时注入优先走 `pixel_to_virtual_abs` + 实时虚拟屏幕指标）。
    pub fn normalized_to_virtual_abs(&self, nx: f64, ny: f64) -> (i32, i32) {
        let nx = nx.clamp(0.0, 1.0);
        let ny = ny.clamp(0.0, 1.0);
        let w = self.width.max(1) as f64;
        let h = self.height.max(1) as f64;
        let px = self.x as f64 + nx * (w - 1.0);
        let py = self.y as f64 + ny * (h - 1.0);
        Self::pixel_to_virtual_abs(
            px.round() as i32,
            py.round() as i32,
            (
                self.virtual_x,
                self.virtual_y,
                self.virtual_width,
                self.virtual_height,
            ),
        )
    }

    /// 由一组显示器矩形 `(x, y, width, height)` 求虚拟桌面并集 `(x, y, width, height)`。
    ///
    /// 必须与目标显示器矩形来自**同一坐标系**（Windows 上即 DXGI `DesktopCoordinates`
    /// 物理像素）：旧实现把 DXGI 物理矩形与 `GetSystemMetrics(SM_CXVIRTUALSCREEN)`
    /// 混算，后者在进程未声明 DPI 感知时返回虚拟化逻辑尺寸，两者尺度不一致会让
    /// `MOUSEEVENTF_ABSOLUTE` 坐标成比例错位（缩放比越大偏得越远）。空列表回退单像素。
    pub fn virtual_bounds(displays: &[(i32, i32, u32, u32)]) -> (i32, i32, u32, u32) {
        let mut iter = displays.iter();
        let Some(&(mut min_x, mut min_y, w0, h0)) = iter.next() else {
            return (0, 0, 1, 1);
        };
        let mut max_x = min_x.saturating_add(w0 as i32);
        let mut max_y = min_y.saturating_add(h0 as i32);
        for &(x, y, w, h) in iter {
            min_x = min_x.min(x);
            min_y = min_y.min(y);
            max_x = max_x.max(x.saturating_add(w as i32));
            max_y = max_y.max(y.saturating_add(h as i32));
        }
        (
            min_x,
            min_y,
            (max_x - min_x).max(1) as u32,
            (max_y - min_y).max(1) as u32,
        )
    }

    /// 目标显示器矩形 + 同坐标系虚拟并集 → 本显示器的输入几何（热切换显示器时重建）。
    /// 矩形均为 `(x, y, width, height)`。
    pub fn for_display_in_virtual(
        display: (i32, i32, u32, u32),
        bounds: (i32, i32, u32, u32),
    ) -> Self {
        Self {
            x: display.0,
            y: display.1,
            width: display.2.max(1),
            height: display.3.max(1),
            virtual_x: bounds.0,
            virtual_y: bounds.1,
            virtual_width: bounds.2.max(1),
            virtual_height: bounds.3.max(1),
        }
    }
}

/// 平台输入注入后端（Windows 用 `SendInput`，单测用内存记录器）。
pub trait InputBackend: Send {
    fn apply(&mut self, event: &InputEvent) -> Result<(), String>;
}

/// 带按下状态追踪的输入注入器；任何退出路径调用 `release_all()` 都会合成抬起事件。
pub struct InputTracker<B: InputBackend> {
    backend: B,
    held_keys: BTreeSet<String>,
    held_buttons: BTreeSet<MouseButton>,
    held_pointers: BTreeMap<u32, PointerKind>,
}

impl<B: InputBackend> InputTracker<B> {
    pub fn new(backend: B) -> Self {
        Self {
            backend,
            held_keys: BTreeSet::new(),
            held_buttons: BTreeSet::new(),
            held_pointers: BTreeMap::new(),
        }
    }

    pub fn inject(&mut self, event: &InputEvent) -> Result<(), String> {
        match event {
            InputEvent::Key { code, down: true } => {
                self.held_keys.insert(code.clone());
            }
            InputEvent::Key { code, down: false } => {
                self.held_keys.remove(code);
            }
            InputEvent::MouseButton { button, down: true } => {
                self.held_buttons.insert(*button);
            }
            InputEvent::MouseButton {
                button,
                down: false,
            } => {
                self.held_buttons.remove(button);
            }
            InputEvent::MouseMove { .. }
            | InputEvent::MouseMoveRel { .. }
            | InputEvent::MouseWheel { .. }
            | InputEvent::WheelSmooth { .. }
            | InputEvent::Text { .. } => {}
            InputEvent::Pointer {
                pointer_kind,
                pointer_id,
                phase: PointerPhase::Down,
                ..
            } => {
                self.held_pointers.insert(*pointer_id, *pointer_kind);
            }
            InputEvent::Pointer {
                pointer_id,
                phase: PointerPhase::Up | PointerPhase::Cancel,
                ..
            } => {
                self.held_pointers.remove(pointer_id);
            }
            InputEvent::Pointer { .. } => {}
        }
        self.backend.apply(event)
    }

    /// 释放当前记录的所有按住键与鼠标键；幂等。
    pub fn release_all(&mut self) -> usize {
        let mut released = 0usize;
        let buttons: Vec<MouseButton> =
            std::mem::take(&mut self.held_buttons).into_iter().collect();
        for button in buttons {
            let _ = self.backend.apply(&InputEvent::MouseButton {
                button,
                down: false,
            });
            released += 1;
        }
        let keys: Vec<String> = std::mem::take(&mut self.held_keys).into_iter().collect();
        for code in keys {
            let _ = self.backend.apply(&InputEvent::Key { code, down: false });
            released += 1;
        }
        let pointers: Vec<(u32, PointerKind)> = std::mem::take(&mut self.held_pointers)
            .into_iter()
            .collect();
        for (pointer_id, kind) in pointers {
            let _ = self.backend.apply(&InputEvent::Pointer {
                pointer_kind: kind,
                pointer_id,
                phase: PointerPhase::Cancel,
                x: 0.0,
                y: 0.0,
                pressure: 0.0,
                tilt_x: 0.0,
                tilt_y: 0.0,
            });
            released += 1;
        }
        released
    }

    pub fn held_count(&self) -> usize {
        self.held_keys.len() + self.held_buttons.len() + self.held_pointers.len()
    }

    pub fn backend(&self) -> &B {
        &self.backend
    }
}

/// DOM `KeyboardEvent.code` → Windows 虚拟键码（VK）与是否扩展键。
pub fn dom_code_to_vk(code: &str) -> Option<(u16, bool)> {
    // 字母与数字
    if let Some(ch) = code.strip_prefix("Key") {
        let b = ch.as_bytes();
        if b.len() == 1 && b[0].is_ascii_uppercase() {
            return Some((b[0] as u16, false));
        }
    }
    if let Some(d) = code.strip_prefix("Digit") {
        let b = d.as_bytes();
        if b.len() == 1 && b[0].is_ascii_digit() {
            return Some((b[0] as u16, false));
        }
    }
    if let Some(num) = code.strip_prefix('F') {
        if let Ok(n) = num.parse::<u16>() {
            if (1..=24).contains(&n) {
                return Some((0x70 + n - 1, false));
            }
        }
    }
    let mapped = match code {
        "Backspace" => (0x08, false),
        "Tab" => (0x09, false),
        "Enter" => (0x0D, false),
        "NumpadEnter" => (0x0D, true),
        "Escape" => (0x1B, false),
        "Space" => (0x20, false),
        "PageUp" => (0x21, true),
        "PageDown" => (0x22, true),
        "End" => (0x23, true),
        "Home" => (0x24, true),
        "ArrowLeft" => (0x25, true),
        "ArrowUp" => (0x26, true),
        "ArrowRight" => (0x27, true),
        "ArrowDown" => (0x28, true),
        "PrintScreen" => (0x2C, true),
        "Insert" => (0x2D, true),
        "Delete" => (0x2E, true),
        "ShiftLeft" => (0xA0, false),
        "ShiftRight" => (0xA1, true),
        "ControlLeft" => (0xA2, false),
        "ControlRight" => (0xA3, true),
        "AltLeft" => (0xA4, false),
        "AltRight" => (0xA5, true),
        "MetaLeft" => (0x5B, true),
        "MetaRight" => (0x5C, true),
        "ContextMenu" => (0x5D, true),
        "CapsLock" => (0x14, false),
        "NumLock" => (0x90, true),
        "ScrollLock" => (0x91, false),
        "Semicolon" => (0xBA, false),
        "Equal" => (0xBB, false),
        "Comma" => (0xBC, false),
        "Minus" => (0xBD, false),
        "Period" => (0xBE, false),
        "Slash" => (0xBF, false),
        "Backquote" => (0xC0, false),
        "BracketLeft" => (0xDB, false),
        "Backslash" => (0xDC, false),
        "BracketRight" => (0xDD, false),
        "Quote" => (0xDE, false),
        "Numpad0" => (0x60, false),
        "Numpad1" => (0x61, false),
        "Numpad2" => (0x62, false),
        "Numpad3" => (0x63, false),
        "Numpad4" => (0x64, false),
        "Numpad5" => (0x65, false),
        "Numpad6" => (0x66, false),
        "Numpad7" => (0x67, false),
        "Numpad8" => (0x68, false),
        "Numpad9" => (0x69, false),
        "NumpadMultiply" => (0x6A, false),
        "NumpadAdd" => (0x6B, false),
        "NumpadSubtract" => (0x6D, false),
        "NumpadDecimal" => (0x6E, false),
        "NumpadDivide" => (0x6F, true),
        _ => return None,
    };
    Some(mapped)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct MockBackend {
        events: Vec<InputEvent>,
    }
    impl InputBackend for MockBackend {
        fn apply(&mut self, event: &InputEvent) -> Result<(), String> {
            self.events.push(event.clone());
            Ok(())
        }
    }

    #[test]
    fn release_all_synthesizes_up_for_every_held_key_and_button() {
        let mut tracker = InputTracker::new(MockBackend::default());
        tracker
            .inject(&InputEvent::Key {
                code: "ControlLeft".into(),
                down: true,
            })
            .unwrap();
        tracker
            .inject(&InputEvent::Key {
                code: "KeyC".into(),
                down: true,
            })
            .unwrap();
        tracker
            .inject(&InputEvent::MouseButton {
                button: MouseButton::Left,
                down: true,
            })
            .unwrap();
        assert_eq!(tracker.held_count(), 3);

        let n = tracker.release_all();
        assert_eq!(n, 3);
        assert_eq!(tracker.held_count(), 0);
        // 幂等
        assert_eq!(tracker.release_all(), 0);

        let tail = &tracker.backend().events[3..];
        assert!(tail.contains(&InputEvent::MouseButton {
            button: MouseButton::Left,
            down: false
        }));
        assert!(tail.contains(&InputEvent::Key {
            code: "ControlLeft".into(),
            down: false
        }));
        assert!(tail.contains(&InputEvent::Key {
            code: "KeyC".into(),
            down: false
        }));
    }

    #[test]
    fn normalized_coords_map_accurately_across_dual_monitors() {
        // 主屏 2560x1440@(0,0)，副屏 1920x1080@(2560, 278)，虚拟桌面 4480x1440@(0,0)
        let secondary = DisplayGeometry {
            x: 2560,
            y: 278,
            width: 1920,
            height: 1080,
            virtual_x: 0,
            virtual_y: 0,
            virtual_width: 4480,
            virtual_height: 1440,
        };
        let (x0, y0) = secondary.normalized_to_virtual_abs(0.0, 0.0);
        let (x1, y1) = secondary.normalized_to_virtual_abs(1.0, 1.0);
        assert!(x0 > 37000 && x0 < 38000, "x0={x0}");
        assert_eq!(x1, 65535);
        assert!(y0 > 12000 && y0 < 13000, "y0={y0}");
        assert!(y1 > 61000 && y1 < 62500, "y1={y1}");
    }

    #[test]
    fn virtual_bounds_unions_all_displays_in_same_space() {
        // 主屏 2560x1440@(0,0) + 副屏 1920x1080@(2560,278)：并集与旧 GetSystemMetrics
        // 期望一致应在同一物理坐标系内计算。
        let bounds =
            DisplayGeometry::virtual_bounds(&[(0, 0, 2560, 1440), (2560, 278, 1920, 1080)]);
        assert_eq!(bounds, (0, 0, 4480, 1440));
        // 副屏在主屏左侧时原点为负（虚拟桌面可为负坐标）。
        let left = DisplayGeometry::virtual_bounds(&[(-1920, 0, 1920, 1080), (0, 0, 2560, 1440)]);
        assert_eq!(left, (-1920, 0, 4480, 1440));
        // 空列表不产生 0 尺寸（除法保护）。
        assert_eq!(DisplayGeometry::virtual_bounds(&[]), (0, 0, 1, 1));

        // 用该并集构造目标几何后，归一化端点应精确落在虚拟桌面两端。
        let g = DisplayGeometry::for_display_in_virtual((2560, 278, 1920, 1080), bounds);
        let (ax, ay) = g.normalized_to_virtual_abs(1.0, 1.0);
        assert_eq!(ax, 65535);
        assert!((61790..=61810).contains(&ay), "ay={ay}");
    }

    #[test]
    fn pixel_to_virtual_abs_uses_true_virtual_bounds_not_display_union() {
        // 单屏 1920x1080@(0,0)：真实虚拟屏幕 = 显示器矩形，中心像素应落在 65535 中点附近。
        let (ax, ay) = DisplayGeometry::pixel_to_virtual_abs(960, 540, (0, 0, 1920, 1080));
        assert!((32750..=32800).contains(&ax), "ax={ax}");
        assert!((32750..=32800).contains(&ay), "ay={ay}");
        // 端点精确对应 0 / 65535。
        assert_eq!(
            DisplayGeometry::pixel_to_virtual_abs(0, 0, (0, 0, 1920, 1080)),
            (0, 0)
        );
        assert_eq!(
            DisplayGeometry::pixel_to_virtual_abs(1919, 1079, (0, 0, 1920, 1080)),
            (65535, 65535)
        );
        // 负坐标副屏在左侧：虚拟桌面原点 (-1920,0)，目标像素仍映射到 (0, 0)。
        assert_eq!(
            DisplayGeometry::pixel_to_virtual_abs(-1920, 0, (-1920, 0, 4480, 1440)),
            (0, 0)
        );
        // 虚拟桌面边界偏大（例如误把未启用显示器算进来）时，同一像素的归一化值会被压缩：
        // 这正是「远端响应位置偏左上」的数学来源，调用方必须传真实虚拟屏幕指标。
        let (small_ax, small_ay) =
            DisplayGeometry::pixel_to_virtual_abs(960, 540, (0, 0, 1920, 1080));
        let (big_ax, big_ay) = DisplayGeometry::pixel_to_virtual_abs(960, 540, (0, 0, 3840, 2160));
        assert!(big_ax < small_ax && big_ay < small_ay);
    }

    #[test]
    fn dom_code_maps_common_keys() {
        assert_eq!(dom_code_to_vk("KeyA"), Some((0x41, false)));
        assert_eq!(dom_code_to_vk("Digit0"), Some((0x30, false)));
        assert_eq!(dom_code_to_vk("F12"), Some((0x7B, false)));
        assert_eq!(dom_code_to_vk("ArrowUp"), Some((0x26, true)));
        assert_eq!(dom_code_to_vk("UnknownKey"), None);
    }

    #[test]
    fn text_event_roundtrips_and_never_sticks_held_count() {
        let ev = InputEvent::Text {
            text: "你好，MobiHop！😀".into(),
        };
        let json = serde_json::to_string(&ev).unwrap();
        assert!(json.contains("\"kind\":\"text\""));
        let decoded: InputEvent = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, ev);

        let mut tracker = InputTracker::new(MockBackend::default());
        tracker.inject(&decoded).unwrap();
        assert_eq!(tracker.held_count(), 0);
        assert_eq!(tracker.backend().events, vec![ev]);
    }

    #[test]
    fn relative_mouse_roundtrips_and_never_sticks_held_count() {
        let ev = InputEvent::MouseMoveRel { dx: -24, dy: 15 };
        let json = serde_json::to_string(&ev).unwrap();
        assert!(json.contains("mouse_move_rel"));
        let decoded: InputEvent = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, ev);

        let mut tracker = InputTracker::new(MockBackend::default());
        tracker.inject(&decoded).unwrap();
        assert_eq!(tracker.held_count(), 0);
        assert_eq!(tracker.backend().events, vec![ev]);
    }

    #[test]
    fn smooth_wheel_and_pointer_events_roundtrip_and_release_all() {
        let wheel = InputEvent::WheelSmooth { dx: 0.0, dy: -12.5 };
        let json = serde_json::to_string(&wheel).unwrap();
        assert!(json.contains("wheel_smooth"));
        let back: InputEvent = serde_json::from_str(&json).unwrap();
        assert_eq!(back, wheel);

        let down = InputEvent::Pointer {
            pointer_kind: PointerKind::Pen,
            pointer_id: 7,
            phase: PointerPhase::Down,
            x: 0.25,
            y: 0.75,
            pressure: 0.6,
            tilt_x: 12.0,
            tilt_y: -3.0,
        };
        let json = serde_json::to_string(&down).unwrap();
        assert!(json.contains("\"kind\":\"pointer\""));
        assert!(json.contains("\"pointer_kind\":\"pen\""));
        let decoded: InputEvent = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, down);

        let mut tracker = InputTracker::new(MockBackend::default());
        tracker.inject(&decoded).unwrap();
        assert_eq!(tracker.held_count(), 1);
        let released = tracker.release_all();
        assert_eq!(released, 1);
        assert_eq!(tracker.held_count(), 0);
        assert!(tracker.backend().events.iter().any(|e| matches!(
            e,
            InputEvent::Pointer {
                pointer_id: 7,
                phase: PointerPhase::Cancel,
                ..
            }
        )));
    }
}
