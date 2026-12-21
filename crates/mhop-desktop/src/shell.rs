//! 桌面壳的窗口几何与注入信息。
//!
//! 为什么单独一层：
//! - 前端要「知道自己在桌面壳里」才能画自绘标题栏、按比例锁定尺寸；
//! - 这些是**纯计算 + 一段注入脚本**，与 Tauri 窗口对象无关，因此可以单测。
//!
//! 注入内容只写 `window.__MHOP_DESKTOP_SHELL__`（窗口标签 / 是否快速面板 / 比例），
//! 不写 Token、不写权限，页面拿不到宿主能力以外的东西。

/// 快速面板「舱体」原始比例（600×760）——自绘标题栏沿用这个比例，
/// 保证窗口怎么缩放都不会把竖版面板拉成横条。
pub const PANEL_RATIO: f64 = 600.0 / 760.0;

/// 快速面板最小宽度（逻辑像素）。高度由比例推导。
pub const PANEL_MIN_WIDTH: f64 = 460.0;

/// 是否使用**无边框 + 自绘标题栏**。
///
/// 现在是 `false`：自绘标题栏的每个按钮（最小化 / 关闭 / 拖动）都要走 Tauri IPC，
/// 而 Tauri v2 对远程页面（`http://127.0.0.1:19900`）默认**零权限**——权限没配好时
/// 表现为「点了没反应」。用户实测正是这个现象，而自绘窗口在无边框模式下没有系统
/// 标题栏可退，等于把窗口控制全押在 IPC 上。所以默认改用系统标题栏（系统按钮
/// 100% 可用、拖动/贴边缩放全部由 Windows 处理），需要时把这里改回 `true` 即可，
/// 前端会按注入的 `frameless` 字段决定是否渲染自绘控件（`capabilities/default.json`
/// 已备好所需权限）。
pub const FRAMELESS_WINDOWS: bool = false;

/// 缩放时允许的误差：小于 1.5px 视为「系统取整」，不再回写尺寸，
/// 否则会出现窗口在 1px 之间反复弹跳。
const RATIO_SLACK: f64 = 1.5;

/// 比例锁定后的最小窗口尺寸（宽, 高）。
pub fn panel_min_size() -> (f64, f64) {
    (PANEL_MIN_WIDTH, (PANEL_MIN_WIDTH / PANEL_RATIO).round())
}

/// 创建窗口时给系统标题栏 / 边框预留的逻辑像素（宽, 高）。
///
/// 真正的边框尺寸在窗口建出来后用 `outer_size - inner_size` 实测；这里只是
/// **建窗之前**估算保存尺寸时的保守值。多留 8px 是为了不和任务栏贴死。
pub const PANEL_FRAME_ALLOWANCE: (f64, f64) = (18.0, 48.0);

/// 按显示器工作区（逻辑像素）计算快速面板允许的最大内容尺寸。
///
/// 关键点：**先扣掉标题栏/边框，再按比例缩**。只限制宽度而不限制高度，用户把
/// 右边拖大时高度会一起长到屏幕外，底部导航和缩放手柄都够不到（真实缺陷）。
/// 返回的宽高始终满足 [`PANEL_RATIO`]；工作区小到连最小尺寸都放不下时，
/// 宁可保留最小尺寸（保证内容可用），也不返回负数/零。
pub fn panel_max_size(work_area: (f64, f64), frame: (f64, f64)) -> (f64, f64) {
    let min = panel_min_size();
    let avail_w = (work_area.0 - frame.0).max(0.0);
    let avail_h = (work_area.1 - frame.1).max(0.0);
    let mut width = avail_w.min(avail_h * PANEL_RATIO).floor();
    let mut height = (width / PANEL_RATIO).round();
    if height > avail_h {
        height = avail_h.floor();
        width = (height * PANEL_RATIO).floor();
    }
    if width < min.0 || height < min.1 {
        return min;
    }
    (width, height)
}

/// 把任意尺寸收进 [min, max]，并保持竖版比例。
///
/// 用于两处：开窗时纠正历史保存的过大尺寸；缩放事件写回前兜底。
pub fn fit_panel_size(size: (f64, f64), max: (f64, f64)) -> (f64, f64) {
    let min = panel_min_size();
    if !size.0.is_finite() || !size.1.is_finite() || size.0 <= 0.0 || size.1 <= 0.0 {
        return min;
    }
    // 以宽度为主轴（比例固定），并同时受最大宽/高约束。
    // 先对上限取整，再 clamp；否则 round 后会被小数上限重新压回去。
    let max_width = max.0.min((max.1 * PANEL_RATIO).round()).max(min.0);
    let width = size.0.clamp(min.0, max_width).round();
    let height = (width / PANEL_RATIO).round();
    if height > max.1 && max.1 >= min.1 {
        let constrained = (max.1 * PANEL_RATIO).round().max(min.0);
        return (constrained, (constrained / PANEL_RATIO).round());
    }
    (width, height)
}

/// 按比例推导出「这次缩放应该采用的尺寸」。
///
/// - 输入上一次尺寸与本次尺寸（逻辑像素）；
/// - 谁**相对变化更大**，就以谁为准，另一个按比例跟随（拖右边就变高，拖下边就变宽）；
/// - 已经符合比例（误差 < [`RATIO_SLACK`]）时返回 `None`，避免无意义的 `set_size`
///   风暴 —— 这是把「拖动」和「程序调整」区分开的关键。
pub fn ratio_locked_size(
    prev: (f64, f64),
    next: (f64, f64),
    max: (f64, f64),
) -> Option<(f64, f64)> {
    if !prev.0.is_finite()
        || !prev.1.is_finite()
        || !next.0.is_finite()
        || !next.1.is_finite()
        || prev.0 <= 0.0
        || prev.1 <= 0.0
        || next.0 <= 0.0
        || next.1 <= 0.0
    {
        return None;
    }
    let target_height = |width: f64| (width / PANEL_RATIO).round();
    let target_width = |height: f64| (height * PANEL_RATIO).round();

    // 相对变化量：两个方向都动时（拖角），以相对变化大的一边为准。
    let width_leads = (next.0 - prev.0).abs() * prev.1 >= (next.1 - prev.1).abs() * prev.0;
    let (mut width, mut height) = if width_leads {
        (next.0, target_height(next.0))
    } else {
        (target_width(next.1), next.1)
    };

    let min = panel_min_size();
    if width < min.0 {
        width = min.0;
        height = target_height(width);
    }
    if height < min.1 {
        height = min.1;
        width = target_width(height);
    }
    // 工作区上限：无论用户拖哪条边，都不能把面板拉到屏幕/任务栏之外。
    (width, height) = fit_panel_size((width, height), max);

    if (width - next.0).abs() <= RATIO_SLACK && (height - next.1).abs() <= RATIO_SLACK {
        return None;
    }
    Some((width, height))
}

/// 注入给前端的桌面壳信息。
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ShellInfo<'a> {
    /// 窗口标签（`console` / `console-full`）。
    pub label: &'a str,
    /// 是否快速面板。
    pub quick_panel: bool,
    /// 目标长宽比（非快速面板为 0，表示不锁比例）。
    pub ratio: f64,
    /// 是否无边框（自绘标题栏）。`false` 时前端不渲染任何窗口控件。
    pub frameless: bool,
}

impl<'a> ShellInfo<'a> {
    /// 快速面板（`/gui`）：竖版比例。
    pub fn panel(label: &'a str) -> Self {
        Self {
            label,
            quick_panel: true,
            ratio: PANEL_RATIO,
            frameless: FRAMELESS_WINDOWS,
        }
    }

    /// 完整 WebUI（`/`）：专业控制台，宽屏自由缩放。
    pub fn full(label: &'a str) -> Self {
        Self {
            label,
            quick_panel: false,
            ratio: 0.0,
            frameless: FRAMELESS_WINDOWS,
        }
    }
}

/// 生成注入脚本：`window.__MHOP_DESKTOP_SHELL__ = {...}`。
///
/// 与 Token 注入脚本拼在一起后一次性执行（同一 `initialization_script`），
/// 保证页面脚本之前就绪。字段名与 `ui/src/desktop/shell.ts` 严格一致。
pub fn initialization_script(info: ShellInfo<'_>) -> String {
    let label = serde_json::to_string(info.label).unwrap_or_else(|_| "\"console\"".into());
    format!(
        "try{{window.__MHOP_DESKTOP_SHELL__={{label:{label},quickPanel:{},ratio:{},frameless:{}}};}}catch(e){{}}",
        info.quick_panel, info.ratio, info.frameless
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 足够大的工作区：不干扰比例计算测试。
    const ROOMY: (f64, f64) = (2_000.0, 2_000.0);

    fn assert_ratio(size: (f64, f64)) {
        assert!(
            (size.0 / size.1 - PANEL_RATIO).abs() < 0.01,
            "尺寸 {size:?} 比例不对"
        );
    }

    #[test]
    fn panel_keeps_aspect_when_width_leads() {
        let prev = (600.0, 760.0);
        let next = (660.0, 760.0);
        let fixed = ratio_locked_size(prev, next, ROOMY).expect("宽度变了就必须回写高度");
        assert!((fixed.0 - 660.0).abs() < 0.5);
        assert!((fixed.1 - (660.0 / PANEL_RATIO).round()).abs() < 0.5);
    }

    #[test]
    fn panel_keeps_aspect_when_height_leads() {
        let prev = (600.0, 760.0);
        let next = (600.0, 640.0);
        let fixed = ratio_locked_size(prev, next, ROOMY).expect("高度变了就必须回写宽度");
        assert!((fixed.1 - 640.0).abs() < 0.5);
        assert!((fixed.0 - (640.0 * PANEL_RATIO).round()).abs() < 0.5);
    }

    #[test]
    fn corner_drag_uses_the_dominant_axis() {
        let prev = (600.0, 760.0);
        // 拖右下角：宽度变化 60px(10%)、高度变化 4px(0.5%) ⇒ 以宽度为准。
        let fixed = ratio_locked_size(prev, (660.0, 764.0), ROOMY).expect("对角拖动也要锁定");
        assert!((fixed.0 - 660.0).abs() < 0.5);
    }

    #[test]
    fn already_proportional_size_is_a_no_op() {
        let size = (600.0, 760.0);
        assert_eq!(ratio_locked_size(size, size, ROOMY), None);
        // 系统取整造成的亚像素误差不该触发回写。
        assert_eq!(ratio_locked_size(size, (600.4, 759.7), ROOMY), None);
        // 2px 漂移会纠正一次，**纠正后必须稳定**（否则会进入 resize 循环）。
        let once = ratio_locked_size(size, (602.0, 760.0), ROOMY).expect("2px 漂移应纠正一次");
        assert_eq!(ratio_locked_size(once, once, ROOMY), None, "写回后必须收敛");
    }

    #[test]
    fn minimum_size_is_never_violated() {
        let prev = (600.0, 760.0);
        let fixed = ratio_locked_size(prev, (200.0, 200.0), ROOMY).expect("过小要放大到最小值");
        let min = panel_min_size();
        assert!(fixed.0 >= min.0 - 0.5 && fixed.1 >= min.1 - 0.5);
        assert_ratio(fixed);
    }

    #[test]
    fn garbage_sizes_are_ignored() {
        assert_eq!(ratio_locked_size((0.0, 0.0), (100.0, 100.0), ROOMY), None);
        assert_eq!(
            ratio_locked_size((600.0, 760.0), (f64::NAN, 760.0), ROOMY),
            None
        );
        assert_eq!(
            ratio_locked_size((600.0, 760.0), (600.0, -1.0), ROOMY),
            None
        );
    }

    #[test]
    fn panel_never_exceeds_short_work_area() {
        // 真机：工作区 1437×681（200% 缩放的 2880×1620 屏扣掉任务栏）。
        let max = panel_max_size((1437.0, 681.0), PANEL_FRAME_ALLOWANCE);
        assert!(max.1 <= 681.0 - PANEL_FRAME_ALLOWANCE.1 + 0.5);
        assert!(max.0 <= 1437.0 - PANEL_FRAME_ALLOWANCE.0);
        assert_ratio(max);
        assert!(max.1 >= panel_min_size().1);
    }

    #[test]
    fn saved_oversize_window_is_fitted_back_inside() {
        // 真机保存过 1026×1300：直接开窗会盖住任务栏，且底部缩放手柄够不到。
        let max = panel_max_size((1437.0, 681.0), PANEL_FRAME_ALLOWANCE);
        let fitted = fit_panel_size((1026.0, 1300.0), max);
        assert_eq!(fitted, max);
        assert_ratio(fitted);
    }

    #[test]
    fn a_single_huge_drag_cannot_escape_the_screen() {
        let max = panel_max_size((1437.0, 681.0), PANEL_FRAME_ALLOWANCE);
        let fixed =
            ratio_locked_size((600.0, 760.0), (2000.0, 760.0), max).expect("越界拖动必须被收回");
        assert!(fixed.0 <= max.0 + 0.5 && fixed.1 <= max.1 + 0.5);
        assert_ratio(fixed);
    }

    #[test]
    fn max_size_keeps_the_panel_ratio_on_common_screens() {
        for work in [(1920.0, 1040.0), (1536.0, 824.0), (1437.0, 681.0)] {
            let max = panel_max_size(work, PANEL_FRAME_ALLOWANCE);
            assert!(max.1 <= work.1, "工作区 {work:?} 高度越界: {max:?}");
            assert!(max.0 <= work.0, "工作区 {work:?} 宽度越界: {max:?}");
            assert_ratio(max);
        }
    }

    #[test]
    fn injected_script_exposes_shell_metadata_only() {
        let script = initialization_script(ShellInfo::panel("console"));
        assert!(script.contains("__MHOP_DESKTOP_SHELL__"));
        assert!(script.contains("\"label\":\"console\"") || script.contains("label:\"console\""));
        assert!(script.contains("quickPanel:true"));
        assert!(script.contains("ratio:0.789"));
        // 自绘开关必须一起注入：前端据此决定画不画标题栏控件。
        assert!(script.contains(&format!("frameless:{}", FRAMELESS_WINDOWS)));
        // 不得包含任何凭据字段。
        assert!(!script.contains("token"));
        assert!(!script.to_ascii_lowercase().contains("psk"));

        let full = initialization_script(ShellInfo::full("console-full"));
        assert!(full.contains("quickPanel:false"));
        assert!(full.contains("ratio:0"));
    }
}
