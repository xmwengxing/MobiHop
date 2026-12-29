//! 现代暗色矢量 UI 渲染模块（Direct2D + DirectWrite + Win11 DWM）。
//!
//! 取代旧版 Win32 GDI 经典硬框控件（`DEFAULT_GUI_FONT` / `BS_OWNERDRAW` / 锯齿 `CreateRoundRectRgn` /
//! 2500 行固定坐标 7 页签表单），提供：
//! - Win10/11 原生深色标题栏与圆角阴影（DWM）；
//! - 抗锯齿顶部工具栏 / 全屏 `y=0` 零缝隙悬浮胶囊；
//! - 6 组声明式柔和下拉菜单（含圆润开关、平滑细轨滑块与单选勾选）；
//! - `IDWriteTextLayout::GetMetrics` 实时测宽的零截断自适应 HUD（紧凑 / 详细两档）。

use windows::core::{w, PCWSTR};
use windows::Win32::Foundation::{HWND, RECT};
use windows::Win32::Graphics::Direct2D::Common::{
    D2D1_ALPHA_MODE_PREMULTIPLIED, D2D1_COLOR_F, D2D1_PIXEL_FORMAT, D2D_RECT_F, D2D_SIZE_U,
};
use windows_numerics::Vector2;

#[inline]
const fn pt2(x: f32, y: f32) -> Vector2 {
    Vector2 { x, y }
}
use windows::Win32::Graphics::Direct2D::{
    D2D1CreateFactory, ID2D1Factory, ID2D1HwndRenderTarget, ID2D1SolidColorBrush,
    D2D1_ANTIALIAS_MODE_PER_PRIMITIVE, D2D1_ELLIPSE, D2D1_FACTORY_TYPE_SINGLE_THREADED,
    D2D1_HWND_RENDER_TARGET_PROPERTIES, D2D1_PRESENT_OPTIONS_NONE, D2D1_RENDER_TARGET_PROPERTIES,
    D2D1_RENDER_TARGET_TYPE_DEFAULT, D2D1_ROUNDED_RECT, D2D1_TEXT_ANTIALIAS_MODE_CLEARTYPE,
};
use windows::Win32::Graphics::DirectWrite::{
    DWriteCreateFactory, IDWriteFactory, IDWriteTextFormat, DWRITE_FACTORY_TYPE_SHARED,
    DWRITE_FONT_STRETCH_NORMAL, DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_WEIGHT_MEDIUM,
    DWRITE_FONT_WEIGHT_REGULAR, DWRITE_FONT_WEIGHT_SEMI_BOLD, DWRITE_MEASURING_MODE_NATURAL,
    DWRITE_PARAGRAPH_ALIGNMENT_CENTER, DWRITE_TEXT_ALIGNMENT_CENTER, DWRITE_TEXT_ALIGNMENT_LEADING,
    DWRITE_TEXT_ALIGNMENT_TRAILING, DWRITE_TEXT_METRICS, DWRITE_WORD_WRAPPING_NO_WRAP,
    DWRITE_WORD_WRAPPING_WRAP,
};
use windows::Win32::Graphics::Dwm::{
    DwmSetWindowAttribute, DWMWA_BORDER_COLOR, DWMWA_CAPTION_COLOR, DWMWA_USE_IMMERSIVE_DARK_MODE,
    DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_ROUND,
};
use windows::Win32::Graphics::Dxgi::Common::DXGI_FORMAT_B8G8R8A8_UNORM;

/// 顶部工具栏逻辑高度（DIP）。
pub const TOOLBAR_HEIGHT_DIP: f32 = 40.0;
/// 下拉菜单默认逻辑宽度（DIP）。
pub const MENU_WIDTH_DIP: f32 = 264.0;
/// 下拉菜单内边距（DIP）。
pub const MENU_PAD_DIP: f32 = 8.0;

#[inline]
pub const fn rgba(r: u8, g: u8, b: u8, a: f32) -> D2D1_COLOR_F {
    D2D1_COLOR_F {
        r: r as f32 / 255.0,
        g: g as f32 / 255.0,
        b: b as f32 / 255.0,
        a,
    }
}

/// Design Tokens（与 `viewer.html` 和 MobiHop 暗色主题统一）。
pub mod palette {
    use super::{rgba, D2D1_COLOR_F};

    pub const BG_BAR: D2D1_COLOR_F = rgba(13, 21, 38, 1.0);
    pub const BG_BAR_FS: D2D1_COLOR_F = rgba(15, 23, 42, 0.96);
    pub const BG_MENU: D2D1_COLOR_F = rgba(15, 23, 42, 0.98);
    pub const BG_HUD: D2D1_COLOR_F = rgba(9, 13, 22, 0.92);
    pub const BORDER_SUBTLE: D2D1_COLOR_F = rgba(148, 163, 184, 0.16);
    pub const BORDER_HUD: D2D1_COLOR_F = rgba(56, 189, 248, 0.24);
    pub const HOVER_FILL: D2D1_COLOR_F = rgba(148, 163, 184, 0.13);
    pub const ACTIVE_FILL: D2D1_COLOR_F = rgba(56, 189, 248, 0.17);
    pub const DANGER_HOVER: D2D1_COLOR_F = rgba(244, 63, 94, 0.16);
    pub const TEXT_PRIMARY: D2D1_COLOR_F = rgba(226, 232, 240, 1.0);
    pub const TEXT_SECONDARY: D2D1_COLOR_F = rgba(148, 163, 184, 1.0);
    pub const TEXT_MUTED: D2D1_COLOR_F = rgba(100, 116, 139, 1.0);
    pub const TEXT_ACCENT: D2D1_COLOR_F = rgba(56, 189, 248, 1.0);
    pub const TEXT_DANGER: D2D1_COLOR_F = rgba(251, 113, 133, 1.0);
    pub const DOT_OK: D2D1_COLOR_F = rgba(52, 211, 153, 1.0);
    pub const DOT_WARN: D2D1_COLOR_F = rgba(251, 191, 36, 1.0);
    pub const TRACK_OFF: D2D1_COLOR_F = rgba(51, 65, 85, 1.0);
    pub const TRACK_ON: D2D1_COLOR_F = rgba(56, 189, 248, 1.0);
    pub const THUMB_WHITE: D2D1_COLOR_F = rgba(248, 250, 252, 1.0);
}

/// 为主窗口应用 Win10/11 原生深色标题栏与圆角阴影（旧系统自动忽略不支持的属性）。
///
/// # Safety
/// 调用方必须传入当前线程有效且尚未销毁的顶层 `HWND`。
pub unsafe fn apply_dark_dwm_main_window(hwnd: HWND) {
    let dark: i32 = 1;
    let _ = DwmSetWindowAttribute(
        hwnd,
        DWMWA_USE_IMMERSIVE_DARK_MODE,
        (&dark as *const i32).cast(),
        std::mem::size_of::<i32>() as u32,
    );
    // Win11 深色标题栏背景 #0A101E（COLORREF 为 BGR：0x001E100A）
    let caption_bgr: u32 = 0x001E_100A;
    let _ = DwmSetWindowAttribute(
        hwnd,
        DWMWA_CAPTION_COLOR,
        (&caption_bgr as *const u32).cast(),
        std::mem::size_of::<u32>() as u32,
    );
    let corner: u32 = DWMWCP_ROUND.0 as u32;
    let _ = DwmSetWindowAttribute(
        hwnd,
        DWMWA_WINDOW_CORNER_PREFERENCE,
        (&corner as *const u32).cast(),
        std::mem::size_of::<u32>() as u32,
    );
}

/// 为弹出窗口（下拉菜单 / 全屏胶囊 / HUD）应用 Win11 原生抗锯齿圆角与柔和深色描边。
///
/// # Safety
/// 调用方必须传入当前线程有效且尚未销毁的弹出窗 `HWND`。
pub unsafe fn apply_popup_dwm_chrome(hwnd: HWND) {
    let dark: i32 = 1;
    let _ = DwmSetWindowAttribute(
        hwnd,
        DWMWA_USE_IMMERSIVE_DARK_MODE,
        (&dark as *const i32).cast(),
        std::mem::size_of::<i32>() as u32,
    );
    let corner: u32 = DWMWCP_ROUND.0 as u32;
    let _ = DwmSetWindowAttribute(
        hwnd,
        DWMWA_WINDOW_CORNER_PREFERENCE,
        (&corner as *const u32).cast(),
        std::mem::size_of::<u32>() as u32,
    );
    let border_bgr: u32 = 0x003B_291E; // #1E293B
    let _ = DwmSetWindowAttribute(
        hwnd,
        DWMWA_BORDER_COLOR,
        (&border_bgr as *const u32).cast(),
        std::mem::size_of::<u32>() as u32,
    );
}

/// 6 组柔和下拉菜单入口。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MenuGroup {
    Display,
    Quality,
    Actions,
    Audio,
    Tools,
    More,
}

/// 工具栏按钮动作标识。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolbarAction {
    Menu(MenuGroup),
    ToggleFullscreen,
    Disconnect,
}

#[derive(Debug, Clone)]
pub struct ToolbarButton {
    pub action: ToolbarAction,
    pub label: &'static str,
    pub left: f32,
    pub top: f32,
    pub right: f32,
    pub bottom: f32,
    pub danger: bool,
}

impl ToolbarButton {
    pub fn contains(&self, x_dip: f32, y_dip: f32) -> bool {
        x_dip >= self.left && x_dip <= self.right && y_dip >= self.top && y_dip <= self.bottom
    }
}

/// 纯函数布局：计算顶部工具栏所有按钮的 DIP 矩形（渲染与点击命中唯一真源）。
pub fn layout_toolbar_buttons(
    width_dip: f32,
    height_dip: f32,
    fullscreen: bool,
) -> Vec<ToolbarButton> {
    let specs: &[(ToolbarAction, &'static str, f32, bool)] = &[
        (
            ToolbarAction::Menu(MenuGroup::Display),
            "显示 ▾",
            64.0,
            false,
        ),
        (
            ToolbarAction::Menu(MenuGroup::Quality),
            "画质 ▾",
            64.0,
            false,
        ),
        (
            ToolbarAction::Menu(MenuGroup::Actions),
            "操作 ▾",
            64.0,
            false,
        ),
        (ToolbarAction::Menu(MenuGroup::Audio), "声音 ▾", 64.0, false),
        (ToolbarAction::Menu(MenuGroup::Tools), "工具 ▾", 64.0, false),
        (ToolbarAction::Menu(MenuGroup::More), "更多 ▾", 64.0, false),
        (
            ToolbarAction::ToggleFullscreen,
            if fullscreen { "退出全屏" } else { "全屏" },
            if fullscreen { 72.0 } else { 52.0 },
            false,
        ),
        (ToolbarAction::Disconnect, "断开", 52.0, true),
    ];
    let gap = 4.0f32;
    let total_w: f32 =
        specs.iter().map(|s| s.2).sum::<f32>() + gap * (specs.len().saturating_sub(1) as f32);
    let pad_r = 10.0f32;
    let mut x = (width_dip - total_w - pad_r).max(10.0);
    let btn_h = (height_dip - 12.0).max(22.0);
    let top = (height_dip - btn_h) * 0.5;
    let bottom = top + btn_h;
    let mut out = Vec::with_capacity(specs.len());
    for &(action, label, w, danger) in specs {
        out.push(ToolbarButton {
            action,
            label,
            left: x,
            top,
            right: x + w,
            bottom,
            danger,
        });
        x += w + gap;
    }
    out
}

/// 下拉菜单声明式条目。
#[derive(Debug, Clone)]
pub enum MenuItem {
    Section(String),
    Separator,
    Info(String),
    Action {
        cmd_id: u32,
        label: String,
        hint: String,
        checked: bool,
        danger: bool,
        disabled: bool,
    },
    Toggle {
        cmd_id: u32,
        label: String,
        hint: String,
        on: bool,
        disabled: bool,
    },
    Slider {
        cmd_id: u32,
        label: String,
        value: i32,
        min: i32,
        max: i32,
        unit: String,
    },
}

#[derive(Debug, Clone)]
pub struct LaidOutMenuItem {
    pub index: usize,
    pub top: f32,
    pub bottom: f32,
}

impl MenuItem {
    pub fn height_dip(&self) -> f32 {
        match self {
            MenuItem::Section(_) => 24.0,
            MenuItem::Separator => 9.0,
            MenuItem::Info(_) => 24.0,
            MenuItem::Action { .. } => 32.0,
            MenuItem::Toggle { .. } => 34.0,
            MenuItem::Slider { .. } => 48.0,
        }
    }

    pub fn is_interactive(&self) -> bool {
        match self {
            MenuItem::Action { disabled, .. } | MenuItem::Toggle { disabled, .. } => !disabled,
            MenuItem::Slider { .. } => true,
            MenuItem::Section(_) | MenuItem::Separator | MenuItem::Info(_) => false,
        }
    }
}

/// 纯函数布局：计算下拉菜单总高度与每项垂直区间（DIP）。
pub fn layout_menu_items(items: &[MenuItem]) -> (f32, Vec<LaidOutMenuItem>) {
    let mut y = MENU_PAD_DIP;
    let mut rows = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        let h = item.height_dip();
        rows.push(LaidOutMenuItem {
            index,
            top: y,
            bottom: y + h,
        });
        y += h;
    }
    (y + MENU_PAD_DIP, rows)
}

/// 根据滑块点击/拖动 X 坐标（DIP）计算新的整数值。
pub fn slider_value_from_x(x_dip: f32, menu_w_dip: f32, min: i32, max: i32) -> i32 {
    let left = MENU_PAD_DIP + 12.0;
    let right = (menu_w_dip - MENU_PAD_DIP - 12.0).max(left + 10.0);
    let t = ((x_dip - left) / (right - left)).clamp(0.0, 1.0);
    let span = (max - min) as f32;
    (min as f32 + t * span).round() as i32
}

/// 单个 HWND 绑定的 Direct2D 渲染目标。
pub struct D2dSurface {
    target: Option<ID2D1HwndRenderTarget>,
    size: (u32, u32),
    dpi: f32,
}

impl Default for D2dSurface {
    fn default() -> Self {
        Self::new()
    }
}

impl D2dSurface {
    pub fn new() -> Self {
        Self {
            target: None,
            size: (0, 0),
            dpi: 0.0,
        }
    }

    pub fn reset(&mut self) {
        self.target = None;
        self.size = (0, 0);
        self.dpi = 0.0;
    }

    fn ensure_target(
        &mut self,
        factory: &ID2D1Factory,
        hwnd: HWND,
        w_px: u32,
        h_px: u32,
        dpi: f32,
    ) -> Option<&ID2D1HwndRenderTarget> {
        let w = w_px.max(1);
        let h = h_px.max(1);
        if self.target.is_none() {
            let rt_props = D2D1_RENDER_TARGET_PROPERTIES {
                r#type: D2D1_RENDER_TARGET_TYPE_DEFAULT,
                pixelFormat: D2D1_PIXEL_FORMAT {
                    format: DXGI_FORMAT_B8G8R8A8_UNORM,
                    alphaMode: D2D1_ALPHA_MODE_PREMULTIPLIED,
                },
                dpiX: dpi,
                dpiY: dpi,
                ..Default::default()
            };
            let hwnd_props = D2D1_HWND_RENDER_TARGET_PROPERTIES {
                hwnd,
                pixelSize: D2D_SIZE_U {
                    width: w,
                    height: h,
                },
                presentOptions: D2D1_PRESENT_OPTIONS_NONE,
            };
            let rt = unsafe { factory.CreateHwndRenderTarget(&rt_props, &hwnd_props) }.ok()?;
            unsafe {
                rt.SetAntialiasMode(D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);
                rt.SetTextAntialiasMode(D2D1_TEXT_ANTIALIAS_MODE_CLEARTYPE);
            }
            self.target = Some(rt);
            self.size = (w, h);
            self.dpi = dpi;
        } else if self.size != (w, h) || (self.dpi - dpi).abs() > 0.01 {
            if let Some(rt) = &self.target {
                if self.size != (w, h) {
                    let _ = unsafe {
                        rt.Resize(&D2D_SIZE_U {
                            width: w,
                            height: h,
                        })
                    };
                }
                unsafe {
                    rt.SetDpi(dpi, dpi);
                }
                self.size = (w, h);
                self.dpi = dpi;
            }
        }
        self.target.as_ref()
    }
}

/// 共享 Direct2D + DirectWrite 工厂与字体集合（UI 线程单例）。
pub struct D2dUiEngine {
    factory: ID2D1Factory,
    dwrite: IDWriteFactory,
    font_ui: IDWriteTextFormat,
    font_ui_center: IDWriteTextFormat,
    font_section: IDWriteTextFormat,
    font_hint_right: IDWriteTextFormat,
    font_mono: IDWriteTextFormat,
}

impl D2dUiEngine {
    pub fn new() -> Result<Self, String> {
        let factory: ID2D1Factory =
            unsafe { D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, None) }
                .map_err(|e| format!("D2D1CreateFactory: {e}"))?;
        let dwrite: IDWriteFactory = unsafe { DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED) }
            .map_err(|e| format!("DWriteCreateFactory: {e}"))?;

        let make_fmt =
            |family: PCWSTR, weight, size: f32, align, wrap| -> Result<IDWriteTextFormat, String> {
                let fmt = unsafe {
                    dwrite.CreateTextFormat(
                        family,
                        None,
                        weight,
                        DWRITE_FONT_STYLE_NORMAL,
                        DWRITE_FONT_STRETCH_NORMAL,
                        size,
                        w!("zh-CN"),
                    )
                }
                .map_err(|e| format!("CreateTextFormat: {e}"))?;
                unsafe {
                    let _ = fmt.SetTextAlignment(align);
                    let _ = fmt.SetParagraphAlignment(DWRITE_PARAGRAPH_ALIGNMENT_CENTER);
                    let _ = fmt.SetWordWrapping(wrap);
                }
                Ok(fmt)
            };

        let font_ui = make_fmt(
            w!("Microsoft YaHei UI"),
            DWRITE_FONT_WEIGHT_REGULAR,
            12.5,
            DWRITE_TEXT_ALIGNMENT_LEADING,
            DWRITE_WORD_WRAPPING_NO_WRAP,
        )?;
        let font_ui_center = make_fmt(
            w!("Microsoft YaHei UI"),
            DWRITE_FONT_WEIGHT_MEDIUM,
            12.5,
            DWRITE_TEXT_ALIGNMENT_CENTER,
            DWRITE_WORD_WRAPPING_NO_WRAP,
        )?;
        let font_section = make_fmt(
            w!("Microsoft YaHei UI"),
            DWRITE_FONT_WEIGHT_SEMI_BOLD,
            11.0,
            DWRITE_TEXT_ALIGNMENT_LEADING,
            DWRITE_WORD_WRAPPING_NO_WRAP,
        )?;
        let font_hint_right = make_fmt(
            w!("Cascadia Mono"),
            DWRITE_FONT_WEIGHT_REGULAR,
            11.0,
            DWRITE_TEXT_ALIGNMENT_TRAILING,
            DWRITE_WORD_WRAPPING_NO_WRAP,
        )?;
        let font_mono = make_fmt(
            w!("Cascadia Mono"),
            DWRITE_FONT_WEIGHT_REGULAR,
            11.5,
            DWRITE_TEXT_ALIGNMENT_LEADING,
            DWRITE_WORD_WRAPPING_WRAP,
        )?;

        Ok(Self {
            factory,
            dwrite,
            font_ui,
            font_ui_center,
            font_section,
            font_hint_right,
            font_mono,
        })
    }

    /// 用 DirectWrite 精确测量 HUD 文本所需逻辑宽高（彻底消除截断与单向缩水 Bug）。
    pub fn measure_hud_dip(&self, text: &str, max_width_dip: f32) -> (f32, f32) {
        let wide: Vec<u16> = text.encode_utf16().collect();
        let max_w = max_width_dip.max(160.0);
        let Ok(layout) = (unsafe {
            self.dwrite
                .CreateTextLayout(&wide, &self.font_mono, max_w, 200.0)
        }) else {
            return (max_w.min(460.0), 30.0);
        };
        let mut metrics = DWRITE_TEXT_METRICS::default();
        if unsafe { layout.GetMetrics(&mut metrics) }.is_ok() {
            let w = (metrics.widthIncludingTrailingWhitespace.ceil() + 28.0).clamp(180.0, max_w);
            let h = (metrics.height.ceil() + 14.0).clamp(28.0, 96.0);
            (w, h)
        } else {
            (max_w.min(460.0), 30.0)
        }
    }

    /// 绘制顶部工具栏（窗口态停靠暗色栏 / 全屏态 y=0 悬浮胶囊）。
    #[allow(clippy::too_many_arguments)]
    pub fn paint_toolbar(
        &self,
        surface: &mut D2dSurface,
        hwnd: HWND,
        rc: RECT,
        dpi: f32,
        fullscreen: bool,
        controlling: bool,
        status_text: &str,
        buttons: &[ToolbarButton],
        hovered: Option<ToolbarAction>,
        open_menu: Option<MenuGroup>,
    ) {
        let w_px = (rc.right - rc.left).max(1) as u32;
        let h_px = (rc.bottom - rc.top).max(1) as u32;
        let scale = (dpi / 96.0).max(1.0);
        let w_dip = w_px as f32 / scale;
        let h_dip = h_px as f32 / scale;
        let Some(rt) = surface.ensure_target(&self.factory, hwnd, w_px, h_px, dpi) else {
            return;
        };

        unsafe {
            rt.BeginDraw();
            rt.Clear(Some(if fullscreen {
                &palette::BG_BAR_FS
            } else {
                &palette::BG_BAR
            }));

            let brush = |c: D2D1_COLOR_F| -> Option<ID2D1SolidColorBrush> {
                rt.CreateSolidColorBrush(&c, None).ok()
            };

            // 底部 1px 柔和分割线
            if let Some(b_line) = brush(palette::BORDER_SUBTLE) {
                rt.DrawLine(
                    pt2(0.0, h_dip - 0.5),
                    pt2(w_dip, h_dip - 0.5),
                    &b_line,
                    1.0,
                    None,
                );
            }

            // 左侧状态圆点 + 实时状态文本（若按钮区足够宽则绘制）
            let buttons_left = buttons.first().map(|b| b.left).unwrap_or(w_dip);
            if buttons_left > 96.0 {
                let dot_color = if controlling {
                    palette::DOT_OK
                } else {
                    palette::DOT_WARN
                };
                if let Some(b_dot) = brush(dot_color) {
                    rt.FillEllipse(
                        &D2D1_ELLIPSE {
                            point: pt2(16.0, h_dip * 0.5),
                            radiusX: 4.0,
                            radiusY: 4.0,
                        },
                        &b_dot,
                    );
                }
                if let Some(b_txt) = brush(palette::TEXT_SECONDARY) {
                    let wide: Vec<u16> = status_text.encode_utf16().collect();
                    let rect = D2D_RECT_F {
                        left: 28.0,
                        top: 0.0,
                        right: (buttons_left - 10.0).max(28.0),
                        bottom: h_dip,
                    };
                    rt.DrawText(
                        &wide,
                        &self.font_ui,
                        &rect,
                        &b_txt,
                        windows::Win32::Graphics::Direct2D::D2D1_DRAW_TEXT_OPTIONS_CLIP,
                        DWRITE_MEASURING_MODE_NATURAL,
                    );
                }
            }

            // 右侧柔和圆角按钮
            for btn in buttons {
                let is_open = matches!(
                    (btn.action, open_menu),
                    (ToolbarAction::Menu(g1), Some(g2)) if g1 == g2
                );
                let is_hover = hovered == Some(btn.action);
                if is_open || is_hover {
                    let fill = if btn.danger {
                        palette::DANGER_HOVER
                    } else if is_open {
                        palette::ACTIVE_FILL
                    } else {
                        palette::HOVER_FILL
                    };
                    if let Some(b_bg) = brush(fill) {
                        rt.FillRoundedRectangle(
                            &D2D1_ROUNDED_RECT {
                                rect: D2D_RECT_F {
                                    left: btn.left,
                                    top: btn.top,
                                    right: btn.right,
                                    bottom: btn.bottom,
                                },
                                radiusX: 7.0,
                                radiusY: 7.0,
                            },
                            &b_bg,
                        );
                    }
                }
                let text_col = if btn.danger {
                    palette::TEXT_DANGER
                } else if is_open {
                    palette::TEXT_ACCENT
                } else {
                    palette::TEXT_PRIMARY
                };
                if let Some(b_txt) = brush(text_col) {
                    let wide: Vec<u16> = btn.label.encode_utf16().collect();
                    rt.DrawText(
                        &wide,
                        &self.font_ui_center,
                        &D2D_RECT_F {
                            left: btn.left,
                            top: btn.top,
                            right: btn.right,
                            bottom: btn.bottom,
                        },
                        &b_txt,
                        windows::Win32::Graphics::Direct2D::D2D1_DRAW_TEXT_OPTIONS_NONE,
                        DWRITE_MEASURING_MODE_NATURAL,
                    );
                }
            }

            if rt.EndDraw(None, None).is_err() {
                surface.reset();
            }
        }
    }

    /// 绘制柔和下拉菜单（含分组标题、圆润悬停底、单选蓝点、现代 Toggle 开关与平滑滑块）。
    #[allow(clippy::too_many_arguments)]
    pub fn paint_menu(
        &self,
        surface: &mut D2dSurface,
        hwnd: HWND,
        rc: RECT,
        dpi: f32,
        items: &[MenuItem],
        rows: &[LaidOutMenuItem],
        hovered_index: Option<usize>,
    ) {
        let w_px = (rc.right - rc.left).max(1) as u32;
        let h_px = (rc.bottom - rc.top).max(1) as u32;
        let scale = (dpi / 96.0).max(1.0);
        let w_dip = w_px as f32 / scale;
        let h_dip = h_px as f32 / scale;
        let Some(rt) = surface.ensure_target(&self.factory, hwnd, w_px, h_px, dpi) else {
            return;
        };

        unsafe {
            rt.BeginDraw();
            rt.Clear(Some(&palette::BG_MENU));
            let brush = |c: D2D1_COLOR_F| -> Option<ID2D1SolidColorBrush> {
                rt.CreateSolidColorBrush(&c, None).ok()
            };

            // 极淡内描边
            if let Some(b_border) = brush(palette::BORDER_SUBTLE) {
                rt.DrawRoundedRectangle(
                    &D2D1_ROUNDED_RECT {
                        rect: D2D_RECT_F {
                            left: 0.5,
                            top: 0.5,
                            right: w_dip - 0.5,
                            bottom: h_dip - 0.5,
                        },
                        radiusX: 10.0,
                        radiusY: 10.0,
                    },
                    &b_border,
                    1.0,
                    None,
                );
            }

            for row in rows {
                let Some(item) = items.get(row.index) else {
                    continue;
                };
                let is_hover = hovered_index == Some(row.index) && item.is_interactive();
                let item_rect = D2D_RECT_F {
                    left: MENU_PAD_DIP,
                    top: row.top + 1.0,
                    right: w_dip - MENU_PAD_DIP,
                    bottom: row.bottom - 1.0,
                };
                match item {
                    MenuItem::Section(title) => {
                        if let Some(b) = brush(palette::TEXT_MUTED) {
                            let wide: Vec<u16> = title.encode_utf16().collect();
                            rt.DrawText(
                                &wide,
                                &self.font_section,
                                &D2D_RECT_F {
                                    left: MENU_PAD_DIP + 10.0,
                                    top: row.top,
                                    right: w_dip - MENU_PAD_DIP - 8.0,
                                    bottom: row.bottom,
                                },
                                &b,
                                windows::Win32::Graphics::Direct2D::D2D1_DRAW_TEXT_OPTIONS_CLIP,
                                DWRITE_MEASURING_MODE_NATURAL,
                            );
                        }
                    }
                    MenuItem::Separator => {
                        if let Some(b) = brush(palette::BORDER_SUBTLE) {
                            let y = (row.top + row.bottom) * 0.5;
                            rt.DrawLine(
                                pt2(MENU_PAD_DIP + 8.0, y),
                                pt2(w_dip - MENU_PAD_DIP - 8.0, y),
                                &b,
                                1.0,
                                None,
                            );
                        }
                    }
                    MenuItem::Info(text) => {
                        if let Some(b) = brush(palette::TEXT_SECONDARY) {
                            let wide: Vec<u16> = text.encode_utf16().collect();
                            rt.DrawText(
                                &wide,
                                &self.font_section,
                                &D2D_RECT_F {
                                    left: MENU_PAD_DIP + 10.0,
                                    top: row.top,
                                    right: w_dip - MENU_PAD_DIP - 10.0,
                                    bottom: row.bottom,
                                },
                                &b,
                                windows::Win32::Graphics::Direct2D::D2D1_DRAW_TEXT_OPTIONS_CLIP,
                                DWRITE_MEASURING_MODE_NATURAL,
                            );
                        }
                    }
                    MenuItem::Action {
                        label,
                        hint,
                        checked,
                        danger,
                        disabled,
                        ..
                    } => {
                        if is_hover || *checked {
                            let fill = if *danger && is_hover {
                                palette::DANGER_HOVER
                            } else if *checked {
                                palette::ACTIVE_FILL
                            } else {
                                palette::HOVER_FILL
                            };
                            if let Some(b) = brush(fill) {
                                rt.FillRoundedRectangle(
                                    &D2D1_ROUNDED_RECT {
                                        rect: item_rect,
                                        radiusX: 7.0,
                                        radiusY: 7.0,
                                    },
                                    &b,
                                );
                            }
                        }
                        if *checked {
                            if let Some(b) = brush(palette::TEXT_ACCENT) {
                                rt.FillEllipse(
                                    &D2D1_ELLIPSE {
                                        point: pt2(
                                            MENU_PAD_DIP + 13.0,
                                            (row.top + row.bottom) * 0.5,
                                        ),
                                        radiusX: 3.5,
                                        radiusY: 3.5,
                                    },
                                    &b,
                                );
                            }
                        }
                        let col = if *disabled {
                            palette::TEXT_MUTED
                        } else if *danger {
                            palette::TEXT_DANGER
                        } else if *checked {
                            palette::TEXT_ACCENT
                        } else {
                            palette::TEXT_PRIMARY
                        };
                        if let Some(b) = brush(col) {
                            let wide: Vec<u16> = label.encode_utf16().collect();
                            let left = if *checked {
                                MENU_PAD_DIP + 24.0
                            } else {
                                MENU_PAD_DIP + 12.0
                            };
                            rt.DrawText(
                                &wide,
                                &self.font_ui,
                                &D2D_RECT_F {
                                    left,
                                    top: row.top,
                                    right: w_dip - MENU_PAD_DIP - 64.0,
                                    bottom: row.bottom,
                                },
                                &b,
                                windows::Win32::Graphics::Direct2D::D2D1_DRAW_TEXT_OPTIONS_CLIP,
                                DWRITE_MEASURING_MODE_NATURAL,
                            );
                        }
                        if !hint.is_empty() {
                            if let Some(b) = brush(palette::TEXT_MUTED) {
                                let wide: Vec<u16> = hint.encode_utf16().collect();
                                rt.DrawText(
                                    &wide,
                                    &self.font_hint_right,
                                    &D2D_RECT_F {
                                        left: w_dip - MENU_PAD_DIP - 132.0,
                                        top: row.top,
                                        right: w_dip - MENU_PAD_DIP - 10.0,
                                        bottom: row.bottom,
                                    },
                                    &b,
                                    windows::Win32::Graphics::Direct2D::D2D1_DRAW_TEXT_OPTIONS_CLIP,
                                    DWRITE_MEASURING_MODE_NATURAL,
                                );
                            }
                        }
                    }
                    MenuItem::Toggle {
                        label,
                        hint,
                        on,
                        disabled,
                        ..
                    } => {
                        if is_hover {
                            if let Some(b) = brush(palette::HOVER_FILL) {
                                rt.FillRoundedRectangle(
                                    &D2D1_ROUNDED_RECT {
                                        rect: item_rect,
                                        radiusX: 7.0,
                                        radiusY: 7.0,
                                    },
                                    &b,
                                );
                            }
                        }
                        let tr_w = 34.0f32;
                        let tr_h = 18.0f32;
                        let tr_r = w_dip - MENU_PAD_DIP - 10.0;
                        let tr_l = tr_r - tr_w;
                        let tr_t = (row.top + row.bottom - tr_h) * 0.5;
                        let label_right = if hint.is_empty() {
                            tr_l - 8.0
                        } else {
                            tr_l - 94.0
                        };
                        let col = if *disabled {
                            palette::TEXT_MUTED
                        } else {
                            palette::TEXT_PRIMARY
                        };
                        if let Some(b) = brush(col) {
                            let wide: Vec<u16> = label.encode_utf16().collect();
                            rt.DrawText(
                                &wide,
                                &self.font_ui,
                                &D2D_RECT_F {
                                    left: MENU_PAD_DIP + 12.0,
                                    top: row.top,
                                    right: label_right,
                                    bottom: row.bottom,
                                },
                                &b,
                                windows::Win32::Graphics::Direct2D::D2D1_DRAW_TEXT_OPTIONS_CLIP,
                                DWRITE_MEASURING_MODE_NATURAL,
                            );
                        }
                        if !hint.is_empty() {
                            if let Some(b) = brush(palette::TEXT_MUTED) {
                                let wide: Vec<u16> = hint.encode_utf16().collect();
                                rt.DrawText(
                                    &wide,
                                    &self.font_hint_right,
                                    &D2D_RECT_F {
                                        left: tr_l - 96.0,
                                        top: row.top,
                                        right: tr_l - 8.0,
                                        bottom: row.bottom,
                                    },
                                    &b,
                                    windows::Win32::Graphics::Direct2D::D2D1_DRAW_TEXT_OPTIONS_CLIP,
                                    DWRITE_MEASURING_MODE_NATURAL,
                                );
                            }
                        }
                        // 圆润 Toggle 开关轨道 + 白色圆钮
                        let track_col = if *on {
                            palette::TRACK_ON
                        } else {
                            palette::TRACK_OFF
                        };
                        if let Some(b) = brush(track_col) {
                            rt.FillRoundedRectangle(
                                &D2D1_ROUNDED_RECT {
                                    rect: D2D_RECT_F {
                                        left: tr_l,
                                        top: tr_t,
                                        right: tr_r,
                                        bottom: tr_t + tr_h,
                                    },
                                    radiusX: 9.0,
                                    radiusY: 9.0,
                                },
                                &b,
                            );
                        }
                        if let Some(b) = brush(palette::THUMB_WHITE) {
                            let cx = if *on { tr_r - 9.0 } else { tr_l + 9.0 };
                            rt.FillEllipse(
                                &D2D1_ELLIPSE {
                                    point: pt2(cx, tr_t + tr_h * 0.5),
                                    radiusX: 6.5,
                                    radiusY: 6.5,
                                },
                                &b,
                            );
                        }
                    }
                    MenuItem::Slider {
                        label,
                        value,
                        min,
                        max,
                        unit,
                        ..
                    } => {
                        if is_hover {
                            if let Some(b) = brush(palette::HOVER_FILL) {
                                rt.FillRoundedRectangle(
                                    &D2D1_ROUNDED_RECT {
                                        rect: item_rect,
                                        radiusX: 7.0,
                                        radiusY: 7.0,
                                    },
                                    &b,
                                );
                            }
                        }
                        if let Some(b) = brush(palette::TEXT_PRIMARY) {
                            let wide: Vec<u16> = label.encode_utf16().collect();
                            rt.DrawText(
                                &wide,
                                &self.font_ui,
                                &D2D_RECT_F {
                                    left: MENU_PAD_DIP + 12.0,
                                    top: row.top + 3.0,
                                    right: w_dip - MENU_PAD_DIP - 72.0,
                                    bottom: row.top + 23.0,
                                },
                                &b,
                                windows::Win32::Graphics::Direct2D::D2D1_DRAW_TEXT_OPTIONS_CLIP,
                                DWRITE_MEASURING_MODE_NATURAL,
                            );
                        }
                        if let Some(b) = brush(palette::TEXT_ACCENT) {
                            let val_text = format!("{value}{unit}");
                            let wide: Vec<u16> = val_text.encode_utf16().collect();
                            rt.DrawText(
                                &wide,
                                &self.font_hint_right,
                                &D2D_RECT_F {
                                    left: w_dip - MENU_PAD_DIP - 80.0,
                                    top: row.top + 3.0,
                                    right: w_dip - MENU_PAD_DIP - 12.0,
                                    bottom: row.top + 23.0,
                                },
                                &b,
                                windows::Win32::Graphics::Direct2D::D2D1_DRAW_TEXT_OPTIONS_CLIP,
                                DWRITE_MEASURING_MODE_NATURAL,
                            );
                        }
                        // 细轨平滑滑块
                        let tr_l = MENU_PAD_DIP + 12.0;
                        let tr_r = (w_dip - MENU_PAD_DIP - 12.0).max(tr_l + 10.0);
                        let cy = row.top + 34.0;
                        let span = (*max - *min).max(1) as f32;
                        let frac = ((*value - *min) as f32 / span).clamp(0.0, 1.0);
                        let thumb_x = tr_l + frac * (tr_r - tr_l);
                        if let Some(b) = brush(palette::TRACK_OFF) {
                            rt.FillRoundedRectangle(
                                &D2D1_ROUNDED_RECT {
                                    rect: D2D_RECT_F {
                                        left: tr_l,
                                        top: cy - 2.0,
                                        right: tr_r,
                                        bottom: cy + 2.0,
                                    },
                                    radiusX: 2.0,
                                    radiusY: 2.0,
                                },
                                &b,
                            );
                        }
                        if let Some(b) = brush(palette::TRACK_ON) {
                            rt.FillRoundedRectangle(
                                &D2D1_ROUNDED_RECT {
                                    rect: D2D_RECT_F {
                                        left: tr_l,
                                        top: cy - 2.0,
                                        right: thumb_x.max(tr_l + 2.0),
                                        bottom: cy + 2.0,
                                    },
                                    radiusX: 2.0,
                                    radiusY: 2.0,
                                },
                                &b,
                            );
                        }
                        if let Some(b) = brush(palette::THUMB_WHITE) {
                            rt.FillEllipse(
                                &D2D1_ELLIPSE {
                                    point: pt2(thumb_x, cy),
                                    radiusX: 6.0,
                                    radiusY: 6.0,
                                },
                                &b,
                            );
                        }
                    }
                }
            }

            if rt.EndDraw(None, None).is_err() {
                surface.reset();
            }
        }
    }

    /// 绘制自适应零截断 HUD 胶囊（柔和暗底 + 淡青细描边 + 抗锯齿等宽字体）。
    pub fn paint_hud(&self, surface: &mut D2dSurface, hwnd: HWND, rc: RECT, dpi: f32, text: &str) {
        let w_px = (rc.right - rc.left).max(1) as u32;
        let h_px = (rc.bottom - rc.top).max(1) as u32;
        let scale = (dpi / 96.0).max(1.0);
        let w_dip = w_px as f32 / scale;
        let h_dip = h_px as f32 / scale;
        let Some(rt) = surface.ensure_target(&self.factory, hwnd, w_px, h_px, dpi) else {
            return;
        };

        unsafe {
            rt.BeginDraw();
            rt.Clear(Some(&palette::BG_HUD));
            if let Ok(b_border) = rt.CreateSolidColorBrush(&palette::BORDER_HUD, None) {
                rt.DrawRoundedRectangle(
                    &D2D1_ROUNDED_RECT {
                        rect: D2D_RECT_F {
                            left: 0.5,
                            top: 0.5,
                            right: w_dip - 0.5,
                            bottom: h_dip - 0.5,
                        },
                        radiusX: 8.0,
                        radiusY: 8.0,
                    },
                    &b_border,
                    1.0,
                    None,
                );
            }
            if let Ok(b_txt) = rt.CreateSolidColorBrush(&palette::TEXT_PRIMARY, None) {
                let wide: Vec<u16> = text.encode_utf16().collect();
                rt.DrawText(
                    &wide,
                    &self.font_mono,
                    &D2D_RECT_F {
                        left: 12.0,
                        top: 4.0,
                        right: (w_dip - 12.0).max(12.0),
                        bottom: (h_dip - 4.0).max(4.0),
                    },
                    &b_txt,
                    windows::Win32::Graphics::Direct2D::D2D1_DRAW_TEXT_OPTIONS_CLIP,
                    DWRITE_MEASURING_MODE_NATURAL,
                );
            }
            if rt.EndDraw(None, None).is_err() {
                surface.reset();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toolbar_buttons_fit_inside_window_and_do_not_overlap() {
        for (w, fs) in [(1360.0, false), (900.0, false), (1920.0, true)] {
            let btns = layout_toolbar_buttons(w, TOOLBAR_HEIGHT_DIP, fs);
            assert_eq!(btns.len(), 8);
            for pair in btns.windows(2) {
                assert!(
                    pair[0].right < pair[1].left,
                    "buttons must not overlap: {:?} vs {:?}",
                    pair[0].label,
                    pair[1].label
                );
            }
            assert!(btns.last().unwrap().right <= w);
        }
    }

    #[test]
    fn menu_layout_and_slider_mapping_are_accurate() {
        let items = vec![
            MenuItem::Section("显示".into()),
            MenuItem::Action {
                cmd_id: 1,
                label: "主显示器".into(),
                hint: "1920×1080".into(),
                checked: true,
                danger: false,
                disabled: false,
            },
            MenuItem::Separator,
            MenuItem::Slider {
                cmd_id: 2,
                label: "画面缩放".into(),
                value: 100,
                min: 100,
                max: 200,
                unit: "%".into(),
            },
        ];
        let (h, rows) = layout_menu_items(&items);
        assert_eq!(rows.len(), 4);
        assert!((h - (MENU_PAD_DIP * 2.0 + 24.0 + 32.0 + 9.0 + 48.0)).abs() < 0.01);
        assert_eq!(slider_value_from_x(0.0, MENU_WIDTH_DIP, 100, 200), 100);
        assert_eq!(slider_value_from_x(999.0, MENU_WIDTH_DIP, 100, 200), 200);
        let mid = slider_value_from_x(MENU_WIDTH_DIP * 0.5, MENU_WIDTH_DIP, 100, 200);
        assert!((149..=151).contains(&mid), "mid={mid}");
    }
}
