//! Phase 2：Windows Graphics Capture（WGC）可选捕获后端与单窗口共享。
//!
//! 仅在 DXGI Desktop Duplication 失败/异构 GPU 时作为备选，不修改任何系统 UAC
//! 注册表策略。支持按窗口句柄或标题共享单个应用窗口，通过 WinRT
//! `GraphicsCaptureItem` + `Direct3D11CaptureFramePool` 获取 D3D11 纹理。

use std::sync::Arc;
use std::time::{Duration, Instant};
use windows::core::{factory, Interface, BOOL};
use windows::Graphics::Capture::{
    Direct3D11CaptureFrame, Direct3D11CaptureFramePool, GraphicsCaptureItem, GraphicsCaptureSession,
};
use windows::Graphics::DirectX::Direct3D11::IDirect3DDevice;
use windows::Graphics::DirectX::DirectXPixelFormat;
use windows::Win32::Foundation::{HWND, LPARAM, RECT};
use windows::Win32::Graphics::Direct3D::D3D_DRIVER_TYPE_HARDWARE;
use windows::Win32::Graphics::Direct3D11::{
    D3D11CreateDevice, ID3D11Device, ID3D11DeviceContext, ID3D11Texture2D,
    D3D11_BIND_RENDER_TARGET, D3D11_BIND_SHADER_RESOURCE, D3D11_BOX, D3D11_CPU_ACCESS_READ,
    D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_MAPPED_SUBRESOURCE, D3D11_MAP_READ, D3D11_SDK_VERSION,
    D3D11_TEXTURE2D_DESC, D3D11_USAGE_DEFAULT, D3D11_USAGE_STAGING,
};
use windows::Win32::Graphics::Dxgi::Common::{DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_SAMPLE_DESC};
use windows::Win32::Graphics::Dxgi::IDXGIDevice;
use windows::Win32::System::WinRT::Direct3D11::{
    CreateDirect3D11DeviceFromDXGIDevice, IDirect3DDxgiInterfaceAccess,
};
use windows::Win32::System::WinRT::Graphics::Capture::IGraphicsCaptureItemInterop;
use windows::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetClientRect, GetForegroundWindow, GetWindowLongPtrW, GetWindowTextLengthW,
    GetWindowTextW, IsWindow, IsWindowVisible, GWL_EXSTYLE, WS_EX_TOOLWINDOW,
};

/// 当前系统是否支持 WGC（Windows 10 1903+ 且图形栈可用）。
pub fn is_supported() -> bool {
    GraphicsCaptureSession::IsSupported().unwrap_or(false)
}

/// 按窗口标题查找可见顶层窗口（精确匹配优先，其次包含匹配）。
pub fn find_window_by_title(title: &str) -> Option<HWND> {
    if title.trim().is_empty() {
        return None;
    }
    struct Search<'a> {
        needle: &'a str,
        exact: Option<HWND>,
        partial: Option<HWND>,
    }
    unsafe extern "system" fn enum_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
        let search = &mut *(lparam.0 as *mut Search<'_>);
        unsafe {
            if !IsWindowVisible(hwnd).as_bool() {
                return BOOL(1);
            }
            let ex = GetWindowLongPtrW(hwnd, GWL_EXSTYLE) as u32;
            if ex & WS_EX_TOOLWINDOW.0 != 0 {
                return BOOL(1);
            }
            let len = GetWindowTextLengthW(hwnd);
            if len <= 0 || len > 512 {
                return BOOL(1);
            }
            let mut buf = vec![0u16; (len + 1) as usize];
            let n = GetWindowTextW(hwnd, &mut buf);
            if n <= 0 {
                return BOOL(1);
            }
            let text = String::from_utf16_lossy(&buf[..n as usize]);
            if text == search.needle {
                search.exact = Some(hwnd);
                return BOOL(0);
            }
            if search.partial.is_none() && text.contains(search.needle) {
                search.partial = Some(hwnd);
            }
        }
        BOOL(1)
    }
    let mut search = Search {
        needle: title.trim(),
        exact: None,
        partial: None,
    };
    unsafe {
        let _ = EnumWindows(
            Some(enum_proc),
            LPARAM((&mut search as *mut Search<'_>) as isize),
        );
    }
    search.exact.or(search.partial)
}

/// 校验窗口句柄是否可用于单窗口捕获（必须是可见顶层窗口且未最小化）。
pub fn validate_window(hwnd: HWND) -> Result<(i32, i32), String> {
    unsafe {
        if !IsWindow(Some(hwnd)).as_bool() {
            return Err("target window no longer exists".into());
        }
        if !IsWindowVisible(hwnd).as_bool() {
            return Err("target window is not visible".into());
        }
        let mut rect = RECT::default();
        GetClientRect(hwnd, &mut rect).map_err(|e| format!("GetClientRect: {e}"))?;
        let w = rect.right - rect.left;
        let h = rect.bottom - rect.top;
        if w <= 0 || h <= 0 {
            return Err("target window has no client area (minimized?)".into());
        }
        Ok((w, h))
    }
}

/// 单窗口 / 单显示器 WGC 会话。
pub struct WgcCapture {
    item: GraphicsCaptureItem,
    frame_pool: Direct3D11CaptureFramePool,
    session: GraphicsCaptureSession,
    pub width: i32,
    pub height: i32,
}

impl WgcCapture {
    fn from_item(item: GraphicsCaptureItem, device: &ID3D11Device) -> Result<Self, String> {
        let size = item.Size().map_err(|e| format!("item.Size: {e}"))?;
        if size.Width <= 0 || size.Height <= 0 {
            return Err("capture item has empty size".into());
        }
        let dxgi: IDXGIDevice = device
            .cast()
            .map_err(|e| format!("IDXGIDevice cast: {e}"))?;
        let inspectable = unsafe { CreateDirect3D11DeviceFromDXGIDevice(&dxgi) }
            .map_err(|e| format!("CreateDirect3D11DeviceFromDXGIDevice: {e}"))?;
        let winrt_device: IDirect3DDevice = inspectable
            .cast()
            .map_err(|e| format!("IDirect3DDevice cast: {e}"))?;
        let frame_pool = Direct3D11CaptureFramePool::CreateFreeThreaded(
            &winrt_device,
            DirectXPixelFormat::B8G8R8A8UIntNormalized,
            3,
            size,
        )
        .map_err(|e| format!("CreateFreeThreaded frame pool: {e}"))?;
        let session = frame_pool
            .CreateCaptureSession(&item)
            .map_err(|e| format!("CreateCaptureSession: {e}"))?;
        // 光标由现有远程光标链路单独绘制，WGC 不重复采集光标；Win11 允许关闭黄色边框。
        let _ = session.SetIsCursorCaptureEnabled(false);
        let _ = session.SetIsBorderRequired(false);
        Ok(Self {
            item,
            frame_pool,
            session,
            width: size.Width,
            height: size.Height,
        })
    }

    pub fn start_for_window(hwnd: HWND, device: &ID3D11Device) -> Result<Self, String> {
        validate_window(hwnd)?;
        let interop: IGraphicsCaptureItemInterop =
            factory::<GraphicsCaptureItem, IGraphicsCaptureItemInterop>()
                .map_err(|e| format!("IGraphicsCaptureItemInterop factory: {e}"))?;
        let item: GraphicsCaptureItem = unsafe {
            interop
                .CreateForWindow(hwnd)
                .map_err(|e| format!("CreateForWindow: {e}"))?
        };
        let cap = Self::from_item(item, device)?;
        cap.session
            .StartCapture()
            .map_err(|e| format!("StartCapture(window): {e}"))?;
        Ok(cap)
    }

    /// 按窗口标题启动单窗口共享。
    pub fn start_for_title(title: &str, device: &ID3D11Device) -> Result<Self, String> {
        let hwnd =
            find_window_by_title(title).ok_or_else(|| format!("window not found: {title}"))?;
        Self::start_for_window(hwnd, device)
    }

    pub fn item(&self) -> &GraphicsCaptureItem {
        &self.item
    }

    /// 保持 `Direct3D11CaptureFrame` 存活到调用方完成 GPU 拷贝/回读，避免帧槽提前归还 DWM。
    pub fn try_get_next_frame_texture(
        &self,
    ) -> Result<Option<(Direct3D11CaptureFrame, ID3D11Texture2D)>, String> {
        let frame = match self.frame_pool.TryGetNextFrame() {
            Ok(f) => f,
            Err(e) => {
                if std::env::var_os("MRD_WGC_DEBUG").is_some() {
                    eprintln!("[wgc] TryGetNextFrame: {e}");
                }
                return Ok(None);
            }
        };
        let surface = frame.Surface().map_err(|e| format!("frame.Surface: {e}"))?;
        let access: IDirect3DDxgiInterfaceAccess = surface
            .cast()
            .map_err(|e| format!("IDirect3DDxgiInterfaceAccess cast: {e}"))?;
        let texture: ID3D11Texture2D = unsafe { access.GetInterface() }
            .map_err(|e| format!("GetInterface(ID3D11Texture2D): {e}"))?;
        Ok(Some((frame, texture)))
    }
}

impl WgcCapture {
    pub fn start_for_item(
        item: GraphicsCaptureItem,
        device: &ID3D11Device,
    ) -> Result<Self, String> {
        let cap = Self::from_item(item, device)?;
        cap.session
            .StartCapture()
            .map_err(|e| format!("StartCapture(item): {e}"))?;
        Ok(cap)
    }
}

impl Drop for WgcCapture {
    fn drop(&mut self) {
        let _ = self.session.Close();
        let _ = self.frame_pool.Close();
    }
}

/// 仅在当前作用域（同一线程）内持有一次 WinRT MTA 初始化引用，杜绝早返回泄漏与跨线程反初始化。
struct RoInitGuard(bool);

impl RoInitGuard {
    fn init() -> Self {
        let ok = unsafe {
            windows::Win32::System::WinRT::RoInitialize(
                windows::Win32::System::WinRT::RO_INIT_MULTITHREADED,
            )
        }
        .is_ok();
        Self(ok)
    }
}

impl Drop for RoInitGuard {
    fn drop(&mut self) {
        if self.0 {
            unsafe { windows::Win32::System::WinRT::RoUninitialize() };
        }
    }
}

/// 跨线程保持进程 MTA 存活：可安全随 `WgcSource` 移到采集线程并在 `Drop` 时释放。
struct MtaUsageGuard(Option<windows::Win32::System::Com::CO_MTA_USAGE_COOKIE>);

impl MtaUsageGuard {
    fn acquire() -> Self {
        let cookie = unsafe { windows::Win32::System::Com::CoIncrementMTAUsage().ok() };
        Self(cookie)
    }
}

impl Drop for MtaUsageGuard {
    fn drop(&mut self) {
        if let Some(cookie) = self.0.take() {
            unsafe {
                let _ = windows::Win32::System::Com::CoDecrementMTAUsage(cookie);
            }
        }
    }
}

/// 以 WGC 作为 `FrameSource` 的单窗口共享采集器。
///
/// GPU 路径直接把 WGC 帧拷贝到本设备纹理供编码器读取；CPU 回退路径读回 BGRA8。
pub struct WgcSource {
    capture: Option<WgcCapture>,
    device: ID3D11Device,
    context: ID3D11DeviceContext,
    targets: Vec<Arc<ID3D11Texture2D>>,
    target_index: usize,
    staging: ID3D11Texture2D,
    frame: crate::video::BgraFrame,
    width: u32,
    height: u32,
    has_frame: bool,
    hide_video_cursor: bool,
    gpu_enabled: bool,
    detector: Option<crate::win::gpu::ChangeDetector>,
    dirty_rect: Option<crate::video::DirtyRect>,
    /// 放在最后一个字段：确保所有 WinRT 对象释放后才减少进程 MTA 引用计数。
    _mta_guard: MtaUsageGuard,
}

// SAFETY: WGC 捕获对象与 D3D11 设备仅在采集线程内串行使用。
unsafe impl Send for WgcSource {}

impl WgcSource {
    pub fn new(window_title: &str) -> Result<Self, String> {
        Self::create(None, Some(window_title))
    }

    /// DXGI 捕获失败时的回退：捕获当前前台可见窗口。
    pub fn new_for_foreground() -> Result<Self, String> {
        let hwnd = unsafe { GetForegroundWindow() };
        if hwnd.0.is_null() {
            return Err("no foreground window available for WGC fallback".into());
        }
        Self::create(Some(hwnd), None)
    }

    fn create(window_hwnd: Option<HWND>, title: Option<&str>) -> Result<Self, String> {
        // 先获取跨线程 MTA 引用计数，再在创建线程作用域内初始化 WinRT 公寓：
        // - 任意早返回路径都由 RoInitGuard 在同一线程成对反初始化；
        // - MtaUsageGuard 随 WgcSource 移动到采集线程，防止公寓提前销毁且无跨线程 RoUninitialize。
        let mta_guard = MtaUsageGuard::acquire();
        let _ro = RoInitGuard::init();
        if !is_supported() {
            return Err("Windows Graphics Capture is not supported on this system".into());
        }
        let mut device: Option<ID3D11Device> = None;
        let mut context: Option<ID3D11DeviceContext> = None;
        unsafe {
            D3D11CreateDevice(
                None,
                D3D_DRIVER_TYPE_HARDWARE,
                windows::Win32::Foundation::HMODULE::default(),
                D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                None,
                D3D11_SDK_VERSION,
                Some(&mut device),
                None,
                Some(&mut context),
            )
            .map_err(|e| format!("D3D11CreateDevice(WGC): {e}"))?;
        }
        let device = device.ok_or_else(|| "D3D11CreateDevice returned null".to_string())?;
        let context = context.ok_or_else(|| "D3D11 immediate context null".to_string())?;
        if let Ok(mt) = device.cast::<windows::Win32::Graphics::Direct3D11::ID3D11Multithread>() {
            unsafe {
                let _ = mt.SetMultithreadProtected(true);
            }
        }
        let capture = match (window_hwnd, title) {
            (Some(hwnd), _) => WgcCapture::start_for_window(hwnd, &device)?,
            (None, Some(title)) => WgcCapture::start_for_title(title, &device)?,
            (None, None) => return Err("WGC source requires window handle or title".into()),
        };
        let width = capture.width.max(2) as u32;
        let height = capture.height.max(2) as u32;
        let make_tex = |usage: windows::Win32::Graphics::Direct3D11::D3D11_USAGE,
                        bind: u32,
                        cpu: u32,
                        misc: u32|
         -> Result<ID3D11Texture2D, String> {
            let mut tex = None;
            unsafe {
                device
                    .CreateTexture2D(
                        &D3D11_TEXTURE2D_DESC {
                            Width: width,
                            Height: height,
                            MipLevels: 1,
                            ArraySize: 1,
                            Format: DXGI_FORMAT_B8G8R8A8_UNORM,
                            SampleDesc: DXGI_SAMPLE_DESC {
                                Count: 1,
                                Quality: 0,
                            },
                            Usage: usage,
                            BindFlags: bind,
                            CPUAccessFlags: cpu,
                            MiscFlags: misc,
                        },
                        None,
                        Some(&mut tex),
                    )
                    .map_err(|e| format!("CreateTexture2D(WGC): {e}"))?;
            }
            tex.ok_or_else(|| "CreateTexture2D(WGC) null".to_string())
        };
        // 环形 3 帧纹理池：编码线程仍持有上一帧 Arc 时不会原地覆写。
        let mut targets = Vec::with_capacity(3);
        for _ in 0..3 {
            targets.push(Arc::new(make_tex(
                D3D11_USAGE_DEFAULT,
                (D3D11_BIND_SHADER_RESOURCE.0 | D3D11_BIND_RENDER_TARGET.0) as u32,
                0,
                0,
            )?));
        }
        // STAGING 纹理禁止带 D3D11_RESOURCE_MISC_SHARED（否则无条件 E_INVALIDARG）。
        let staging = make_tex(D3D11_USAGE_STAGING, 0, D3D11_CPU_ACCESS_READ.0 as u32, 0)?;
        let detector = match crate::win::gpu::ChangeDetector::new(&device, &targets[0]) {
            Ok(det) => Some(det),
            Err(err) => {
                if std::env::var_os("MRD_DEBUG_PROBE").is_some() {
                    crate::log_diag(&format!("[wgc] change detector disabled: {err}"));
                }
                None
            }
        };
        Ok(Self {
            capture: Some(capture),
            device,
            context,
            targets,
            target_index: 0,
            staging,
            frame: crate::video::BgraFrame::new(width, height),
            width,
            height,
            has_frame: false,
            hide_video_cursor: false,
            gpu_enabled: true,
            detector,
            dirty_rect: None,
            _mta_guard: mta_guard,
        })
    }

    pub fn window_title(&self) -> String {
        self.capture
            .as_ref()
            .and_then(|c| c.item().DisplayName().ok())
            .map(|h| h.to_string_lossy())
            .unwrap_or_default()
    }

    fn current_target(&self) -> Arc<ID3D11Texture2D> {
        self.targets[self.target_index].clone()
    }

    fn pick_free_target(&mut self) -> Arc<ID3D11Texture2D> {
        let n = self.targets.len();
        for step in 1..=n {
            let idx = (self.target_index + step) % n;
            if Arc::strong_count(&self.targets[idx]) == 1 {
                self.target_index = idx;
                return self.targets[idx].clone();
            }
        }
        self.target_index = (self.target_index + 1) % n;
        self.targets[self.target_index].clone()
    }

    fn rebuild_resources(
        &mut self,
        width: u32,
        height: u32,
    ) -> Result<(), crate::video::CaptureError> {
        let item = self
            .capture
            .as_ref()
            .ok_or_else(|| crate::video::CaptureError::Os("WGC capture closed".into()))?
            .item()
            .clone();
        let cap = WgcCapture::start_for_item(item, &self.device)
            .map_err(crate::video::CaptureError::Os)?;
        self.capture = Some(cap);
        self.width = width;
        self.height = height;
        let make = |usage: windows::Win32::Graphics::Direct3D11::D3D11_USAGE,
                    bind: u32,
                    cpu: u32|
         -> Result<ID3D11Texture2D, crate::video::CaptureError> {
            let mut tex = None;
            unsafe {
                self.device
                    .CreateTexture2D(
                        &D3D11_TEXTURE2D_DESC {
                            Width: width,
                            Height: height,
                            MipLevels: 1,
                            ArraySize: 1,
                            Format: DXGI_FORMAT_B8G8R8A8_UNORM,
                            SampleDesc: DXGI_SAMPLE_DESC {
                                Count: 1,
                                Quality: 0,
                            },
                            Usage: usage,
                            BindFlags: bind,
                            CPUAccessFlags: cpu,
                            MiscFlags: 0,
                        },
                        None,
                        Some(&mut tex),
                    )
                    .map_err(|e| crate::video::CaptureError::Os(format!("WGC resize tex: {e}")))?;
            }
            tex.ok_or_else(|| crate::video::CaptureError::Os("WGC resize tex null".into()))
        };
        let mut targets = Vec::with_capacity(3);
        for _ in 0..3 {
            targets.push(Arc::new(make(
                D3D11_USAGE_DEFAULT,
                (D3D11_BIND_SHADER_RESOURCE.0 | D3D11_BIND_RENDER_TARGET.0) as u32,
                0,
            )?));
        }
        self.staging = make(D3D11_USAGE_STAGING, 0, D3D11_CPU_ACCESS_READ.0 as u32)?;
        self.detector = crate::win::gpu::ChangeDetector::new(&self.device, &targets[0]).ok();
        self.targets = targets;
        self.target_index = 0;
        self.frame = crate::video::BgraFrame::new(width, height);
        self.has_frame = false;
        self.dirty_rect = Some(crate::video::DirtyRect::full(width, height));
        Ok(())
    }

    /// 只把 `rect` 区域从 GPU 纹理回读到持久 CPU 帧，其余区域沿用上一帧。
    fn copy_region_to_cpu(
        &mut self,
        source: &ID3D11Texture2D,
        rect: crate::video::DirtyRect,
    ) -> Result<(), crate::video::CaptureError> {
        let data = &mut self.frame.data;
        let needed = self.width as usize * self.height as usize * 4;
        if data.len() != needed {
            data.resize(needed, 0);
        }
        let x = rect.x.min(self.width);
        let y = rect.y.min(self.height);
        let w = rect.width.min(self.width.saturating_sub(x));
        let h = rect.height.min(self.height.saturating_sub(y));
        if w == 0 || h == 0 {
            return Ok(());
        }
        unsafe {
            let region = D3D11_BOX {
                left: x,
                top: y,
                front: 0,
                right: x + w,
                bottom: y + h,
                back: 1,
            };
            self.context
                .CopySubresourceRegion(&self.staging, 0, x, y, 0, source, 0, Some(&region));
            let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
            self.context
                .Map(&self.staging, 0, D3D11_MAP_READ, 0, Some(&mut mapped))
                .map_err(|e| crate::video::CaptureError::Os(format!("WGC Map: {e}")))?;
            let src = mapped.pData as *const u8;
            let stride = mapped.RowPitch as usize;
            let row_bytes = self.width as usize * 4;
            let copy_bytes = w as usize * 4;
            for row in y..y + h {
                std::ptr::copy_nonoverlapping(
                    src.add(row as usize * stride + x as usize * 4),
                    data.as_mut_ptr()
                        .add(row as usize * row_bytes + x as usize * 4),
                    copy_bytes,
                );
            }
            self.context.Unmap(&self.staging, 0);
        }
        Ok(())
    }
}

impl crate::video::FrameSource for WgcSource {
    fn gpu_mode(&mut self, enabled: bool) -> Result<(), crate::video::CaptureError> {
        // GPU 模式下不再每帧回读 CPU；切回 CPU（例如清晰文字 4:4:4）时立即从
        // 始终同步的 target 纹理补一份完整 CPU 帧，避免用空/陈旧帧转换。
        if !enabled && self.gpu_enabled && self.has_frame {
            let target = self.current_target();
            self.copy_region_to_cpu(
                &target,
                crate::video::DirtyRect::full(self.width, self.height),
            )?;
            self.dirty_rect = Some(crate::video::DirtyRect::full(self.width, self.height));
        }
        self.gpu_enabled = enabled;
        Ok(())
    }

    fn texture(&self) -> Option<Arc<ID3D11Texture2D>> {
        if self.has_frame && self.gpu_enabled {
            Some(self.current_target())
        } else {
            None
        }
    }

    fn set_hide_video_cursor(&mut self, hide: bool) {
        self.hide_video_cursor = hide;
        if let Some(cap) = self.capture.as_ref() {
            let _ = cap.session.SetIsCursorCaptureEnabled(!hide);
        }
    }

    fn next_frame(
        &mut self,
        timeout_ms: u32,
    ) -> Result<crate::video::FrameStatus, crate::video::CaptureError> {
        let deadline = Instant::now() + Duration::from_millis(timeout_ms.max(1) as u64);
        loop {
            match self
                .capture
                .as_ref()
                .map(|c| c.try_get_next_frame_texture())
                .unwrap_or(Ok(None))
            {
                Ok(Some((_frame, texture))) => {
                    // 窗口缩放：重建 frame pool / 纹理池 / 检测器，并以新尺寸的完整帧重新开始。
                    let mut td = D3D11_TEXTURE2D_DESC::default();
                    unsafe { texture.GetDesc(&mut td) };
                    if td.Width != self.width || td.Height != self.height {
                        self.rebuild_resources(td.Width.max(2), td.Height.max(2))?;
                        let dst = self.pick_free_target();
                        unsafe { self.context.CopyResource(&*dst, &texture) };
                        self.dirty_rect =
                            Some(crate::video::DirtyRect::full(self.width, self.height));
                        if self.gpu_enabled {
                            self.has_frame = true;
                            return Ok(crate::video::FrameStatus::Fresh);
                        }
                        self.copy_region_to_cpu(
                            &texture,
                            crate::video::DirtyRect::full(self.width, self.height),
                        )?;
                        self.has_frame = true;
                        return Ok(crate::video::FrameStatus::Fresh);
                    }
                    let change = match self.detector.as_mut() {
                        Some(detector) => match detector.detect(&texture) {
                            Ok(result) => result,
                            Err(err) => {
                                if std::env::var_os("MRD_DEBUG_PROBE").is_some() {
                                    crate::log_diag(&format!(
                                        "[wgc] change detector failed, fallback full: {err}"
                                    ));
                                }
                                self.detector = None;
                                crate::win::gpu::ChangeResult {
                                    rect: Some(crate::video::DirtyRect::full(
                                        self.width,
                                        self.height,
                                    )),
                                    changed_tiles: 1,
                                    total_tiles: 1,
                                    full: true,
                                }
                            }
                        },
                        None => crate::win::gpu::ChangeResult {
                            rect: Some(crate::video::DirtyRect::full(self.width, self.height)),
                            changed_tiles: 1,
                            total_tiles: 1,
                            full: true,
                        },
                    };
                    if change.changed_tiles == 0 {
                        continue;
                    }
                    let rect = change
                        .rect
                        .unwrap_or(crate::video::DirtyRect::full(self.width, self.height));
                    let dst = self.pick_free_target();
                    unsafe {
                        self.context.CopyResource(&*dst, &texture);
                    }
                    self.dirty_rect = Some(rect);
                    if self.gpu_enabled {
                        // GPU 编码器直接读 target 纹理，CPU 帧保持不读回。
                        self.has_frame = true;
                        return Ok(crate::video::FrameStatus::Fresh);
                    }
                    self.copy_region_to_cpu(&texture, rect)?;
                    self.has_frame = true;
                    return Ok(crate::video::FrameStatus::Fresh);
                }
                Ok(None) => {}
                Err(e) => return Err(crate::video::CaptureError::Os(e)),
            }
            if Instant::now() >= deadline {
                return Ok(crate::video::FrameStatus::Unchanged);
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn frame(&self) -> &crate::video::BgraFrame {
        &self.frame
    }

    fn has_frame(&self) -> bool {
        self.has_frame
    }

    fn dirty_rect(&self) -> Option<crate::video::DirtyRect> {
        self.dirty_rect
    }
}

impl Drop for WgcSource {
    fn drop(&mut self) {
        // 先释放 WinRT 捕获对象与纹理，随后 `_mta_guard` 字段析构自动减少进程 MTA 引用计数。
        self.capture = None;
        self.targets.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_title_never_matches_a_window() {
        assert!(find_window_by_title("").is_none());
        assert!(find_window_by_title("   ").is_none());
    }

    #[test]
    fn invalid_window_is_rejected_before_capture() {
        let err = validate_window(HWND::default()).unwrap_err();
        assert!(err.contains("exists"));
    }

    #[test]
    fn wgc_support_probe_does_not_panic() {
        let _ = is_supported();
    }
}
