//! Phase 2：Windows Graphics Capture（WGC）可选捕获后端与单窗口共享。
//!
//! 仅在 DXGI Desktop Duplication 失败/异构 GPU 时作为备选，不修改任何系统 UAC
//! 注册表策略。支持按窗口句柄或标题共享单个应用窗口，通过 WinRT
//! `GraphicsCaptureItem` + `Direct3D11CaptureFramePool` 获取 D3D11 纹理。

use windows::core::{factory, Interface, BOOL};
use windows::Graphics::Capture::{
    Direct3D11CaptureFramePool, GraphicsCaptureItem, GraphicsCaptureSession,
};
use windows::Graphics::DirectX::Direct3D11::IDirect3DDevice;
use windows::Graphics::DirectX::DirectXPixelFormat;
use windows::Win32::Foundation::{HWND, LPARAM, RECT};
use windows::Win32::Graphics::Direct3D11::{ID3D11Device, ID3D11Texture2D};
use windows::Win32::Graphics::Dxgi::IDXGIDevice;
use windows::Win32::System::WinRT::Direct3D11::{
    CreateDirect3D11DeviceFromDXGIDevice, IDirect3DDxgiInterfaceAccess,
};
use windows::Win32::System::WinRT::Graphics::Capture::IGraphicsCaptureItemInterop;
use windows::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetClientRect, GetWindowLongPtrW, GetWindowTextLengthW, GetWindowTextW, IsWindow,
    IsWindowVisible, GWL_EXSTYLE, WS_EX_TOOLWINDOW,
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

    pub fn try_get_next_frame_texture(&self) -> Result<Option<ID3D11Texture2D>, String> {
        let frame = match self.frame_pool.TryGetNextFrame() {
            Ok(f) => f,
            Err(_) => return Ok(None),
        };
        let surface = frame.Surface().map_err(|e| format!("frame.Surface: {e}"))?;
        let access: IDirect3DDxgiInterfaceAccess = surface
            .cast()
            .map_err(|e| format!("IDirect3DDxgiInterfaceAccess cast: {e}"))?;
        let texture: ID3D11Texture2D = unsafe { access.GetInterface() }
            .map_err(|e| format!("GetInterface(ID3D11Texture2D): {e}"))?;
        Ok(Some(texture))
    }
}

impl Drop for WgcCapture {
    fn drop(&mut self) {
        let _ = self.session.Close();
        let _ = self.frame_pool.Close();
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
