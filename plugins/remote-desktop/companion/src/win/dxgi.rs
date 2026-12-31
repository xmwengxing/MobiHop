//! Windows 显示器枚举与 DXGI Desktop Duplication 采集。
//!
//! 约束与已知限制（RD1）：
//! - 只在**交互式用户会话**里可用；Session 0 / 锁屏 / UAC 安全桌面返回可行动错误，不黑屏假装成功；
//! - 光标由采集端按 DXGI 指针形状合成进画面（RD21.14；此前完全不可见）；
//! - 旋转显示器只报告 `rotation`，不做画面旋转（无旋转屏设备，未验证）。

use std::ffi::c_void;

use windows::core::Interface;
use windows::Win32::Foundation::{E_ACCESSDENIED, HMODULE};
use windows::Win32::Graphics::Direct3D::D3D_DRIVER_TYPE_UNKNOWN;
use windows::Win32::Graphics::Direct3D11::{
    D3D11CreateDevice, ID3D11Device, ID3D11DeviceContext, ID3D11Texture2D, D3D11_CPU_ACCESS_READ,
    D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_MAPPED_SUBRESOURCE, D3D11_MAP_READ, D3D11_SDK_VERSION,
    D3D11_TEXTURE2D_DESC, D3D11_USAGE_STAGING,
};
use windows::Win32::Graphics::Dxgi::Common::{
    DXGI_FORMAT_R10G10B10A2_UNORM, DXGI_FORMAT_R16G16B16A16_FLOAT, DXGI_MODE_ROTATION,
    DXGI_SAMPLE_DESC,
};
use windows::Win32::Graphics::Dxgi::{
    CreateDXGIFactory1, IDXGIAdapter1, IDXGIFactory1, IDXGIOutput, IDXGIOutput1, IDXGIOutput5,
    IDXGIOutput6, IDXGIOutputDuplication, IDXGIResource, DXGI_ERROR_ACCESS_LOST,
    DXGI_ERROR_DEVICE_REMOVED, DXGI_ERROR_DEVICE_RESET, DXGI_ERROR_NOT_CURRENTLY_AVAILABLE,
    DXGI_ERROR_NOT_FOUND, DXGI_ERROR_SESSION_DISCONNECTED, DXGI_ERROR_UNSUPPORTED,
    DXGI_ERROR_WAIT_TIMEOUT, DXGI_OUTDUPL_FRAME_INFO, DXGI_OUTDUPL_POINTER_SHAPE_INFO,
};
use windows::Win32::Graphics::Gdi::{HMONITOR, MONITORINFO};
use windows::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows::Win32::System::Threading::GetCurrentProcessId;

use crate::video::{
    BgraFrame, CaptureError, DisplayInfo, FrameSource, FrameStatus, HdrDisplayInfo, Rgba10Frame,
    ScRgbFrame,
};

const MONITORINFOF_PRIMARY: u32 = 1;

/// user32 / shcore 的**运行时**绑定。
///
/// 为什么不静态链接：user32 在没有窗口站的上下文（Session 0 服务、受限沙箱）里 DllMain 会失败，
/// 静态导入会让整个进程在加载期就以 `STATUS_DLL_INIT_FAILED` 死掉——连 `initialize` 握手都做不了
/// （在受限沙箱里实测复现）。动态加载失败只会让相关能力降级（返回明确错误），
/// Companion 协议本身继续可用。
mod user32 {
    use std::ffi::c_void;
    use std::sync::OnceLock;

    use windows::core::{s, w, PCSTR};
    use windows::Win32::Graphics::Gdi::MONITORINFO;
    use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

    type SetDpiCtx = unsafe extern "system" fn(isize) -> i32;
    type OpenDesktop = unsafe extern "system" fn(u32, i32, u32) -> isize;
    type CloseDesktop = unsafe extern "system" fn(isize) -> i32;
    type GetUoi = unsafe extern "system" fn(isize, i32, *mut c_void, u32, *mut u32) -> i32;
    type GetMonInfo = unsafe extern "system" fn(isize, *mut MONITORINFO) -> i32;
    type GetDpi = unsafe extern "system" fn(isize, i32, *mut u32, *mut u32) -> i32;
    type GetDc = unsafe extern "system" fn(isize) -> isize;
    type ReleaseDc = unsafe extern "system" fn(isize, isize) -> i32;
    type CreateCompatDc = unsafe extern "system" fn(isize) -> isize;
    type CreateCompatBmp = unsafe extern "system" fn(isize, i32, i32) -> isize;
    type SelectObj = unsafe extern "system" fn(isize, isize) -> isize;
    type BitBltFn =
        unsafe extern "system" fn(isize, i32, i32, i32, i32, isize, i32, i32, u32) -> i32;
    type GetDiBitsFn =
        unsafe extern "system" fn(isize, isize, u32, u32, *mut c_void, *mut c_void, u32) -> i32;
    type DeleteObj = unsafe extern "system" fn(isize) -> i32;
    type DeleteDc = unsafe extern "system" fn(isize) -> i32;

    pub struct GdiApi {
        pub get_dc: GetDc,
        pub release_dc: ReleaseDc,
        pub create_compat_dc: CreateCompatDc,
        pub create_compat_bmp: CreateCompatBmp,
        pub select_obj: SelectObj,
        pub bit_blt: BitBltFn,
        pub get_di_bits: GetDiBitsFn,
        pub delete_obj: DeleteObj,
        pub delete_dc: DeleteDc,
    }

    pub struct Api {
        pub set_dpi_ctx: SetDpiCtx,
        pub open_desktop: OpenDesktop,
        pub close_desktop: CloseDesktop,
        pub get_uoi: GetUoi,
        pub get_monitor_info: GetMonInfo,
        pub get_dpi_for_monitor: Option<GetDpi>,
        pub gdi: Option<GdiApi>,
        pub get_process_window_station: Option<unsafe extern "system" fn() -> isize>,
        pub get_thread_desktop: Option<unsafe extern "system" fn(u32) -> isize>,
    }

    unsafe fn sym<T: Copy>(module: windows::Win32::Foundation::HMODULE, name: PCSTR) -> Option<T> {
        let p = GetProcAddress(module, name)?;
        Some(std::mem::transmute_copy::<_, T>(&p))
    }

    pub fn api() -> Option<&'static Api> {
        static API: OnceLock<Option<Api>> = OnceLock::new();
        API.get_or_init(|| unsafe {
            let user = LoadLibraryW(w!("user32.dll")).ok()?;
            let shcore = LoadLibraryW(w!("shcore.dll")).ok();
            let gdi = LoadLibraryW(w!("gdi32.dll")).ok().and_then(|g| {
                Some(GdiApi {
                    get_dc: sym(user, s!("GetDC"))?,
                    release_dc: sym(user, s!("ReleaseDC"))?,
                    create_compat_dc: sym(g, s!("CreateCompatibleDC"))?,
                    create_compat_bmp: sym(g, s!("CreateCompatibleBitmap"))?,
                    select_obj: sym(g, s!("SelectObject"))?,
                    bit_blt: sym(g, s!("BitBlt"))?,
                    get_di_bits: sym(g, s!("GetDIBits"))?,
                    delete_obj: sym(g, s!("DeleteObject"))?,
                    delete_dc: sym(g, s!("DeleteDC"))?,
                })
            });
            Some(Api {
                set_dpi_ctx: sym(user, s!("SetProcessDpiAwarenessContext"))?,
                open_desktop: sym(user, s!("OpenInputDesktop"))?,
                close_desktop: sym(user, s!("CloseDesktop"))?,
                get_uoi: sym(user, s!("GetUserObjectInformationW"))?,
                get_monitor_info: sym(user, s!("GetMonitorInfoW"))?,
                get_dpi_for_monitor: shcore.and_then(|m| sym(m, s!("GetDpiForMonitor"))),
                gdi,
                get_process_window_station: sym(user, s!("GetProcessWindowStation")),
                get_thread_desktop: sym(user, s!("GetThreadDesktop")),
            })
        })
        .as_ref()
    }
}

/// 声明进程为 Per-Monitor DPI 感知，这样 DXGI/坐标都是物理像素。幂等；user32 不可用时静默跳过。
pub fn enable_dpi_awareness() {
    if let Some(api) = user32::api() {
        // DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = -4
        unsafe { (api.set_dpi_ctx)(-4) };
    }
}

fn wide_to_string(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

fn rotation_degrees(r: DXGI_MODE_ROTATION) -> u32 {
    match r.0 {
        2 => 90,
        3 => 180,
        4 => 270,
        _ => 0,
    }
}

fn os_err(context: &str, e: windows::core::Error) -> CaptureError {
    CaptureError::Os(format!("{context}: {e}"))
}

/// 当前进程是否在 Session 0（服务会话）。
pub fn is_session_zero() -> bool {
    current_session_id() == 0
}

/// 当前进程的会话 id（取不到时返回 u32::MAX）。
pub fn current_session_id() -> u32 {
    let mut session = u32::MAX;
    unsafe {
        let _ = ProcessIdToSessionId(GetCurrentProcessId(), &mut session);
    }
    session
}

/// 当前输入桌面的名称（`Default` = 正常桌面；`Winlogon` = 锁屏/UAC 等安全桌面）。
/// 进程所属窗口站名（如 `WinSta0`）。取不到返回 None。
pub fn process_station_name() -> Option<String> {
    let api = user32::api()?;
    let get_station = api.get_process_window_station?;
    const UOI_NAME: i32 = 2;
    unsafe {
        let station = get_station();
        if station == 0 {
            return None;
        }
        let mut buf = [0u16; 128];
        let mut needed = 0u32;
        let ok = (api.get_uoi)(
            station,
            UOI_NAME,
            buf.as_mut_ptr() as *mut c_void,
            (buf.len() * 2) as u32,
            &mut needed,
        ) != 0;
        ok.then(|| wide_to_string(&buf))
    }
}

/// 当前线程所属桌面名（如 `Default`）。取不到返回 None。
pub fn thread_desktop_name() -> Option<String> {
    let api = user32::api()?;
    const UOI_NAME: i32 = 2;
    unsafe {
        let get_thread_desktop = api.get_thread_desktop?;
        let thread_id = windows::Win32::System::Threading::GetCurrentThreadId();
        let desktop = get_thread_desktop(thread_id);
        if desktop == 0 {
            return None;
        }
        let mut buf = [0u16; 128];
        let mut needed = 0u32;
        let ok = (api.get_uoi)(
            desktop,
            UOI_NAME,
            buf.as_mut_ptr() as *mut c_void,
            (buf.len() * 2) as u32,
            &mut needed,
        ) != 0;
        ok.then(|| wide_to_string(&buf))
    }
}

pub fn input_desktop_name() -> Option<String> {
    let api = user32::api()?;
    const DESKTOP_READOBJECTS: u32 = 0x0001;
    const UOI_NAME: i32 = 2;
    unsafe {
        let desktop = (api.open_desktop)(0, 0, DESKTOP_READOBJECTS);
        if desktop == 0 {
            return None;
        }
        let mut buf = [0u16; 128];
        let mut needed = 0u32;
        let ok = (api.get_uoi)(
            desktop,
            UOI_NAME,
            buf.as_mut_ptr() as *mut c_void,
            (buf.len() * 2) as u32,
            &mut needed,
        ) != 0;
        (api.close_desktop)(desktop);
        ok.then(|| wide_to_string(&buf))
    }
}

struct RawOutput {
    adapter: IDXGIAdapter1,
    output: IDXGIOutput,
    info: DisplayInfo,
}

fn enumerate_raw() -> Result<Vec<RawOutput>, CaptureError> {
    let factory: IDXGIFactory1 =
        unsafe { CreateDXGIFactory1() }.map_err(|e| os_err("CreateDXGIFactory1", e))?;
    let mut result = Vec::new();
    let mut flat = 0u32;
    let mut a = 0u32;
    loop {
        let adapter = match unsafe { factory.EnumAdapters1(a) } {
            Ok(adapter) => adapter,
            Err(e) if e.code() == DXGI_ERROR_NOT_FOUND => break,
            Err(e) => return Err(os_err("EnumAdapters1", e)),
        };
        let adapter_name = unsafe { adapter.GetDesc1() }
            .map(|d| wide_to_string(&d.Description))
            .unwrap_or_default();
        let mut o = 0u32;
        loop {
            let output = match unsafe { adapter.EnumOutputs(o) } {
                Ok(output) => output,
                Err(e) if e.code() == DXGI_ERROR_NOT_FOUND => break,
                Err(e) => return Err(os_err("EnumOutputs", e)),
            };
            let desc =
                unsafe { output.GetDesc() }.map_err(|e| os_err("IDXGIOutput::GetDesc", e))?;
            if desc.AttachedToDesktop.as_bool() {
                let rect = desc.DesktopCoordinates;
                // Phase 4/Phase 1：IDXGIOutput6::GetDesc1 探测色彩空间，DisplayConfig 补充 ACM/SDR 白电平。
                let device_name = wide_to_string(&desc.DeviceName);
                let hdr = probe_hdr(&output, &device_name);
                result.push(RawOutput {
                    adapter: adapter.clone(),
                    output,
                    info: DisplayInfo {
                        index: flat,
                        adapter_index: a,
                        output_index: o,
                        name: device_name,
                        adapter_name: adapter_name.clone(),
                        width: (rect.right - rect.left).max(0) as u32,
                        height: (rect.bottom - rect.top).max(0) as u32,
                        x: rect.left,
                        y: rect.top,
                        rotation: rotation_degrees(desc.Rotation),
                        dpi_scale_percent: monitor_dpi_percent(desc.Monitor),
                        primary: monitor_primary(desc.Monitor),
                        hdr,
                    },
                });
                flat += 1;
            }
            o += 1;
        }
        a += 1;
    }
    Ok(result)
}

/// DisplayConfig 查询单台显示器的 ACM/HDR 与 SDR 白电平（失败返回 None，不阻断枚举）。
fn probe_display_config(gdi_name: &str) -> Option<(bool, bool, bool, Option<f32>)> {
    use windows::Win32::Devices::Display::*;
    const ERROR_SUCCESS: u32 = 0;
    let mut paths_n = 0u32;
    let mut modes_n = 0u32;
    let err =
        unsafe { GetDisplayConfigBufferSizes(QDC_ONLY_ACTIVE_PATHS, &mut paths_n, &mut modes_n) };
    if err.0 != ERROR_SUCCESS || paths_n == 0 {
        return None;
    }
    let mut paths = vec![DISPLAYCONFIG_PATH_INFO::default(); paths_n as usize];
    let mut modes = vec![DISPLAYCONFIG_MODE_INFO::default(); modes_n as usize];
    let err = unsafe {
        QueryDisplayConfig(
            QDC_ONLY_ACTIVE_PATHS,
            &mut paths_n,
            paths.as_mut_ptr(),
            &mut modes_n,
            modes.as_mut_ptr(),
            None,
        )
    };
    if err.0 != ERROR_SUCCESS {
        return None;
    }
    let want: Vec<u16> = gdi_name.encode_utf16().collect();
    for path in paths.iter().take(paths_n as usize) {
        let mut src = DISPLAYCONFIG_SOURCE_DEVICE_NAME::default();
        src.header.r#type = DISPLAYCONFIG_DEVICE_INFO_GET_SOURCE_NAME;
        src.header.size = std::mem::size_of::<DISPLAYCONFIG_SOURCE_DEVICE_NAME>() as u32;
        src.header.adapterId = path.sourceInfo.adapterId;
        src.header.id = path.sourceInfo.id;
        if unsafe { DisplayConfigGetDeviceInfo(&mut src.header) } != 0 {
            continue;
        }
        let got: Vec<u16> = src
            .viewGdiDeviceName
            .iter()
            .take_while(|&&c| c != 0)
            .copied()
            .collect();
        if got.len() != want.len()
            || !got
                .iter()
                .zip(want.iter())
                .all(|(a, b)| (*a as u32 | 0x20) == (*b as u32 | 0x20))
        {
            continue;
        }
        let mut adv = DISPLAYCONFIG_GET_ADVANCED_COLOR_INFO::default();
        adv.header.r#type = DISPLAYCONFIG_DEVICE_INFO_GET_ADVANCED_COLOR_INFO;
        adv.header.size = std::mem::size_of::<DISPLAYCONFIG_GET_ADVANCED_COLOR_INFO>() as u32;
        adv.header.adapterId = path.targetInfo.adapterId;
        adv.header.id = path.targetInfo.id;
        let adv_ok = unsafe { DisplayConfigGetDeviceInfo(&mut adv.header) } == 0;
        let bits = unsafe { adv.Anonymous.value };
        let supported = adv_ok && (bits & 1) != 0;
        let enabled = adv_ok && (bits & 2) != 0;
        let wide_color = adv_ok && (bits & 4) != 0;
        let mut white = DISPLAYCONFIG_SDR_WHITE_LEVEL::default();
        white.header.r#type = DISPLAYCONFIG_DEVICE_INFO_GET_SDR_WHITE_LEVEL;
        white.header.size = std::mem::size_of::<DISPLAYCONFIG_SDR_WHITE_LEVEL>() as u32;
        white.header.adapterId = path.targetInfo.adapterId;
        white.header.id = path.targetInfo.id;
        let sdr_white = (unsafe { DisplayConfigGetDeviceInfo(&mut white.header) } == 0
            && white.SDRWhiteLevel > 0)
            .then(|| white.SDRWhiteLevel as f32 * 80.0 / 1000.0);
        return Some((supported, enabled, wide_color, sdr_white));
    }
    None
}

/// HDR 探测：经 `IDXGIOutput6::GetDesc1` 读取色彩空间与亮度，再由 DisplayConfig
/// 补充 ACM 启用态与 SDR 白电平。任何失败都回退 SDR，绝不让枚举整体失败。
fn probe_hdr(output: &IDXGIOutput, gdi_name: &str) -> HdrDisplayInfo {
    let Ok(out6) = output.cast::<IDXGIOutput6>() else {
        return HdrDisplayInfo::sdr();
    };
    let Ok(desc) = (unsafe { out6.GetDesc1() }) else {
        return HdrDisplayInfo::sdr();
    };
    let mut info =
        HdrDisplayInfo::from_dxgi(desc.ColorSpace.0, desc.BitsPerColor, desc.MaxLuminance);
    info.min_luminance = desc.MinLuminance;
    info.max_full_frame_luminance = desc.MaxFullFrameLuminance;
    if let Some((supported, enabled, wide_color, sdr_white)) = probe_display_config(gdi_name) {
        info = info.with_advanced_color(supported, enabled, wide_color, sdr_white);
    }
    info
}

fn monitor_primary(monitor: HMONITOR) -> bool {
    let Some(api) = user32::api() else {
        return false;
    };
    let mut info = MONITORINFO {
        cbSize: std::mem::size_of::<MONITORINFO>() as u32,
        ..Default::default()
    };
    unsafe {
        (api.get_monitor_info)(monitor.0 as isize, &mut info) != 0
            && info.dwFlags & MONITORINFOF_PRIMARY != 0
    }
}

fn monitor_dpi_percent(monitor: HMONITOR) -> u32 {
    const MDT_EFFECTIVE_DPI: i32 = 0;
    let Some(get_dpi) = user32::api().and_then(|a| a.get_dpi_for_monitor) else {
        return 100;
    };
    let (mut x, mut y) = (0u32, 0u32);
    // HRESULT：S_OK = 0。
    let hr = unsafe { get_dpi(monitor.0 as isize, MDT_EFFECTIVE_DPI, &mut x, &mut y) };
    if hr == 0 && x > 0 {
        (x * 100 + 48) / 96
    } else {
        100
    }
}

/// Phase 1：探测指定窗口所在（或主）显示器的 HDR 状态；失败回退 SDR，不阻断。
pub fn hdr_info_for_window(hwnd: windows::Win32::Foundation::HWND) -> HdrDisplayInfo {
    use windows::Win32::Graphics::Gdi::{
        GetMonitorInfoW, MonitorFromWindow, MONITORINFOEXW, MONITOR_DEFAULTTONEAREST,
    };
    let mon = unsafe { MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST) };
    let mut mi = MONITORINFOEXW::default();
    mi.monitorInfo.cbSize = std::mem::size_of::<MONITORINFOEXW>() as u32;
    let ok = unsafe {
        GetMonitorInfoW(mon, &mut mi as *mut MONITORINFOEXW as *mut MONITORINFO).as_bool()
    };
    if !ok {
        return HdrDisplayInfo::sdr();
    }
    let want = wide_to_string(&mi.szDevice);
    if let Ok(raws) = enumerate_raw() {
        if let Some(found) = raws
            .into_iter()
            .find(|r| r.info.name.eq_ignore_ascii_case(&want))
        {
            return found.info.hdr;
        }
    }
    HdrDisplayInfo::sdr()
}

/// Phase 1：主显示器当前是否可用于 HDR 输出（握手前探测客户端 HDR 能力）。
pub fn primary_display_hdr_supported() -> bool {
    hdr_info_for_window(windows::Win32::Foundation::HWND::default()).is_hdr
}

/// 检查任意已接入显示器是否开启 HDR（允许主控窗口拖到副屏 HDR 显示器后启用透传）。
pub fn any_display_hdr_supported() -> bool {
    match enumerate_raw() {
        Ok(raws) if !raws.is_empty() => raws.iter().any(|r| r.info.hdr.is_hdr),
        _ => primary_display_hdr_supported(),
    }
}

/// 枚举接入桌面的显示器（序号稳定，按 DXGI 顺序）。
pub fn list_displays() -> Result<Vec<DisplayInfo>, CaptureError> {
    if is_session_zero() {
        return Err(CaptureError::NotInteractiveSession);
    }
    Ok(enumerate_raw()?.into_iter().map(|r| r.info).collect())
}

/// DXGI 输出暂时整体消失时（被控端是 RDP/虚拟显示会话，客户端断开或锁屏期间
/// `AttachedToDesktop = false`）用 Win32 实时显示器矩形合成占位显示器。
///
/// 目的：让被控服务在这段时间仍能**正常启动并保持监听**，由采集流水线的瞬态重试
/// 等待真实输出回来；而不是 host_start 直接报 `no_such_display` 让面板看起来
/// 「服务崩溃、永远拉不起来」。几何在 WinInputBackend 每次注入前会按实时布局刷新。
pub fn fallback_displays_from_win32() -> Vec<DisplayInfo> {
    enable_dpi_awareness();
    let mut rects = crate::win::input::enum_win32_monitor_rects();
    if rects.is_empty() {
        if let Some((x, y, w, h)) = crate::win::input::live_virtual_screen_bounds_pub() {
            rects.push((x, y, w, h));
        }
    }
    rects
        .into_iter()
        .enumerate()
        .map(|(i, (x, y, w, h))| DisplayInfo {
            index: i as u32,
            adapter_index: 0,
            output_index: i as u32,
            name: format!("\\\\.\\DISPLAY{}", i + 1),
            adapter_name: "Win32 fallback".into(),
            width: w.max(1),
            height: h.max(1),
            x,
            y,
            rotation: 0,
            dpi_scale_percent: 100,
            primary: i == 0,
            hdr: Default::default(),
        })
        .collect()
}

pub struct Capturer {
    gpu_enabled: bool,
    gpu_checked: bool,
    clean: Option<ID3D11Texture2D>,
    surface: Option<std::sync::Arc<ID3D11Texture2D>>,
    pool: Vec<std::sync::Arc<ID3D11Texture2D>>,
    display: DisplayInfo,
    device: ID3D11Device,
    context: ID3D11DeviceContext,
    duplication: IDXGIOutputDuplication,
    staging: Option<(
        ID3D11Texture2D,
        u32,
        u32,
        windows::Win32::Graphics::Dxgi::Common::DXGI_FORMAT,
    )>,
    frame: BgraFrame,
    /// Phase 4：HDR 显示器 10 位帧（`R10G10B10A2` 解包）；SDR 显示器恒为 `None`。
    frame10: Option<Rgba10Frame>,
    has_frame: bool,
    /// RD21.14：光标合成状态（形状缓冲 + 上次指针位置/可见性 + 未合成底帧）。
    pointer_shape: Vec<u8>,
    pointer_info: DXGI_OUTDUPL_POINTER_SHAPE_INFO,
    pointer_pos: windows::Win32::Foundation::POINT,
    pointer_visible: bool,
    base_frame: Vec<u8>,
    /// Phase 2：启用客户端本地硬件光标时跳过把光标烘烤进视频流，同时消除 GPU Map 停顿。
    hide_video_cursor: bool,
    pending_cursor: Option<crate::video::CursorShapeUpdate>,
    last_cursor_hash: u64,
    last_cursor_visible: Option<bool>,
    /// 上次检查输入桌面是否已切换的时刻（静止 `WAIT_TIMEOUT` 时用于检测 `Winlogon` ↔ `Default` 切换）。
    last_desktop_check: std::time::Instant,
}

/// FNV-1a 64-bit 哈希，用于去重光标 RGBA 像素避免重复发送大载荷。
fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

/// 将 DXGI 全部 3 种指针形状（Type 1 Monochrome / Type 2 Color / Type 4 Masked Color）
/// 统一解码为紧凑 RGBA8（width × real_height × 4）。纯函数，便于跨平台单测。
pub(crate) fn decode_dxgi_pointer_to_rgba(
    shape_type: u32,
    width: u32,
    height: u32,
    pitch: u32,
    raw: &[u8],
) -> Option<(u32, u32, Vec<u8>)> {
    if width == 0 || height == 0 || pitch == 0 || width > 256 || height > 512 {
        return None;
    }
    match shape_type {
        // DXGI_OUTDUPL_POINTER_SHAPE_TYPE_MONOCHROME (1)：上半 AND 掩码 + 下半 XOR 掩码（如 I-Beam / 缩放箭头）。
        1 => {
            let real_h = height / 2;
            if real_h == 0 || real_h > 256 {
                return None;
            }
            let min_bytes = (height as usize).saturating_mul(pitch as usize);
            if raw.len() < min_bytes {
                return None;
            }
            let w = width as usize;
            let h = real_h as usize;
            let mut out = vec![0u8; w * h * 4];
            let mut invert = vec![false; w * h];
            for y in 0..h {
                let and_row = y * pitch as usize;
                let xor_row = (y + h) * pitch as usize;
                for x in 0..w {
                    let byte_idx = x / 8;
                    let mask = 0x80u8 >> (x % 8);
                    let and_bit = (raw[and_row + byte_idx] & mask) != 0;
                    let xor_bit = (raw[xor_row + byte_idx] & mask) != 0;
                    let dst = (y * w + x) * 4;
                    match (and_bit, xor_bit) {
                        (true, false) => {
                            // 透明
                        }
                        (false, false) => {
                            out[dst..dst + 4].copy_from_slice(&[0, 0, 0, 255]);
                        }
                        (false, true) => {
                            out[dst..dst + 4].copy_from_slice(&[255, 255, 255, 255]);
                        }
                        (true, true) => {
                            // 反色像素（I-Beam / 十字线）：深色主体 + 下方补 1px 柔和白描边，暗/亮底均清晰可见。
                            out[dst..dst + 4].copy_from_slice(&[18, 22, 32, 255]);
                            invert[y * w + x] = true;
                        }
                    }
                }
            }
            for y in 0..h {
                for x in 0..w {
                    if !invert[y * w + x] {
                        continue;
                    }
                    for dy in -1i32..=1 {
                        for dx in -1i32..=1 {
                            let nx = x as i32 + dx;
                            let ny = y as i32 + dy;
                            if nx >= 0 && nx < w as i32 && ny >= 0 && ny < h as i32 {
                                let ni = (ny as usize * w + nx as usize) * 4;
                                if out[ni + 3] == 0 {
                                    out[ni..ni + 4].copy_from_slice(&[255, 255, 255, 225]);
                                }
                            }
                        }
                    }
                }
            }
            Some((width, real_h, out))
        }
        // DXGI_OUTDUPL_POINTER_SHAPE_TYPE_COLOR (2)：32-bit BGRA -> RGBA。
        2 => {
            let min_bytes = (height as usize).saturating_mul(pitch as usize);
            if raw.len() < min_bytes || (pitch as usize) < (width as usize) * 4 {
                return None;
            }
            let w = width as usize;
            let h = height as usize;
            let mut out = vec![0u8; w * h * 4];
            for y in 0..h {
                let row_off = y * pitch as usize;
                for x in 0..w {
                    let si = row_off + x * 4;
                    let di = (y * w + x) * 4;
                    out[di] = raw[si + 2];
                    out[di + 1] = raw[si + 1];
                    out[di + 2] = raw[si];
                    out[di + 3] = raw[si + 3];
                }
            }
            Some((width, height, out))
        }
        // DXGI_OUTDUPL_POINTER_SHAPE_TYPE_MASKED_COLOR (4)：Alpha==0 不透明 BGRA，Alpha!=0 异或/透明。
        4 => {
            let min_bytes = (height as usize).saturating_mul(pitch as usize);
            if raw.len() < min_bytes || (pitch as usize) < (width as usize) * 4 {
                return None;
            }
            let w = width as usize;
            let h = height as usize;
            let mut out = vec![0u8; w * h * 4];
            for y in 0..h {
                let row_off = y * pitch as usize;
                for x in 0..w {
                    let si = row_off + x * 4;
                    let di = (y * w + x) * 4;
                    let (b, g, r, a) = (raw[si], raw[si + 1], raw[si + 2], raw[si + 3]);
                    if a == 0 {
                        out[di..di + 4].copy_from_slice(&[r, g, b, 255]);
                    } else if r != 0 || g != 0 || b != 0 {
                        out[di..di + 4].copy_from_slice(&[255 - r, 255 - g, 255 - b, 255]);
                    }
                }
            }
            Some((width, height, out))
        }
        _ => None,
    }
}

/// 把颜色光标（BGRA+alpha）按 alpha 混合到 BGRA 帧上（原点为光标左上角，自动裁剪）。
/// 返回是否实际画上了像素。纯函数，便于单测。
fn blend_cursor(
    dst: &mut [u8],
    frame_w: u32,
    frame_h: u32,
    shape: &[u8],
    info: &DXGI_OUTDUPL_POINTER_SHAPE_INFO,
    origin_x: i32,
    origin_y: i32,
) -> bool {
    if info.Width == 0 || info.Height == 0 || info.Pitch == 0 || frame_w == 0 || frame_h == 0 {
        return false;
    }
    let mut drew = false;
    for sy in 0..info.Height as i32 {
        let dy = origin_y + sy;
        if dy < 0 || dy >= frame_h as i32 {
            continue;
        }
        let row_off = sy as usize * info.Pitch as usize;
        for sx in 0..info.Width as i32 {
            let dx = origin_x + sx;
            if dx < 0 || dx >= frame_w as i32 {
                continue;
            }
            let si = row_off + sx as usize * 4;
            if si + 3 >= shape.len() {
                continue;
            }
            let a = shape[si + 3] as u32;
            if a == 0 {
                continue;
            }
            let di = (dy as usize * frame_w as usize + dx as usize) * 4;
            if di + 3 >= dst.len() {
                continue;
            }
            for c in 0..3 {
                let s = shape[si + c] as u32;
                let d = dst[di + c] as u32;
                dst[di + c] = ((s * a + d * (255 - a)) / 255) as u8;
            }
            dst[di + 3] = 255;
            drew = true;
        }
    }
    drew
}

// D3D11 设备在本项目里只在采集线程使用；`Send` 让线程创建后可移动所有权。
unsafe impl Send for Capturer {}

impl Capturer {
    pub fn new(display_index: u32) -> Result<Self, CaptureError> {
        if is_session_zero() {
            return Err(CaptureError::NotInteractiveSession);
        }
        // SYSTEM 登录代理模式下，先让采集线程附着到当前输入桌面（Default 或 Winlogon），
        // 再创建 D3D 设备与 DuplicateOutput，否则在锁屏/登录界面会被拒。
        let is_system = crate::win::session::current_process_is_system();
        if is_system && !crate::win::input::ensure_capture_thread_desktop() {
            return Err(CaptureError::AccessLost);
        }
        let raw = enumerate_raw()?
            .into_iter()
            .find(|r| r.info.index == display_index)
            .ok_or(CaptureError::NoSuchDisplay(display_index))?;

        let mut device: Option<ID3D11Device> = None;
        let mut context: Option<ID3D11DeviceContext> = None;
        unsafe {
            D3D11CreateDevice(
                Some(&raw.adapter.cast()?),
                D3D_DRIVER_TYPE_UNKNOWN,
                HMODULE::default(),
                D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                None,
                D3D11_SDK_VERSION,
                Some(&mut device),
                None,
                Some(&mut context),
            )
        }
        .map_err(|e| {
            let code = e.code();
            if is_system
                && (code == E_ACCESSDENIED
                    || code == DXGI_ERROR_ACCESS_LOST
                    || code == DXGI_ERROR_DEVICE_REMOVED
                    || code == DXGI_ERROR_DEVICE_RESET
                    || code == DXGI_ERROR_SESSION_DISCONNECTED
                    || code == DXGI_ERROR_UNSUPPORTED)
            {
                CaptureError::AccessLost
            } else {
                os_err("D3D11CreateDevice", e)
            }
        })?;
        let device = device.ok_or_else(|| CaptureError::Os("D3D11 device missing".into()))?;
        let context = context.ok_or_else(|| CaptureError::Os("D3D11 context missing".into()))?;

        let output1: IDXGIOutput1 = raw
            .output
            .cast()
            .map_err(|e| os_err("IDXGIOutput1 cast", e))?;
        // HDR 显示器优先 DuplicateOutput1 请求 FP16 scRGB 桌面纹理（DWM 高级颜色合成输出）；
        // 系统/显卡不支持时回退经典 DuplicateOutput（SDR BGRA8，HDR→SDR 由 DWM 完成）。
        let dup_err = |e: windows::core::Error| {
            let code = e.code();
            // 桌面切换 / DWM 重建瞬间 DuplicateOutput 会短暂返回 DXGI_ERROR_UNSUPPORTED / DEVICE_REMOVED / DEVICE_RESET。
            let transient_access_lost = code == DXGI_ERROR_DEVICE_REMOVED
                || code == DXGI_ERROR_DEVICE_RESET
                || (is_system
                    && (code == E_ACCESSDENIED
                        || code == DXGI_ERROR_SESSION_DISCONNECTED
                        || code == DXGI_ERROR_UNSUPPORTED))
                || (code == DXGI_ERROR_UNSUPPORTED
                    && input_desktop_name().is_none_or(|n| !n.eq_ignore_ascii_case("default")));
            if transient_access_lost {
                CaptureError::AccessLost
            } else if code == E_ACCESSDENIED {
                CaptureError::SecureDesktop(
                    input_desktop_name().unwrap_or_else(|| "input desktop unavailable".into()),
                )
            } else if code == DXGI_ERROR_NOT_CURRENTLY_AVAILABLE {
                CaptureError::Busy("too many desktop duplications for this output".into())
            } else if code == DXGI_ERROR_SESSION_DISCONNECTED {
                CaptureError::NotInteractiveSession
            } else {
                os_err("DuplicateOutput", e)
            }
        };
        let duplication = if raw.info.hdr.is_hdr {
            let fp16 = raw.output.cast::<IDXGIOutput5>().ok().and_then(|o5| {
                unsafe { o5.DuplicateOutput1(&device, 0, &[DXGI_FORMAT_R16G16B16A16_FLOAT]) }.ok()
            });
            match fp16 {
                Some(d) => Some(d),
                None => Some(unsafe { output1.DuplicateOutput(&device) }.map_err(dup_err)?),
            }
        } else {
            Some(unsafe { output1.DuplicateOutput(&device) }.map_err(dup_err)?)
        }
        .expect("duplication selected");

        let desc = unsafe { duplication.GetDesc() };
        let (w, h) = (desc.ModeDesc.Width, desc.ModeDesc.Height);
        let hdr = raw.info.hdr;
        Ok(Self {
            display: raw.info,
            gpu_enabled: false,
            gpu_checked: false,
            clean: None,
            surface: None,
            pool: Vec::new(),
            device,
            context,
            duplication,
            staging: None,
            frame: BgraFrame::new(w, h).with_hdr(hdr),
            frame10: None,
            has_frame: false,
            pointer_shape: Vec::new(),
            pointer_info: DXGI_OUTDUPL_POINTER_SHAPE_INFO::default(),
            pointer_pos: windows::Win32::Foundation::POINT::default(),
            pointer_visible: false,
            base_frame: Vec::new(),
            hide_video_cursor: false,
            pending_cursor: None,
            last_cursor_hash: 0,
            last_cursor_visible: None,
            last_desktop_check: std::time::Instant::now(),
        })
    }

    pub fn display(&self) -> &DisplayInfo {
        &self.display
    }

    /// 最近一次成功采集的画面（尚无画面时尺寸有效但全黑）。
    pub fn frame(&self) -> &BgraFrame {
        &self.frame
    }

    /// Phase 4：最近一次成功采集的 10 位画面（仅 HDR 显示器非空）。
    pub fn frame10(&self) -> Option<&Rgba10Frame> {
        self.frame10.as_ref()
    }

    pub fn has_frame(&self) -> bool {
        self.has_frame
    }

    /// 等待最多 `timeout_ms` 获取新画面。
    pub fn next_frame(&mut self, timeout_ms: u32) -> Result<FrameStatus, CaptureError> {
        let mut info = DXGI_OUTDUPL_FRAME_INFO::default();
        let mut resource: Option<IDXGIResource> = None;
        match unsafe {
            self.duplication
                .AcquireNextFrame(timeout_ms, &mut info, &mut resource)
        } {
            Ok(()) => {}
            Err(e) if e.code() == DXGI_ERROR_WAIT_TIMEOUT => {
                // SYSTEM 代理在隐藏的 Winlogon 桌面上可能持续收到 WAIT_TIMEOUT 而不会触发 ACCESS_LOST；
                // 低频自检线程桌面与当前输入桌面，发生切换立即触发重建（并在新线程上重附着）。
                if crate::win::session::current_process_is_system()
                    && self.last_desktop_check.elapsed() >= std::time::Duration::from_millis(250)
                {
                    self.last_desktop_check = std::time::Instant::now();
                    if let (Some(inp), Some(thr)) = (input_desktop_name(), thread_desktop_name()) {
                        if !inp.eq_ignore_ascii_case(&thr) {
                            crate::log_diag(&format!(
                                "[rd-capture] desktop switched while idle ({thr} -> {inp}), recreating duplication"
                            ));
                            return Err(CaptureError::AccessLost);
                        }
                    }
                }
                // 静止桌面首次连接时 DXGI 不会主动吐帧：用动态 GDI 抓一次初始画面，
                // 避免 Viewer 无限等待首帧（RD2 真机实测发现）。
                if !self.has_frame && self.grab_initial_gdi_frame() {
                    self.has_frame = true;
                    return Ok(FrameStatus::Fresh);
                }
                return Ok(FrameStatus::Unchanged);
            }
            Err(e) if e.code() == DXGI_ERROR_ACCESS_LOST => {
                // 锁屏 / UAC 时会反复 ACCESS_LOST：普通令牌上报 SecureDesktop，
                // SYSTEM 代理可直接重绑 Winlogon/Default 桌面并重建采集源。
                let is_system = crate::win::session::current_process_is_system();
                return Err(match input_desktop_name() {
                    Some(name)
                        if is_system
                            && (name.eq_ignore_ascii_case("winlogon")
                                || name.eq_ignore_ascii_case("default")) =>
                    {
                        CaptureError::AccessLost
                    }
                    Some(name) if !name.eq_ignore_ascii_case("default") => {
                        CaptureError::SecureDesktop(name)
                    }
                    None => CaptureError::SecureDesktop("input desktop unavailable".into()),
                    _ => CaptureError::AccessLost,
                });
            }
            Err(e)
                if e.code() == DXGI_ERROR_DEVICE_REMOVED || e.code() == DXGI_ERROR_DEVICE_RESET =>
            {
                return Err(CaptureError::AccessLost)
            }
            Err(e) if e.code() == DXGI_ERROR_SESSION_DISCONNECTED => {
                if crate::win::session::current_process_is_system() {
                    return Err(CaptureError::AccessLost);
                }
                return Err(CaptureError::NotInteractiveSession);
            }
            Err(e) => return Err(os_err("AcquireNextFrame", e)),
        }

        // 仅光标移动 / 元数据更新：LastPresentTime == 0，桌面像素没变。
        // 真实 DXGI 帧（非 GDI 兜底）到达后清除占位标记。
        self.frame.gdi_fallback = false;
        let pixels_changed = info.LastPresentTime != 0;
        let copied = match (pixels_changed, resource) {
            (true, Some(res)) if self.gpu_enabled => {
                if let Err(err) = self.save_texture(&res) {
                    eprintln!("D3D11 capture fallback: {err}");
                    self.gpu_enabled = false;
                    self.clean = None;
                    self.surface = None;
                    self.copy_to_cpu(&res)
                } else {
                    Ok(())
                }
            }
            (true, Some(res)) => self.copy_to_cpu(&res),
            _ => Ok(()),
        };
        // RD21.14：指针更新（位置/形状变化时合成颜色光标并按 Fresh 出帧——否则鼠标移动
        // 在画面里完全不可见，体感像输入失效）。形状查询必须在 ReleaseFrame 之前。
        let mut pointer_changed = false;
        if info.LastMouseUpdateTime != 0 {
            let new_pos = info.PointerPosition.Position;
            let new_vis = info.PointerPosition.Visible.as_bool();
            if new_vis != self.pointer_visible || new_pos != self.pointer_pos {
                pointer_changed = true;
            }
            self.pointer_pos = new_pos;
            self.pointer_visible = new_vis;
            if info.PointerShapeBufferSize > 0 {
                if self.pointer_shape.len() < info.PointerShapeBufferSize as usize {
                    self.pointer_shape
                        .resize(info.PointerShapeBufferSize as usize, 0);
                }
                let mut required = 0u32;
                let mut shape_info = DXGI_OUTDUPL_POINTER_SHAPE_INFO::default();
                let shape_res = unsafe {
                    self.duplication.GetFramePointerShape(
                        info.PointerShapeBufferSize,
                        self.pointer_shape.as_mut_ptr() as *mut _,
                        &mut required,
                        &mut shape_info,
                    )
                };
                if shape_res.is_ok() {
                    self.pointer_info = shape_info;
                    pointer_changed = true;
                    // 解码全部 3 种 DXGI 光标并缓存待发给支持客户端硬件光标的 Viewer。
                    if let Some((cw, ch, rgba)) = decode_dxgi_pointer_to_rgba(
                        shape_info.Type,
                        shape_info.Width,
                        shape_info.Height,
                        shape_info.Pitch,
                        &self.pointer_shape[..(required as usize).min(self.pointer_shape.len())],
                    ) {
                        // 忽略全透明空白光标位图，避免主控端光标突然消失。
                        if rgba.as_chunks::<4>().0.iter().any(|px| px[3] >= 16) {
                            let hash = fnv1a_64(&rgba);
                            let send_pixels = hash != self.last_cursor_hash;
                            self.last_cursor_hash = hash;
                            self.last_cursor_visible = Some(self.pointer_visible);
                            self.pending_cursor = Some(crate::video::CursorShapeUpdate {
                                visible: self.pointer_visible,
                                shape_hash: hash,
                                width: cw,
                                height: ch,
                                hotspot_x: shape_info.HotSpot.x,
                                hotspot_y: shape_info.HotSpot.y,
                                rgba: send_pixels.then_some(rgba),
                            });
                        }
                    }
                }
            } else if self.last_cursor_visible != Some(self.pointer_visible) {
                self.last_cursor_visible = Some(self.pointer_visible);
                let real_h = if self.pointer_info.Type == 1 {
                    self.pointer_info.Height / 2
                } else {
                    self.pointer_info.Height
                };
                self.pending_cursor = Some(crate::video::CursorShapeUpdate {
                    visible: self.pointer_visible,
                    shape_hash: self.last_cursor_hash,
                    width: self.pointer_info.Width,
                    height: real_h,
                    hotspot_x: self.pointer_info.HotSpot.x,
                    hotspot_y: self.pointer_info.HotSpot.y,
                    rgba: None,
                });
            }
        }
        let released = unsafe { self.duplication.ReleaseFrame() };
        copied?;
        if let Err(e) = released {
            if e.code() == DXGI_ERROR_ACCESS_LOST {
                return Err(CaptureError::AccessLost);
            }
            return Err(os_err("ReleaseFrame", e));
        }
        // 客户端本地硬件光标模式下，仅光标移动不触发多余视频帧编码与 GPU Map。
        let video_needs_pointer = !self.hide_video_cursor && pointer_changed;
        if self.clean.is_some() && (pixels_changed || video_needs_pointer) {
            self.has_frame = true;
            if self.compose_surface().is_ok() {
                return Ok(FrameStatus::Fresh);
            }
            self.restore_cpu()?;
        }
        if pixels_changed {
            self.has_frame = true;
            // 存底帧（未合成光标的干净副本），指针单独更新时从底帧重绘避免残影。
            self.base_frame = self.frame.data.clone();
        }
        let mut drew_pointer = false;
        // 仅在未启用客户端本地光标时把光标烘烤进视频帧（旧端 / 相对模式 / 仅查看模式回退）。
        if !self.hide_video_cursor && self.has_frame && (pixels_changed || pointer_changed) {
            let will_draw = self.pointer_visible && self.pointer_info.Type == 2;
            if will_draw {
                if !pixels_changed
                    && self.base_frame.len() == self.frame.data.len()
                    && !self.base_frame.is_empty()
                {
                    self.frame.data.copy_from_slice(&self.base_frame);
                }
                // DXGI PointerPosition 本身已相对于当前输出左上角，绝不能再减 display.x/y（修复副屏偏移）。
                let origin_x = self.pointer_pos.x;
                let origin_y = self.pointer_pos.y;
                drew_pointer = blend_cursor(
                    &mut self.frame.data,
                    self.frame.width,
                    self.frame.height,
                    &self.pointer_shape,
                    &self.pointer_info,
                    origin_x,
                    origin_y,
                );
            } else if !pixels_changed && pointer_changed {
                // 变不可见/非彩色：恢复底帧擦除旧光标，按 Fresh 出帧。
                if self.base_frame.len() == self.frame.data.len() && !self.base_frame.is_empty() {
                    self.frame.data.copy_from_slice(&self.base_frame);
                    drew_pointer = true;
                }
            }
        }
        if pixels_changed || drew_pointer {
            self.has_frame = true;
            Ok(FrameStatus::Fresh)
        } else {
            Ok(FrameStatus::Unchanged)
        }
    }

    fn save_texture(&mut self, res: &IDXGIResource) -> Result<(), CaptureError> {
        let t: ID3D11Texture2D = res.cast()?;
        unsafe {
            let mut desc = D3D11_TEXTURE2D_DESC::default();
            t.GetDesc(&mut desc);
            if desc.Width != self.frame.width || desc.Height != self.frame.height {
                return Err(CaptureError::AccessLost);
            }
            // 格式/尺寸变化（如运行期切换 HDR）时重建缓存纹理与纹理池，避免跨格式 CopyResource 静默丢帧。
            let need_recreate = match self.clean.as_ref() {
                Some(clean) => {
                    let mut cd = D3D11_TEXTURE2D_DESC::default();
                    clean.GetDesc(&mut cd);
                    cd.Width != desc.Width || cd.Height != desc.Height || cd.Format != desc.Format
                }
                None => true,
            };
            if need_recreate {
                self.clean = None;
                self.surface = None;
                self.pool.clear();
                desc.BindFlags = (windows::Win32::Graphics::Direct3D11::D3D11_BIND_RENDER_TARGET.0
                    | windows::Win32::Graphics::Direct3D11::D3D11_BIND_SHADER_RESOURCE.0)
                    as u32;
                desc.MiscFlags = 0;
                self.device
                    .CreateTexture2D(&desc, None, Some(&mut self.clean))?;
            }
            self.context.CopyResource(self.clean.as_ref().unwrap(), &t);
        }
        Ok(())
    }

    fn compose_surface(&mut self) -> Result<(), CaptureError> {
        use windows::Win32::Graphics::Direct3D11::*;
        let clean = self.clean.as_ref().unwrap();
        self.surface = None;
        let mut desc = D3D11_TEXTURE2D_DESC::default();
        unsafe { clean.GetDesc(&mut desc) };
        let dst = if let Some(t) = self.pool.iter().find(|t| {
            if std::sync::Arc::strong_count(t) != 1 {
                return false;
            }
            let mut td = D3D11_TEXTURE2D_DESC::default();
            unsafe { t.GetDesc(&mut td) };
            td.Width == desc.Width
                && td.Height == desc.Height
                && td.Format == desc.Format
                && td.BindFlags == desc.BindFlags
        }) {
            t.clone()
        } else {
            let mut t = None;
            unsafe { self.device.CreateTexture2D(&desc, None, Some(&mut t))? };
            let t = std::sync::Arc::new(t.unwrap());
            if self.pool.len() < 6 {
                self.pool.push(t.clone());
            }
            t
        };
        unsafe { self.context.CopyResource(&*dst, clean) };
        // HDR/FP16/R10 表面不能按 BGRA8 做 CPU 光标合成；交给客户端本地硬件光标路径，
        // 未启用时保持原始表面（绝不把 8 位像素写进 10/16 位纹理）。
        if desc.Format != windows::Win32::Graphics::Dxgi::Common::DXGI_FORMAT_B8G8R8A8_UNORM {
            self.surface = Some(dst);
            return Ok(());
        }
        // 启用客户端本地硬件光标时彻底跳过 GPU Map(READ) + CPU 光标合成（消除每帧管线停顿）。
        if !self.hide_video_cursor && self.pointer_visible && self.pointer_info.Type == 2 {
            let x = self.pointer_pos.x;
            let y = self.pointer_pos.y;
            let l = x.max(0) as u32;
            let top = y.max(0) as u32;
            let r = x.saturating_add_unsigned(self.pointer_info.Width).max(0) as u32;
            let b = y.saturating_add_unsigned(self.pointer_info.Height).max(0) as u32;
            let w = r.min(desc.Width).saturating_sub(l);
            let h = b.min(desc.Height).saturating_sub(top);
            if w > 0 && h > 0 {
                let region = D3D11_BOX {
                    left: l,
                    top,
                    front: 0,
                    right: l + w,
                    bottom: top + h,
                    back: 1,
                };
                desc.Width = w;
                desc.Height = h;
                desc.BindFlags = 0;
                desc.Usage = D3D11_USAGE_STAGING;
                desc.CPUAccessFlags = D3D11_CPU_ACCESS_READ.0 as u32;
                let mut tmp = None;
                let mut pixels = vec![0u8; (w * h * 4) as usize];
                unsafe {
                    self.device.CreateTexture2D(&desc, None, Some(&mut tmp))?;
                    let tmp = tmp.unwrap();
                    self.context
                        .CopySubresourceRegion(&tmp, 0, 0, 0, 0, clean, 0, Some(&region));
                    let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
                    self.context
                        .Map(&tmp, 0, D3D11_MAP_READ, 0, Some(&mut mapped))?;
                    for (i, row) in pixels.chunks_exact_mut(w as usize * 4).enumerate() {
                        std::ptr::copy_nonoverlapping(
                            mapped.pData.cast::<u8>().add(i * mapped.RowPitch as usize),
                            row.as_mut_ptr(),
                            row.len(),
                        );
                    }
                    self.context.Unmap(&tmp, 0);
                    blend_cursor(
                        &mut pixels,
                        w,
                        h,
                        &self.pointer_shape,
                        &self.pointer_info,
                        x - l as i32,
                        y - top as i32,
                    );
                    self.context.UpdateSubresource(
                        &*dst,
                        0,
                        Some(&region),
                        pixels.as_ptr().cast(),
                        w * 4,
                        0,
                    );
                }
            }
        }
        self.surface = Some(dst);
        Ok(())
    }

    fn restore_cpu(&mut self) -> Result<(), CaptureError> {
        self.gpu_enabled = false;
        self.surface = None;
        self.pool.clear();
        if let Some(t) = self.clean.take() {
            self.copy_to_cpu(&t.cast()?)?;
            self.base_frame.clone_from(&self.frame.data);
            if !self.hide_video_cursor && self.pointer_visible && self.pointer_info.Type == 2 {
                blend_cursor(
                    &mut self.frame.data,
                    self.frame.width,
                    self.frame.height,
                    &self.pointer_shape,
                    &self.pointer_info,
                    self.pointer_pos.x,
                    self.pointer_pos.y,
                );
            }
        }
        Ok(())
    }

    fn copy_to_cpu(&mut self, resource: &IDXGIResource) -> Result<(), CaptureError> {
        let texture: ID3D11Texture2D = resource
            .cast()
            .map_err(|e| os_err("resource is not a texture", e))?;
        let mut desc = D3D11_TEXTURE2D_DESC::default();
        unsafe { texture.GetDesc(&mut desc) };

        let reusable = matches!(&self.staging, Some((_, w, h, f)) if *w == desc.Width && *h == desc.Height && *f == desc.Format);
        if !reusable {
            let staging_desc = D3D11_TEXTURE2D_DESC {
                Width: desc.Width,
                Height: desc.Height,
                MipLevels: 1,
                ArraySize: 1,
                Format: desc.Format,
                SampleDesc: DXGI_SAMPLE_DESC {
                    Count: 1,
                    Quality: 0,
                },
                Usage: D3D11_USAGE_STAGING,
                BindFlags: 0,
                CPUAccessFlags: D3D11_CPU_ACCESS_READ.0 as u32,
                MiscFlags: 0,
            };
            let mut staging: Option<ID3D11Texture2D> = None;
            unsafe {
                self.device
                    .CreateTexture2D(&staging_desc, None, Some(&mut staging))
            }
            .map_err(|e| os_err("CreateTexture2D(staging)", e))?;
            let staging =
                staging.ok_or_else(|| CaptureError::Os("staging texture missing".into()))?;
            self.staging = Some((staging, desc.Width, desc.Height, desc.Format));
            self.frame = BgraFrame::new(desc.Width, desc.Height).with_hdr(self.display.hdr);
            self.frame.scrgb = None;
            self.frame10 = None;
        }
        let (staging, _, _, _) = self.staging.as_ref().expect("staging allocated");
        unsafe { self.context.CopyResource(staging, &texture) };

        let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
        unsafe {
            self.context
                .Map(staging, 0, D3D11_MAP_READ, 0, Some(&mut mapped))
        }
        .map_err(|e| os_err("Map(staging)", e))?;
        if mapped.pData.is_null() {
            unsafe { self.context.Unmap(staging, 0) };
            return Err(CaptureError::Os("Map(staging) returned null".into()));
        }
        let width = desc.Width as usize;
        let height = desc.Height as usize;
        if desc.Format == DXGI_FORMAT_R16G16B16A16_FLOAT {
            // scRGB FP16：RGBA half（8 字节/像素）。保留原始线性数据给 GPU/CPU HDR 转换；
            // frame.data 同步一份 8 位近似供光标合成与旧路径状态显示。
            let row_bytes = width * 8;
            let pitch = mapped.RowPitch as usize;
            if self
                .frame
                .scrgb
                .as_ref()
                .is_none_or(|f| f.width != desc.Width || f.height != desc.Height)
            {
                self.frame.scrgb = Some(ScRgbFrame::new(desc.Width, desc.Height));
            }
            self.frame10 = None;
            for y in 0..height {
                let src = unsafe {
                    std::slice::from_raw_parts(
                        (mapped.pData as *const u8).add(y * pitch),
                        row_bytes,
                    )
                };
                {
                    let sc = self.frame.scrgb.as_mut().expect("scrgb allocated");
                    for x in 0..width {
                        let p = x * 8;
                        // DXGI_FORMAT_R16G16B16A16_FLOAT 内存顺序为 [R, G, B, A]。
                        let r = u16::from_le_bytes([src[p], src[p + 1]]);
                        let g = u16::from_le_bytes([src[p + 2], src[p + 3]]);
                        let b = u16::from_le_bytes([src[p + 4], src[p + 5]]);
                        let a = u16::from_le_bytes([src[p + 6], src[p + 7]]);
                        let o = (y * width + x) * 4;
                        sc.data[o] = r;
                        sc.data[o + 1] = g;
                        sc.data[o + 2] = b;
                        sc.data[o + 3] = a;
                        let d = (y * width + x) * 4;
                        let conv = |h: u16| -> u8 {
                            (crate::video::half_to_f32(h).clamp(0.0, 1.0) * 255.0 + 0.5) as u8
                        };
                        self.frame.data[d] = conv(b);
                        self.frame.data[d + 1] = conv(g);
                        self.frame.data[d + 2] = conv(r);
                        self.frame.data[d + 3] = 255;
                    }
                }
            }
        } else if desc.Format == DXGI_FORMAT_R10G10B10A2_UNORM {
            // R10G10B10A2 源逐行压紧后解包到 frame10；同时填 8 位近似。
            let row_bytes = width * 4;
            let pitch = mapped.RowPitch as usize;
            if self
                .frame10
                .as_ref()
                .is_none_or(|f| f.width != desc.Width || f.height != desc.Height)
            {
                self.frame10 = Some(Rgba10Frame::new(desc.Width, desc.Height));
            }
            self.frame.scrgb = None;
            let mut packed = vec![0u8; width * height * 4];
            for y in 0..height {
                let src = unsafe {
                    std::slice::from_raw_parts(
                        (mapped.pData as *const u8).add(y * pitch),
                        row_bytes,
                    )
                };
                packed[y * row_bytes..(y + 1) * row_bytes].copy_from_slice(src);
                let dst = &mut self.frame.data[y * row_bytes..(y + 1) * row_bytes];
                for (d, s) in dst
                    .as_chunks_mut::<4>()
                    .0
                    .iter_mut()
                    .zip(src.as_chunks::<4>().0)
                {
                    let v = u32::from_le_bytes([s[0], s[1], s[2], s[3]]);
                    let r8 = ((v & 0x3FF) >> 2) as u8;
                    let g8 = (((v >> 10) & 0x3FF) >> 2) as u8;
                    let b8 = (((v >> 20) & 0x3FF) >> 2) as u8;
                    d[0] = b8;
                    d[1] = g8;
                    d[2] = r8;
                    d[3] = 255;
                }
            }
            if let Some(f10) = self.frame10.as_mut() {
                let _ = f10.unpack_r10g10b10a2(&packed);
            }
        } else {
            let row_bytes = width * 4;
            let pitch = mapped.RowPitch as usize;
            if self.frame.scrgb.is_some() {
                self.frame.scrgb = None;
            }
            if self.frame10.is_some() {
                self.frame10 = None;
            }
            for y in 0..height {
                // SAFETY: Map 保证 `pData` 起 `RowPitch * Height` 字节可读，直到 Unmap。
                let src = unsafe {
                    std::slice::from_raw_parts(
                        (mapped.pData as *const u8).add(y * pitch),
                        row_bytes,
                    )
                };
                self.frame.data[y * row_bytes..(y + 1) * row_bytes].copy_from_slice(src);
            }
        }
        unsafe { self.context.Unmap(staging, 0) };
        Ok(())
    }

    /// 静止桌面兜底：用运行时动态加载的 GDI 抓取当前显示器区域作为初始 BGRA 帧。
    fn grab_initial_gdi_frame(&mut self) -> bool {
        #[repr(C)]
        struct BitmapInfoHeader {
            bi_size: u32,
            bi_width: i32,
            bi_height: i32,
            bi_planes: u16,
            bi_bit_count: u16,
            bi_compression: u32,
            bi_size_image: u32,
            bi_x_pels_per_meter: i32,
            bi_y_pels_per_meter: i32,
            bi_clr_used: u32,
            bi_clr_important: u32,
        }
        const SRCCOPY: u32 = 0x00CC_0020;
        const DIB_RGB_COLORS: u32 = 0;

        let Some(gdi) = user32::api().and_then(|a| a.gdi.as_ref()) else {
            return false;
        };
        let (w, h) = (self.display.width, self.display.height);
        if w == 0 || h == 0 {
            return false;
        }
        unsafe {
            let screen_dc = (gdi.get_dc)(0);
            if screen_dc == 0 {
                return false;
            }
            let mem_dc = (gdi.create_compat_dc)(screen_dc);
            if mem_dc == 0 {
                (gdi.release_dc)(0, screen_dc);
                return false;
            }
            let bmp = (gdi.create_compat_bmp)(screen_dc, w as i32, h as i32);
            if bmp == 0 {
                (gdi.delete_dc)(mem_dc);
                (gdi.release_dc)(0, screen_dc);
                return false;
            }
            let old = (gdi.select_obj)(mem_dc, bmp);
            let blt_ok = (gdi.bit_blt)(
                mem_dc,
                0,
                0,
                w as i32,
                h as i32,
                screen_dc,
                self.display.x,
                self.display.y,
                SRCCOPY,
            ) != 0;
            let mut ok = false;
            if blt_ok {
                if self.frame.width != w || self.frame.height != h {
                    self.frame = BgraFrame::new(w, h).with_hdr(self.display.hdr);
                    self.frame.scrgb = None;
                }
                self.frame.gdi_fallback = true;
                let mut bih = BitmapInfoHeader {
                    bi_size: std::mem::size_of::<BitmapInfoHeader>() as u32,
                    bi_width: w as i32,
                    bi_height: -(h as i32), // top-down BGRA
                    bi_planes: 1,
                    bi_bit_count: 32,
                    bi_compression: 0,
                    bi_size_image: 0,
                    bi_x_pels_per_meter: 0,
                    bi_y_pels_per_meter: 0,
                    bi_clr_used: 0,
                    bi_clr_important: 0,
                };
                let rows = (gdi.get_di_bits)(
                    mem_dc,
                    bmp,
                    0,
                    h,
                    self.frame.data.as_mut_ptr() as *mut c_void,
                    &mut bih as *mut BitmapInfoHeader as *mut c_void,
                    DIB_RGB_COLORS,
                );
                ok = rows == h as i32;
            }
            (gdi.select_obj)(mem_dc, old);
            (gdi.delete_obj)(bmp);
            (gdi.delete_dc)(mem_dc);
            (gdi.release_dc)(0, screen_dc);
            ok
        }
    }
}

impl FrameSource for Capturer {
    fn gpu_mode(&mut self, enabled: bool) -> Result<(), CaptureError> {
        if !enabled && self.gpu_enabled {
            self.restore_cpu()?;
            self.gpu_checked = false;
        }
        if enabled && !self.gpu_checked {
            self.gpu_checked = true;
            if let Ok(mt) = self
                .context
                .cast::<windows::Win32::Graphics::Direct3D11::ID3D11Multithread>()
            {
                unsafe {
                    let _ = mt.SetMultithreadProtected(true);
                }
                self.gpu_enabled = true;
            }
        }
        Ok(())
    }
    fn texture(&self) -> Option<std::sync::Arc<ID3D11Texture2D>> {
        self.surface.clone()
    }
    fn set_hide_video_cursor(&mut self, hide: bool) {
        self.hide_video_cursor = hide;
    }
    fn take_cursor_shape(&mut self) -> Option<crate::video::CursorShapeUpdate> {
        self.pending_cursor.take()
    }
    fn next_frame(&mut self, timeout_ms: u32) -> Result<FrameStatus, CaptureError> {
        Capturer::next_frame(self, timeout_ms)
    }
    fn frame(&self) -> &BgraFrame {
        Capturer::frame(self)
    }
    fn frame10(&self) -> Option<&Rgba10Frame> {
        Capturer::frame10(self)
    }
    fn texture_is_hdr(&self) -> bool {
        use windows::Win32::Graphics::Dxgi::Common::{
            DXGI_FORMAT_R10G10B10A2_UNORM, DXGI_FORMAT_R16G16B16A16_FLOAT,
        };
        let mut desc = windows::Win32::Graphics::Direct3D11::D3D11_TEXTURE2D_DESC::default();
        if let Some(texture) = self.surface.as_ref() {
            unsafe { texture.GetDesc(&mut desc) };
        } else if let Some(texture) = self.clean.as_ref() {
            unsafe { texture.GetDesc(&mut desc) };
        } else {
            return false;
        }
        matches!(
            desc.Format,
            DXGI_FORMAT_R16G16B16A16_FLOAT | DXGI_FORMAT_R10G10B10A2_UNORM
        )
    }
    fn has_frame(&self) -> bool {
        Capturer::has_frame(self)
    }
}

impl From<windows::core::Error> for CaptureError {
    fn from(e: windows::core::Error) -> Self {
        CaptureError::Os(e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_dxgi_pointer_supports_monochrome_color_and_masked_color() {
        // Type 1 Monochrome (4x2 real, height=4, pitch=1):
        // row 0: AND=1001_0000 (px0=trans, px1=black, px2=white, px3=invert), XOR=0011_0000
        let mono = [0b1001_0000u8, 0b1111_0000, 0b0011_0000, 0b0000_0000];
        let (w, h, rgba) = decode_dxgi_pointer_to_rgba(1, 4, 4, 1, &mono).expect("mono decode");
        assert_eq!((w, h), (4, 2));
        assert_eq!(&rgba[0..4], &[0, 0, 0, 0]); // transparent (px0, not adjacent to invert px3)
        assert_eq!(&rgba[4..8], &[0, 0, 0, 255]); // black (px1)
        assert_eq!(&rgba[8..12], &[255, 255, 255, 255]); // white (px2)
        assert_eq!(&rgba[12..16], &[18, 22, 32, 255]); // inverted core (px3)
                                                       // row 1 px3 is adjacent to inverted row 0 px3 -> gets white halo outline
        assert_eq!(&rgba[(4 + 3) * 4..(4 + 3) * 4 + 4], &[255, 255, 255, 225]);

        // Type 2 Color (BGRA -> RGBA)
        let color = [10u8, 20, 30, 200];
        let (w2, h2, rgba2) =
            decode_dxgi_pointer_to_rgba(2, 1, 1, 4, &color).expect("color decode");
        assert_eq!((w2, h2), (1, 1));
        assert_eq!(rgba2, vec![30, 20, 10, 200]);

        // Type 4 Masked Color: alpha=0 opaque BGRA, alpha=0xFF non-zero inverted
        let masked = [10u8, 20, 30, 0, 5, 15, 25, 0xFF];
        let (w4, h4, rgba4) =
            decode_dxgi_pointer_to_rgba(4, 2, 1, 8, &masked).expect("masked decode");
        assert_eq!((w4, h4), (2, 1));
        assert_eq!(&rgba4[0..4], &[30, 20, 10, 255]);
        assert_eq!(&rgba4[4..8], &[230, 240, 250, 255]);
    }
}
