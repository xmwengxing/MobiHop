//! Phase 4：第三方驱动生态适配（只读探测 + 纯用户态回退，不捆绑、不安装内核驱动）。
//!
//! - ZakoDisplay（IddCx VDD）：检测适配器/驱动后，通过 Windows 标准显示 API 管理被共享
//!   虚拟屏的分辨率/刷新率/竖屏并支持退出恢复；物理屏黑屏串流复用 Phase 3 的
//!   `WDA_EXCLUDEFROMCAPTURE` 隐私遮罩。未公开的厂商 IOCTL / 零拷贝采集 SDK 不做臆造，
//!   能力位如实上报 `zako_direct_capture_supported = false`。
//! - usbip-win2：检测 VHCI 驱动与系统级虚拟 USB 音频端点；远程麦克风未显式指定输出设备时
//!   优先选择该虚拟麦克风端点，未安装/未找到时回退 Phase 2 的默认或显式端点。

use serde::{Deserialize, Serialize};
use std::sync::OnceLock;

/// 系统音频端点（只读探测结果）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AudioEndpoint {
    pub id: String,
    pub name: String,
}

/// ZakoDisplay（或同类 IddCx VDD）探测结果。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ZakoDisplayProbe {
    pub detected: bool,
    /// Windows 显示设备名（如 `\\.\DISPLAY2`），用于标准显示 API 管理模式。
    pub device_name: Option<String>,
    pub driver_file: Option<String>,
}

/// Wave 4：显示适配器条目（`EnumDisplayDevicesW` 同一结构体内配对出的设备名与适配器描述）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisplayAdapterEntry {
    pub device_name: String,
    pub description: String,
}

/// ZakoDisplay 待恢复快照（崩溃恢复用）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZakoSavedDisplayMode {
    pub device_name: String,
    pub width: u32,
    pub height: u32,
    pub bits_per_pel: u32,
    pub display_frequency: u32,
    #[serde(default)]
    pub orientation: u32,
    #[serde(default)]
    pub position_x: i32,
    #[serde(default)]
    pub position_y: i32,
}

/// usbip-win2 与虚拟 USB 麦克风端点探测结果。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct UsbipProbe {
    pub detected: bool,
    pub driver_name: Option<String>,
    pub microphone_supported: bool,
    pub microphone_name: Option<String>,
    /// 对应 Windows 渲染端点 ID（用于把远端语音播放到虚拟 USB 麦克风）。
    pub microphone_endpoint_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct InteropProbe {
    pub zako_display: ZakoDisplayProbe,
    pub usbip: UsbipProbe,
}

/// ZakoDisplay 显示模式：`WIDTHxHEIGHT@HZ`；`height > width` 视为竖屏。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZakoDisplayMode {
    pub width: u32,
    pub height: u32,
    pub refresh_hz: u32,
}

impl ZakoDisplayMode {
    pub fn is_portrait(self) -> bool {
        self.height > self.width
    }
}

/// 解析 `1920x1080@60` / `1080x1920@90` 形式的显示模式规格。
pub fn parse_zako_display_mode(spec: &str) -> Result<ZakoDisplayMode, String> {
    let s = spec.trim().to_ascii_lowercase();
    let (dims, hz) = s
        .split_once('@')
        .ok_or_else(|| "zako display mode must be WIDTHxHEIGHT@HZ".to_string())?;
    let (w, h) = dims
        .split_once('x')
        .ok_or_else(|| "zako display mode must be WIDTHxHEIGHT@HZ".to_string())?;
    let width: u32 = w
        .parse()
        .map_err(|_| "zako display mode width is not a number".to_string())?;
    let height: u32 = h
        .parse()
        .map_err(|_| "zako display mode height is not a number".to_string())?;
    let refresh_hz: u32 = hz
        .parse()
        .map_err(|_| "zako display mode refresh rate is not a number".to_string())?;
    if !(320..=7680).contains(&width)
        || !(320..=7680).contains(&height)
        || !(24..=240).contains(&refresh_hz)
    {
        return Err("zako display mode out of range (320..=7680, 24..=240Hz)".into());
    }
    Ok(ZakoDisplayMode {
        width,
        height,
        refresh_hz,
    })
}

/// 判断配置/适配器名是否属于 ZakoDisplay。
pub fn is_zako_name(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.contains("zakodisplay")
        || n.contains("zako display")
        || n.contains("zakovdd")
        || n.contains("zako direct")
}

/// 判断驱动文件名是否属于 ZakoDisplay。
pub fn is_zako_driver_file(file_name: &str) -> bool {
    let n = file_name.to_ascii_lowercase();
    n.starts_with("zako") && n.ends_with(".sys")
}

/// 判断文件名是否属于 usbip-win2 驱动。
pub fn is_usbip_driver_file(file_name: &str) -> bool {
    let n = file_name.to_ascii_lowercase();
    n.starts_with("usbip") && n.ends_with(".sys")
}

/// 判断渲染端点是否可视为 usbip-win2 虚拟 USB 麦克风。
pub fn is_usbip_mic_endpoint_name(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    (n.contains("usbip") || n.contains("virtual cables") || n.contains("virtual cable usb"))
        && (n.contains("audio")
            || n.contains("mic")
            || n.contains("speaker")
            || n.contains("cable"))
}

/// Wave 4：判断枚举到的显示模式尺寸是否与 Zako 目标模式匹配。
/// 竖屏模式下 Windows 往往以“横屏物理尺寸 + DMDO_90 方向”上报（宽高互换），
/// 因此竖屏请求同时接受原始尺寸与宽/高互换后的尺寸（修复旧实现复制粘贴导致的写反）。
pub fn zako_dims_match(mode: ZakoDisplayMode, dm_w: u32, dm_h: u32) -> bool {
    (dm_w == mode.width && dm_h == mode.height)
        || (mode.is_portrait() && dm_w == mode.height && dm_h == mode.width)
}

/// 纯逻辑探测：按同一显示适配器条目的设备名/描述精确匹配 ZakoDisplay，禁止盲退主屏。
pub fn probe_zako_display_from(
    adapters: &[DisplayAdapterEntry],
    driver_files: &[String],
) -> ZakoDisplayProbe {
    let driver_file = driver_files
        .iter()
        .find(|f| is_zako_driver_file(f))
        .cloned();
    let matched_entry = adapters.iter().find(|e| {
        !e.device_name.is_empty() && (is_zako_name(&e.device_name) || is_zako_name(&e.description))
    });
    let device_name = matched_entry.map(|e| e.device_name.clone());
    ZakoDisplayProbe {
        detected: matched_entry.is_some() || driver_file.is_some(),
        device_name,
        driver_file,
    }
}

/// 纯逻辑探测 usbip-win2 与虚拟 USB 麦克风端点。
pub fn probe_usbip_from(driver_files: &[String], endpoints: &[AudioEndpoint]) -> UsbipProbe {
    let driver_name = driver_files
        .iter()
        .find(|f| is_usbip_driver_file(f))
        .cloned();
    let endpoint = endpoints
        .iter()
        .find(|e| is_usbip_mic_endpoint_name(&e.name));
    let microphone_supported = driver_name.is_some() && endpoint.is_some();
    UsbipProbe {
        detected: driver_name.is_some(),
        driver_name,
        microphone_supported,
        microphone_name: endpoint.map(|e| e.name.clone()),
        microphone_endpoint_id: endpoint.map(|e| e.id.clone()),
    }
}

/// 远程麦克风输出设备选择结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MicOutputChoice {
    pub device_id: Option<String>,
    /// `explicit` / `usbip-win2` / `default-fallback`
    pub backend: &'static str,
    /// 供 UI/状态提示的说明文字。
    pub hint: String,
}

/// 选择远程麦克风播放端点：
/// 1. 显式指定 `requested` 时原样使用（尊重用户/Phase 2 显式端点）；
/// 2. 未指定且检测到 usbip-win2 虚拟麦克风端点时优先选中；
/// 3. 否则返回默认渲染设备无 ID（由系统默认设备 / VB-Cable 等承担）。
pub fn select_remote_mic_output(requested: Option<&str>, usbip: &UsbipProbe) -> MicOutputChoice {
    if let Some(id) = requested.map(str::trim).filter(|s| !s.is_empty()) {
        return MicOutputChoice {
            device_id: Some(id.to_string()),
            backend: "explicit",
            hint: "using explicitly selected output device".into(),
        };
    }
    if usbip.microphone_supported {
        if let Some(id) = usbip.microphone_endpoint_id.as_deref() {
            return MicOutputChoice {
                device_id: Some(id.to_string()),
                backend: "usbip-win2",
                hint: format!(
                    "usbip-win2 virtual microphone ({}) selected automatically",
                    usbip
                        .microphone_name
                        .as_deref()
                        .unwrap_or("USB audio endpoint")
                ),
            };
        }
    }
    MicOutputChoice {
        device_id: None,
        backend: "default-fallback",
        hint: "set VB-Cable or a virtual audio device as default output to feed virtual mic".into(),
    }
}

/// 合并探测结果并接入远程麦克风选择。
pub fn probe_interop() -> InteropProbe {
    let adapters = enumerate_display_adapters();
    let driver_files = list_windows_driver_files();
    let zako_display = probe_zako_display_from(&adapters, driver_files);
    let usbip = probe_usbip_from(driver_files, &enumerate_render_endpoints());
    InteropProbe {
        zako_display,
        usbip,
    }
}

fn enumerate_display_adapters() -> Vec<DisplayAdapterEntry> {
    #[cfg(windows)]
    {
        win::enumerate_display_adapters()
    }
    #[cfg(not(windows))]
    {
        Vec::new()
    }
}

fn list_windows_driver_files() -> &'static [String] {
    // Wave 5：目录扫描结果进程内缓存一次；驱动安装/升级后重启 Companion 即可刷新。
    static CACHE: OnceLock<Vec<String>> = OnceLock::new();
    CACHE
        .get_or_init(|| {
            let sysroot = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
            let dir = std::path::PathBuf::from(sysroot)
                .join("System32")
                .join("drivers");
            let mut out = Vec::new();
            if let Ok(rd) = std::fs::read_dir(dir) {
                for entry in rd.flatten() {
                    if let Some(name) = entry.file_name().to_str() {
                        out.push(name.to_string());
                    }
                }
            }
            out
        })
        .as_slice()
}

fn enumerate_render_endpoints() -> Vec<AudioEndpoint> {
    #[cfg(windows)]
    {
        win::enumerate_render_endpoints()
    }
    #[cfg(not(windows))]
    {
        Vec::new()
    }
}

/// ZakoDisplay 虚拟屏显示模式守卫：应用成功后 Drop 自动恢复原模式。
pub struct ZakoDisplayModeGuard {
    inner: Option<win::ZakoModeGuard>,
}

impl ZakoDisplayModeGuard {
    pub fn device_name(&self) -> Option<&str> {
        #[cfg(windows)]
        {
            self.inner.as_ref().map(|g| g.device_name.as_str())
        }
        #[cfg(not(windows))]
        {
            let _ = &self.inner;
            None
        }
    }

    pub fn restore(&mut self) {
        if let Some(mut g) = self.inner.take() {
            g.restore();
        }
    }
}

impl Drop for ZakoDisplayModeGuard {
    fn drop(&mut self) {
        self.restore();
    }
}

/// 对指定虚拟屏应用 ZakoDisplay 模式（标准 Windows 显示 API，非厂商私有 IOCTL）。
pub fn apply_zako_display_mode(
    device_name: &str,
    mode: ZakoDisplayMode,
) -> Result<ZakoDisplayModeGuard, String> {
    #[cfg(windows)]
    {
        win::apply_zako_mode(device_name, mode).map(|g| ZakoDisplayModeGuard { inner: Some(g) })
    }
    #[cfg(not(windows))]
    {
        let _ = (device_name, mode);
        Err("zako display mode control is only supported on Windows".into())
    }
}

/// 将探测到的 ZakoDisplay 能力用于 Host 启动：缺失/非 Zako 屏或模式非法时明确失败。
pub fn prepare_zako_mode_if_requested(
    spec: Option<&str>,
) -> Result<Option<ZakoDisplayModeGuard>, String> {
    let Some(spec) = spec.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let mode = parse_zako_display_mode(spec)?;
    let probe = probe_interop();
    if !probe.zako_display.detected {
        return Err(
            "zako_display_not_detected: install ZakoDisplay before requesting zako display mode"
                .into(),
        );
    }
    let device = probe.zako_display.device_name.as_deref().ok_or_else(|| {
        "zako_display_device_not_found: no display device exposed by ZakoDisplay".to_string()
    })?;
    apply_zako_display_mode(device, mode).map(Some)
}

/// 供 Host 远程麦克风路径使用的探测/选择快捷入口。
pub fn select_remote_mic_output_auto(requested: Option<&str>) -> MicOutputChoice {
    let usbip = probe_usbip_from(list_windows_driver_files(), &enumerate_render_endpoints());
    select_remote_mic_output(requested, &usbip)
}

/// Wave 4：Host 启动时恢复上次异常退出遗留的 ZakoDisplay 显示模式快照。
pub fn recover_zako_display_pending() -> Option<ZakoSavedDisplayMode> {
    #[cfg(windows)]
    {
        win::recover_pending()
    }
    #[cfg(not(windows))]
    {
        None
    }
}

#[cfg(windows)]
mod win {
    use super::*;
    use crate::win::display_layout::{clear_pending_json, load_pending_json, save_pending_json};
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::PROPERTYKEY;
    use windows::Win32::Graphics::Gdi::{
        ChangeDisplaySettingsExW, EnumDisplayDevicesW, EnumDisplaySettingsW, CDS_TYPE, DEVMODEW,
        DEVMODE_DISPLAY_ORIENTATION, DISPLAY_DEVICEW, DISP_CHANGE_SUCCESSFUL, DMDO_90,
        DMDO_DEFAULT, DM_BITSPERPEL, DM_DISPLAYFREQUENCY, DM_DISPLAYORIENTATION, DM_PELSHEIGHT,
        DM_PELSWIDTH, DM_POSITION, ENUM_CURRENT_SETTINGS,
    };
    use windows::Win32::Media::Audio::{
        eRender, IMMDeviceEnumerator, MMDeviceEnumerator, DEVICE_STATE_ACTIVE,
    };
    use windows::Win32::System::Com::StructuredStorage::{
        PropVariantClear, PropVariantToStringAlloc,
    };
    use windows::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoTaskMemFree, CoUninitialize, CLSCTX_ALL,
        COINIT_MULTITHREADED, STGM_READ,
    };

    // PKEY_Device_FriendlyName = {a45c254e-df1c-4efd-8020-67d146a850e0}, PID 14
    const PKEY_DEVICE_FRIENDLY_NAME: PROPERTYKEY = PROPERTYKEY {
        fmtid: windows::core::GUID::from_u128(0xa45c254e_df1c_4efd_8020_67d146a850e0),
        pid: 14,
    };

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn pwstr_to_string(ptr: PWSTR) -> String {
        if ptr.is_null() {
            return String::new();
        }
        unsafe { ptr.to_string().unwrap_or_default() }
    }

    struct CoGuard {
        should_uninit: bool,
    }
    impl CoGuard {
        fn init() -> Self {
            let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
            let should_uninit = hr.is_ok();
            Self { should_uninit }
        }
    }
    impl Drop for CoGuard {
        fn drop(&mut self) {
            if self.should_uninit {
                unsafe { CoUninitialize() };
            }
        }
    }

    pub fn enumerate_render_endpoints() -> Vec<AudioEndpoint> {
        let _co = CoGuard::init();
        let mut out = Vec::new();
        unsafe {
            let Ok(enumerator): Result<IMMDeviceEnumerator, _> =
                CoCreateInstance(&MMDeviceEnumerator, None, CLSCTX_ALL)
            else {
                return out;
            };
            let Ok(collection) = enumerator.EnumAudioEndpoints(eRender, DEVICE_STATE_ACTIVE) else {
                return out;
            };
            let count = collection.GetCount().unwrap_or(0);
            for i in 0..count {
                let Ok(device) = collection.Item(i) else {
                    continue;
                };
                let Ok(id_ptr) = device.GetId() else {
                    continue;
                };
                let id = pwstr_to_string(id_ptr);
                CoTaskMemFree(Some(id_ptr.0 as *const core::ffi::c_void));
                if id.is_empty() {
                    continue;
                }
                let mut name = String::new();
                if let Ok(store) = device.OpenPropertyStore(STGM_READ) {
                    if let Ok(mut value) = store.GetValue(&PKEY_DEVICE_FRIENDLY_NAME) {
                        if let Ok(ptr) = PropVariantToStringAlloc(&value) {
                            name = pwstr_to_string(ptr);
                            CoTaskMemFree(Some(ptr.0 as *const core::ffi::c_void));
                        }
                        let _ = PropVariantClear(&mut value);
                    }
                }
                if name.is_empty() {
                    // 属性读取失败时仍保留端点 ID，但名称回退为空不会误判为 usbip 虚拟麦。
                    continue;
                }
                out.push(AudioEndpoint { id, name });
            }
        }
        out
    }

    const ZAKO_PENDING_FILE: &str = "zako_display_pending.json";

    fn utf16z_to_string(buf: &[u16]) -> String {
        let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..end]).trim().to_string()
    }

    /// Wave 4：用 `EnumDisplayDevicesW` 枚举显示适配器，把同一条目的设备名与描述精确配对。
    pub fn enumerate_display_adapters() -> Vec<DisplayAdapterEntry> {
        let mut out = Vec::new();
        for index in 0u32..64 {
            let mut dev = DISPLAY_DEVICEW {
                cb: std::mem::size_of::<DISPLAY_DEVICEW>() as u32,
                ..Default::default()
            };
            let ok = unsafe { EnumDisplayDevicesW(None, index, &mut dev, 0).as_bool() };
            if !ok {
                break;
            }
            let device_name = utf16z_to_string(&dev.DeviceName);
            let description = utf16z_to_string(&dev.DeviceString);
            if !device_name.is_empty() || !description.is_empty() {
                out.push(DisplayAdapterEntry {
                    device_name,
                    description,
                });
            }
        }
        out
    }

    unsafe fn dm_orientation(dm: &DEVMODEW) -> u32 {
        dm.Anonymous1.Anonymous2.dmDisplayOrientation.0
    }

    unsafe fn dm_position(dm: &DEVMODEW) -> (i32, i32) {
        (
            dm.Anonymous1.Anonymous2.dmPosition.x,
            dm.Anonymous1.Anonymous2.dmPosition.y,
        )
    }

    fn snapshot_from(device_name: &str, dm: &DEVMODEW) -> ZakoSavedDisplayMode {
        let (orientation, (position_x, position_y)) =
            unsafe { (dm_orientation(dm), dm_position(dm)) };
        ZakoSavedDisplayMode {
            device_name: device_name.to_string(),
            width: dm.dmPelsWidth,
            height: dm.dmPelsHeight,
            bits_per_pel: dm.dmBitsPerPel,
            display_frequency: dm.dmDisplayFrequency,
            orientation,
            position_x,
            position_y,
        }
    }

    fn apply_saved_snapshot(saved: &ZakoSavedDisplayMode) -> Result<(), String> {
        let w = wide(&saved.device_name);
        let dev = PCWSTR(w.as_ptr());
        let mut dm = DEVMODEW {
            dmSize: std::mem::size_of::<DEVMODEW>() as u16,
            ..Default::default()
        };
        let ok = unsafe { EnumDisplaySettingsW(dev, ENUM_CURRENT_SETTINGS, &mut dm) };
        if !ok.as_bool() {
            return Err(format!(
                "EnumDisplaySettingsW(current) failed for {}",
                saved.device_name
            ));
        }
        dm.dmPelsWidth = saved.width;
        dm.dmPelsHeight = saved.height;
        dm.dmBitsPerPel = saved.bits_per_pel;
        dm.dmDisplayFrequency = saved.display_frequency;
        dm.Anonymous1.Anonymous2.dmDisplayOrientation =
            DEVMODE_DISPLAY_ORIENTATION(saved.orientation);
        dm.Anonymous1.Anonymous2.dmPosition.x = saved.position_x;
        dm.Anonymous1.Anonymous2.dmPosition.y = saved.position_y;
        dm.dmFields = DM_PELSWIDTH
            | DM_PELSHEIGHT
            | DM_BITSPERPEL
            | DM_DISPLAYORIENTATION
            | DM_POSITION
            | if saved.display_frequency > 1 {
                DM_DISPLAYFREQUENCY
            } else {
                Default::default()
            };
        let res = unsafe { ChangeDisplaySettingsExW(dev, Some(&dm), None, CDS_TYPE(0), None) };
        if res == DISP_CHANGE_SUCCESSFUL {
            Ok(())
        } else {
            Err(format!(
                "ChangeDisplaySettingsExW restore failed for {}: code {}",
                saved.device_name, res.0
            ))
        }
    }

    /// Wave 4：Host 启动时恢复上次异常退出遗留的 ZakoDisplay 模式快照。
    pub fn recover_pending() -> Option<ZakoSavedDisplayMode> {
        let saved: ZakoSavedDisplayMode = load_pending_json(ZAKO_PENDING_FILE)?;
        match apply_saved_snapshot(&saved) {
            Ok(()) => {
                clear_pending_json(ZAKO_PENDING_FILE);
                Some(saved)
            }
            Err(e) => {
                crate::log_diag(&format!(
                    "[rd-zako] recover pending display mode failed: {e}"
                ));
                None
            }
        }
    }

    pub struct ZakoModeGuard {
        pub device_name: String,
        saved: DEVMODEW,
        applied: bool,
    }

    pub fn apply_zako_mode(
        device_name: &str,
        mode: ZakoDisplayMode,
    ) -> Result<ZakoModeGuard, String> {
        if device_name.trim().is_empty() {
            return Err("zako display device name is empty".into());
        }
        let w = wide(device_name);
        let dev = PCWSTR(w.as_ptr());
        let mut saved = DEVMODEW {
            dmSize: std::mem::size_of::<DEVMODEW>() as u16,
            ..Default::default()
        };
        let ok = unsafe { EnumDisplaySettingsW(dev, ENUM_CURRENT_SETTINGS, &mut saved) };
        if !ok.as_bool() {
            return Err(format!(
                "EnumDisplaySettingsW(current) failed for {device_name}"
            ));
        }

        let mut chosen: Option<DEVMODEW> = None;
        for idx in 0u32..512 {
            let mut dm = DEVMODEW {
                dmSize: std::mem::size_of::<DEVMODEW>() as u16,
                ..Default::default()
            };
            let ok = unsafe {
                EnumDisplaySettingsW(
                    dev,
                    windows::Win32::Graphics::Gdi::ENUM_DISPLAY_SETTINGS_MODE(idx),
                    &mut dm,
                )
            };
            if !ok.as_bool() {
                break;
            }
            // Wave 4：竖屏允许宽/高互换后匹配（Windows 以物理横屏尺寸 + 旋转方向上报）。
            if zako_dims_match(mode, dm.dmPelsWidth, dm.dmPelsHeight)
                && (dm.dmDisplayFrequency == mode.refresh_hz || mode.refresh_hz == 0)
            {
                chosen = Some(dm);
                if mode.refresh_hz != 0 && dm.dmDisplayFrequency == mode.refresh_hz {
                    break;
                }
            }
        }
        let mut target = chosen.ok_or_else(|| {
            format!(
                "zako display mode {}x{}@{} is not available on {device_name}",
                mode.width, mode.height, mode.refresh_hz
            )
        })?;
        target.dmFields = DM_PELSWIDTH
            | DM_PELSHEIGHT
            | DM_BITSPERPEL
            | DM_DISPLAYFREQUENCY
            | DM_DISPLAYORIENTATION
            | DM_POSITION;
        if mode.refresh_hz > 1 {
            target.dmDisplayFrequency = mode.refresh_hz;
        }
        target.dmBitsPerPel = saved.dmBitsPerPel.max(32);
        unsafe {
            target.Anonymous1.Anonymous2.dmDisplayOrientation = if mode.is_portrait() {
                DMDO_90
            } else {
                DMDO_DEFAULT
            };
            // 保留虚拟屏当前桌面坐标，避免切换模式时被挪到 (0,0) 与主屏重叠。
            target.Anonymous1.Anonymous2.dmPosition = saved.Anonymous1.Anonymous2.dmPosition;
        }
        // Wave 4：先原子写 pending 快照再切换，崩溃后下次 Host 启动可恢复。
        let snapshot = snapshot_from(device_name, &saved);
        if let Err(e) = save_pending_json(ZAKO_PENDING_FILE, &snapshot) {
            return Err(format!("refuse zako display switch without snapshot: {e}"));
        }
        let res = unsafe { ChangeDisplaySettingsExW(dev, Some(&target), None, CDS_TYPE(0), None) };
        if res != DISP_CHANGE_SUCCESSFUL {
            clear_pending_json(ZAKO_PENDING_FILE);
            return Err(format!(
                "ChangeDisplaySettingsExW({device_name}, {}x{}@{}) failed: code {}",
                mode.width, mode.height, mode.refresh_hz, res.0
            ));
        }
        Ok(ZakoModeGuard {
            device_name: device_name.to_string(),
            saved,
            applied: true,
        })
    }

    impl ZakoModeGuard {
        pub fn restore(&mut self) {
            if !self.applied {
                return;
            }
            let w = wide(&self.device_name);
            let dev = PCWSTR(w.as_ptr());
            let mut dm = self.saved;
            dm.dmFields = DM_PELSWIDTH
                | DM_PELSHEIGHT
                | DM_BITSPERPEL
                | DM_DISPLAYORIENTATION
                | DM_POSITION
                | if dm.dmDisplayFrequency > 1 {
                    DM_DISPLAYFREQUENCY
                } else {
                    Default::default()
                };
            let res = unsafe { ChangeDisplaySettingsExW(dev, Some(&dm), None, CDS_TYPE(0), None) };
            if res == DISP_CHANGE_SUCCESSFUL {
                clear_pending_json(ZAKO_PENDING_FILE);
                self.applied = false;
            } else {
                // 恢复失败保留 pending 与 applied，便于重试或下次启动恢复。
                crate::log_diag(&format!(
                    "[rd-zako] restore display mode failed for {}: code {}",
                    self.device_name, res.0
                ));
            }
        }
    }

    impl Drop for ZakoModeGuard {
        fn drop(&mut self) {
            self.restore();
        }
    }
}

#[cfg(not(windows))]
mod win {
    pub struct ZakoModeGuard;
    impl ZakoModeGuard {
        pub fn restore(&mut self) {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zako_display_mode_spec_parses_landscape_portrait_and_rejects_bad_values() {
        let land = parse_zako_display_mode("2560x1440@120").unwrap();
        assert_eq!(
            land,
            ZakoDisplayMode {
                width: 2560,
                height: 1440,
                refresh_hz: 120
            }
        );
        assert!(!land.is_portrait());
        let portrait = parse_zako_display_mode("1080x1920@90").unwrap();
        assert!(portrait.is_portrait());
        assert!(parse_zako_display_mode("1920x1080").is_err());
        assert!(parse_zako_display_mode("100x100@60").is_err());
        assert!(parse_zako_display_mode("1920x1080@500").is_err());
    }

    #[test]
    fn zako_probe_detects_adapter_driver_or_display_name() {
        // 精确配对：命中的条目自己的 DeviceName 被返回，绝不盲退主屏。
        let probe = probe_zako_display_from(
            &[
                DisplayAdapterEntry {
                    device_name: r"\\.\DISPLAY1".into(),
                    description: "NVIDIA GeForce RTX".into(),
                },
                DisplayAdapterEntry {
                    device_name: r"\\.\DISPLAY3".into(),
                    description: "ZakoDisplay Virtual Adapter".into(),
                },
            ],
            &[],
        );
        assert!(probe.detected);
        assert_eq!(probe.device_name.as_deref(), Some(r"\\.\DISPLAY3"));

        // 只有驱动文件命中时不误报物理主屏为 ZakoDisplay 设备。
        let driver = probe_zako_display_from(
            &[DisplayAdapterEntry {
                device_name: r"\\.\DISPLAY1".into(),
                description: "NVIDIA GeForce RTX".into(),
            }],
            &["ZakoVDD.sys".into()],
        );
        assert!(driver.detected);
        assert_eq!(driver.driver_file.as_deref(), Some("ZakoVDD.sys"));
        assert_eq!(driver.device_name, None);

        let none = probe_zako_display_from(
            &[DisplayAdapterEntry {
                device_name: r"\\.\DISPLAY1".into(),
                description: "NVIDIA GeForce RTX".into(),
            }],
            &["nvlddmkm.sys".into()],
        );
        assert!(!none.detected);
        assert_eq!(none.device_name, None);
    }

    #[test]
    fn zako_dims_match_handles_landscape_and_swapped_portrait() {
        let landscape = parse_zako_display_mode("1920x1080@60").unwrap();
        assert!(zako_dims_match(landscape, 1920, 1080));
        assert!(!zako_dims_match(landscape, 1080, 1920));

        let portrait = parse_zako_display_mode("1080x1920@60").unwrap();
        // 竖屏既接受原始尺寸，也接受 Windows 上报的“横屏物理尺寸 + 旋转”。
        assert!(zako_dims_match(portrait, 1080, 1920));
        assert!(zako_dims_match(portrait, 1920, 1080));
        assert!(!zako_dims_match(portrait, 2560, 1440));
    }

    #[test]
    fn usbip_probe_and_remote_mic_endpoint_priority() {
        let endpoints = vec![
            AudioEndpoint {
                id: "default-speakers".into(),
                name: "Speakers (Realtek Audio)".into(),
            },
            AudioEndpoint {
                id: "usbip-mic-id".into(),
                name: "Virtual Cables Audio Device".into(),
            },
        ];
        let usbip = probe_usbip_from(&["usbip_vhci.sys".into()], &endpoints);
        assert!(usbip.detected);
        assert!(usbip.microphone_supported);
        assert_eq!(
            usbip.microphone_endpoint_id.as_deref(),
            Some("usbip-mic-id")
        );

        let auto = select_remote_mic_output(None, &usbip);
        assert_eq!(auto.backend, "usbip-win2");
        assert_eq!(auto.device_id.as_deref(), Some("usbip-mic-id"));

        // 显式指定端点必须优先于自动选择（Phase 2 行为保持）。
        let explicit = select_remote_mic_output(Some("phase2-explicit-id"), &usbip);
        assert_eq!(explicit.backend, "explicit");
        assert_eq!(explicit.device_id.as_deref(), Some("phase2-explicit-id"));

        // 未装驱动/未找到虚拟麦端点时回退默认输出（Phase 2 引导）。
        let missing = probe_usbip_from(&["usbip_vhci.sys".into()], &endpoints[..1]);
        assert!(missing.detected);
        assert!(!missing.microphone_supported);
        let fallback = select_remote_mic_output(None, &missing);
        assert_eq!(fallback.backend, "default-fallback");
        assert_eq!(fallback.device_id, None);
    }
}
