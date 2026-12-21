//! 内置插件的桌面窗口身份：任务栏独立按钮 + 专用图标（仅 Windows 生效）。
//!
//! Windows 默认按进程把同一 exe 的所有顶层窗归成一个任务栏按钮，导致控制台、
//! 远程桌面、文件传输、中继部署全部挤在主程序图标下无法区分。这里为三个内置
//! 插件窗口写入各自的 AppUserModelID（`PKEY_AppUserModel_ID`），并在隐藏态建窗
//! 后、显示前用 `WM_SETICON` 设置大/小图标：
//! - 插件独立宿主窗（`mh_open_plugin_window`）；
//! - 远程桌面查看器窗（`mh_open_rd_window`）；
//! - 文件传输应用页窗（`mh_open_url_window`）。
//!
//! 主程序窗口（快速面板 / 完整控制台）不设置身份，继续归在 MobiHop 主图标下。

use tauri::{Runtime, WebviewWindow};

/// 与 `tools/gen-plugin-icons.py` 生成的资产一一对应。
const REMOTE_DESKTOP_ICO: &[u8] = include_bytes!("../icons/plugins/remote-desktop.ico");
const FILE_TRANSFER_ICO: &[u8] = include_bytes!("../icons/plugins/file-transfer.ico");
const RELAY_DEPLOY_ICO: &[u8] = include_bytes!("../icons/plugins/relay-deploy.ico");

/// 一个内置插件的窗口身份。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AppIdentity {
    /// 资产键（同时用于图标缓存键）。
    pub key: &'static str,
    /// 任务栏独立分组标识；同一插件的多个窗口共享同一个值。
    pub app_id: &'static str,
    /// 面向用户的中文名（标题栏/悬停提示使用）。
    pub display_name: &'static str,
    pub ico: &'static [u8],
}

pub const REMOTE_DESKTOP: AppIdentity = AppIdentity {
    key: "remote-desktop",
    app_id: "MobiHop.Plugin.RemoteDesktop",
    display_name: "远程桌面",
    ico: REMOTE_DESKTOP_ICO,
};

pub const FILE_TRANSFER: AppIdentity = AppIdentity {
    key: "file-transfer",
    app_id: "MobiHop.Plugin.FileTransfer",
    display_name: "文件传输",
    ico: FILE_TRANSFER_ICO,
};

pub const RELAY_DEPLOY: AppIdentity = AppIdentity {
    key: "relay-deploy",
    app_id: "MobiHop.Plugin.RelayDeploy",
    display_name: "中继部署",
    ico: RELAY_DEPLOY_ICO,
};

/// 内置插件 id → 窗口身份。第三方插件返回 `None`，保持主程序默认图标与分组。
pub fn identity_for_plugin(plugin_id: &str) -> Option<&'static AppIdentity> {
    match plugin_id.trim() {
        "com.mobihop.remote-desktop" => Some(&REMOTE_DESKTOP),
        "com.mobihop.file-transfer" => Some(&FILE_TRANSFER),
        "com.mobihop.relay-deploy" => Some(&RELAY_DEPLOY),
        _ => None,
    }
}

/// 插件独立宿主窗标题：内置插件用中文名，第三方插件保留 id 以便排查。
pub fn plugin_window_title(plugin_id: &str) -> String {
    match identity_for_plugin(plugin_id) {
        Some(identity) => format!("MobiHop · {}", identity.display_name),
        None => format!("插件 · {}", plugin_id.trim()),
    }
}

/// 把窗口标记为某个插件身份：Windows 下设置 AppUserModelID + 大/小图标。
/// 必须在主线程、窗口显示前调用；其它平台为空操作。
pub fn apply<R: Runtime>(window: &WebviewWindow<R>, identity: &AppIdentity) {
    #[cfg(target_os = "windows")]
    {
        match window.hwnd() {
            Ok(hwnd) => win::apply(hwnd.0 as _, identity),
            Err(error) => {
                tracing::warn!(%error, plugin = identity.key, "获取窗口句柄失败，跳过任务栏身份设置");
            }
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (window, identity);
    }
}

// ============================================================================
// ICO 解析（跨平台纯函数，便于单测）
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct IcoFrame<'a> {
    size: u32,
    data: &'a [u8],
}

fn le_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    let raw = bytes.get(offset..offset + 2)?;
    Some(u16::from_le_bytes([raw[0], raw[1]]))
}

fn le_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let raw = bytes.get(offset..offset + 4)?;
    Some(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
}

/// 解析 ICO 目录；只接受 PNG 帧（生成脚本与 Windows Vista+ 均支持）。
fn ico_frames(ico: &[u8]) -> Result<Vec<IcoFrame<'_>>, &'static str> {
    if ico.len() < 6 {
        return Err("ICO 头不完整");
    }
    let reserved = le_u16(ico, 0).ok_or("ICO 头不完整")?;
    let kind = le_u16(ico, 2).ok_or("ICO 头不完整")?;
    let count = le_u16(ico, 4).ok_or("ICO 头不完整")?;
    if reserved != 0 || kind != 1 || count == 0 {
        return Err("不是有效的 ICO 文件");
    }
    let mut frames = Vec::with_capacity(usize::from(count));
    for index in 0..usize::from(count) {
        let entry = 6 + index * 16;
        let width = ico.get(entry).copied().ok_or("ICO 目录不完整")?;
        let bytes_in_res = le_u32(ico, entry + 8).ok_or("ICO 目录不完整")? as usize;
        let offset = le_u32(ico, entry + 12).ok_or("ICO 目录不完整")? as usize;
        let data = ico
            .get(offset..offset.checked_add(bytes_in_res).ok_or("ICO 帧越界")?)
            .ok_or("ICO 帧越界")?;
        if !data.starts_with(b"\x89PNG\r\n\x1a\n") {
            return Err("ICO 帧不是 PNG 编码");
        }
        frames.push(IcoFrame {
            size: if width == 0 { 256 } else { u32::from(width) },
            data,
        });
    }
    Ok(frames)
}

/// 为期望像素尺寸挑选最接近且不小于该尺寸的帧；都更小时取最大帧。
fn select_ico_frame(ico: &[u8], desired: u32) -> Option<&[u8]> {
    let frames = ico_frames(ico).ok()?;
    let mut best_large: Option<&IcoFrame<'_>> = None;
    let mut largest: Option<&IcoFrame<'_>> = None;
    for frame in &frames {
        if frame.size >= desired
            && best_large
                .map(|current| frame.size < current.size)
                .unwrap_or(true)
        {
            best_large = Some(frame);
        }
        if largest
            .map(|current| frame.size > current.size)
            .unwrap_or(true)
        {
            largest = Some(frame);
        }
    }
    best_large.or(largest).map(|frame| frame.data)
}

// ============================================================================
// Windows：AppUserModelID + WM_SETICON 大/小图标
// ============================================================================

#[cfg(target_os = "windows")]
mod win {
    use super::AppIdentity;
    use std::collections::HashMap;
    use std::ffi::c_void;
    use std::ptr;
    use std::sync::{Mutex, OnceLock};

    use windows_sys::core::GUID;
    use windows_sys::Win32::Foundation::HWND;
    use windows_sys::Win32::System::Com::StructuredStorage::PROPVARIANT;
    use windows_sys::Win32::System::Com::{CoTaskMemAlloc, CoTaskMemFree};
    use windows_sys::Win32::System::Variant::VT_LPWSTR;
    use windows_sys::Win32::UI::HiDpi::GetDpiForWindow;
    use windows_sys::Win32::UI::Shell::PropertiesSystem::{
        SHGetPropertyStoreForWindow, PROPERTYKEY,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateIconFromResourceEx, SendMessageW, HICON, ICON_BIG, ICON_SMALL, WM_SETICON,
    };

    const IID_IPROPERTY_STORE: GUID = GUID {
        data1: 0x886d8eeb,
        data2: 0x8cf2,
        data3: 0x4446,
        data4: [0x8d, 0x02, 0xcd, 0xba, 0x1d, 0xbd, 0xcf, 0x99],
    };

    /// `PKEY_AppUserModel_ID` = `{9F4C2855-9F79-4B39-A8D0-E1D42DE1D5F3}, 5`。
    const PKEY_APP_USER_MODEL_ID: PROPERTYKEY = PROPERTYKEY {
        fmtid: GUID {
            data1: 0x9f4c2855,
            data2: 0x9f79,
            data3: 0x4b39,
            data4: [0xa8, 0xd0, 0xe1, 0xd4, 0x2d, 0xe1, 0xd5, 0xf3],
        },
        pid: 5,
    };

    #[repr(C)]
    struct IPropertyStoreVtbl {
        query_interface:
            unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> i32,
        add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
        release: unsafe extern "system" fn(*mut c_void) -> u32,
        get_count: unsafe extern "system" fn(*mut c_void, *mut u32) -> i32,
        get_at: unsafe extern "system" fn(*mut c_void, u32, *mut PROPERTYKEY) -> i32,
        get_value:
            unsafe extern "system" fn(*mut c_void, *const PROPERTYKEY, *mut PROPVARIANT) -> i32,
        set_value:
            unsafe extern "system" fn(*mut c_void, *const PROPERTYKEY, *const PROPVARIANT) -> i32,
        commit: unsafe extern "system" fn(*mut c_void) -> i32,
    }

    static ICON_CACHE: OnceLock<Mutex<HashMap<(&'static str, i32), isize>>> = OnceLock::new();

    fn cached_hicon(identity: &AppIdentity, desired: i32) -> Option<HICON> {
        let cache = ICON_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
        let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(&cached) = guard.get(&(identity.key, desired)) {
            return Some(cached as HICON);
        }
        let bytes = super::select_ico_frame(identity.ico, desired.max(1) as u32)?;
        // SAFETY: bytes 来自内嵌 ICO 帧；CreateIconFromResourceEx 会复制/创建图标。
        // fIcon=TRUE, dwVer=0x00030000, LR_DEFAULTCOLOR=0。
        let hicon = unsafe {
            CreateIconFromResourceEx(
                bytes.as_ptr(),
                bytes.len() as u32,
                1,
                0x0003_0000,
                desired,
                desired,
                0,
            )
        };
        if hicon.is_null() {
            tracing::warn!(
                plugin = identity.key,
                desired,
                "CreateIconFromResourceEx 失败"
            );
            return None;
        }
        guard.insert((identity.key, desired), hicon as isize);
        Some(hicon)
    }

    unsafe fn set_window_app_id(hwnd: HWND, app_id: &str) -> bool {
        let mut store: *mut c_void = ptr::null_mut();
        let hr = SHGetPropertyStoreForWindow(hwnd, &IID_IPROPERTY_STORE, &mut store);
        if hr < 0 || store.is_null() {
            tracing::warn!(hr, "SHGetPropertyStoreForWindow 失败");
            return false;
        }
        let vtbl = *(store as *const *const IPropertyStoreVtbl);
        let wide: Vec<u16> = app_id.encode_utf16().chain(std::iter::once(0)).collect();
        let bytes = wide.len() * std::mem::size_of::<u16>();
        let raw = CoTaskMemAlloc(bytes) as *mut u16;
        if raw.is_null() {
            ((*vtbl).release)(store);
            return false;
        }
        ptr::copy_nonoverlapping(wide.as_ptr(), raw, wide.len());
        let mut prop: PROPVARIANT = std::mem::zeroed();
        prop.Anonymous.Anonymous.vt = VT_LPWSTR;
        prop.Anonymous.Anonymous.Anonymous.pwszVal = raw;

        let set_hr = ((*vtbl).set_value)(store, &PKEY_APP_USER_MODEL_ID, &prop);
        let commit_hr = if set_hr >= 0 {
            ((*vtbl).commit)(store)
        } else {
            set_hr
        };
        CoTaskMemFree(raw as *const c_void);
        ((*vtbl).release)(store);
        if commit_hr < 0 {
            tracing::warn!(set_hr, commit_hr, %app_id, "设置 AppUserModelID 失败");
            return false;
        }
        true
    }

    fn dpi_for_window(hwnd: HWND) -> u32 {
        // SAFETY: hwnd 是刚创建的顶层窗口句柄。
        let dpi = unsafe { GetDpiForWindow(hwnd) };
        if dpi == 0 {
            96
        } else {
            dpi
        }
    }

    pub fn apply(hwnd: HWND, identity: &AppIdentity) {
        let app_id_ok = unsafe { set_window_app_id(hwnd, identity.app_id) };
        let dpi = dpi_for_window(hwnd);
        // 任务栏/Alt+Tab 大图标与标题栏小图标按当前窗口 DPI 选取精确尺寸。
        let big = (32 * dpi / 96).clamp(16, 256) as i32;
        let small = (16 * dpi / 96).clamp(16, 256) as i32;
        let mut icons_ok = true;
        for (slot, size) in [(ICON_BIG, big), (ICON_SMALL, small)] {
            if let Some(hicon) = cached_hicon(identity, size) {
                // SAFETY: hwnd 有效，hicon 由缓存持有并在进程生命周期内保持有效。
                unsafe {
                    SendMessageW(hwnd, WM_SETICON, slot as usize, hicon as isize);
                }
            } else {
                icons_ok = false;
            }
        }
        tracing::info!(
            plugin = identity.key,
            app_id = identity.app_id,
            dpi,
            app_id_ok,
            icons_ok,
            "已应用插件窗口任务栏身份"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_plugins_have_distinct_identity_and_icon_assets() {
        let identities = [
            identity_for_plugin("com.mobihop.remote-desktop").unwrap(),
            identity_for_plugin("com.mobihop.file-transfer").unwrap(),
            identity_for_plugin("com.mobihop.relay-deploy").unwrap(),
        ];
        assert_eq!(
            identities
                .iter()
                .map(|identity| identity.app_id)
                .collect::<std::collections::BTreeSet<_>>()
                .len(),
            3
        );
        for identity in identities {
            let frames = ico_frames(identity.ico).expect("ICO 应可解析");
            let sizes: Vec<u32> = frames.iter().map(|frame| frame.size).collect();
            for expected in [16, 24, 32, 48, 64, 256] {
                assert!(
                    sizes.contains(&expected),
                    "{} 缺少 {expected}px 帧",
                    identity.key
                );
            }
            assert_eq!(
                select_ico_frame(identity.ico, 16).unwrap().len(),
                frames[0].data.len()
            );
            assert_eq!(select_ico_frame(identity.ico, 300).unwrap().len(), {
                frames
                    .iter()
                    .find(|frame| frame.size == 256)
                    .unwrap()
                    .data
                    .len()
            });
        }
    }

    #[test]
    fn plugin_title_uses_chinese_name_only_for_builtins() {
        assert_eq!(
            plugin_window_title("com.mobihop.remote-desktop"),
            "MobiHop · 远程桌面"
        );
        assert_eq!(
            plugin_window_title(" com.mobihop.file-transfer "),
            "MobiHop · 文件传输"
        );
        assert_eq!(
            plugin_window_title("com.mobihop.relay-deploy"),
            "MobiHop · 中继部署"
        );
        assert_eq!(
            plugin_window_title("com.example.custom"),
            "插件 · com.example.custom"
        );
        assert!(identity_for_plugin("com.example.custom").is_none());
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn embedded_icons_create_valid_windows_handles() {
        use windows_sys::Win32::UI::WindowsAndMessaging::{CreateIconFromResourceEx, DestroyIcon};
        for identity in [&REMOTE_DESKTOP, &FILE_TRANSFER, &RELAY_DEPLOY] {
            for size in [16i32, 32, 48] {
                let bytes = select_ico_frame(identity.ico, size as u32).expect("ICO 帧");
                let hicon = unsafe {
                    CreateIconFromResourceEx(
                        bytes.as_ptr(),
                        bytes.len() as u32,
                        1,
                        0x0003_0000,
                        size,
                        size,
                        0,
                    )
                };
                assert!(!hicon.is_null(), "{} {size}px 图标创建失败", identity.key);
                unsafe {
                    DestroyIcon(hicon);
                }
            }
        }
    }
}
