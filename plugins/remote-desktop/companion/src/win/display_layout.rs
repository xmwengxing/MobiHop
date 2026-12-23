//! Phase 3：被控端显示器分辨率临时切换 + 显示布局自动恢复（含崩溃恢复）。
//!
//! 仅在显式开启 `follow_viewer_resolution` 且主控端请求时才会调用；任何模式切换前
//! 先把原始显示模式原子写入磁盘的 pending 文件，正常断连在 `Drop` 中恢复，进程崩溃
//! 或被杀后下一次 Host 启动调用 `recover_pending()` 自动恢复并清理记录。

use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SavedDisplayMode {
    /// Wave 4：保存快照所属显示设备名（`\\.\DISPLAYx`）以及方向/坐标，
    /// 多显示器场景只恢复被切换的那块屏（旧 pending 缺字段时按默认值兼容）。
    #[serde(default)]
    pub device_name: String,
    pub width: i32,
    pub height: i32,
    pub bits_per_pel: u32,
    pub display_frequency: u32,
    #[serde(default)]
    pub orientation: u32,
    #[serde(default)]
    pub position_x: i32,
    #[serde(default)]
    pub position_y: i32,
}

fn app_data_dir() -> Option<PathBuf> {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share")))
        .or_else(|| std::env::var_os("TMPDIR").map(PathBuf::from))?;
    Some(base.join("MobiHop").join("remote-desktop"))
}

/// Wave 4：供其它显示模式守卫（ZakoDisplay）复用同一套原子 pending 快照读写。
pub(crate) fn save_pending_json<T: serde::Serialize>(
    file_name: &str,
    value: &T,
) -> Result<(), String> {
    let Some(dir) = app_data_dir() else {
        return Err("no writable app data directory for display snapshot".into());
    };
    std::fs::create_dir_all(&dir)
        .map_err(|e| format!("create display snapshot dir failed: {e}"))?;
    let path = dir.join(file_name);
    let tmp = path.with_extension("json.tmp");
    let json = serde_json::to_vec_pretty(value)
        .map_err(|e| format!("serialize display snapshot failed: {e}"))?;
    std::fs::write(&tmp, json).map_err(|e| format!("write display snapshot tmp failed: {e}"))?;
    std::fs::rename(&tmp, &path).map_err(|e| format!("commit display snapshot failed: {e}"))
}

pub(crate) fn load_pending_json<T: serde::de::DeserializeOwned>(file_name: &str) -> Option<T> {
    let path = app_data_dir()?.join(file_name);
    let bytes = std::fs::read(path).ok()?;
    serde_json::from_slice(&bytes).ok()
}

pub(crate) fn clear_pending_json(file_name: &str) {
    if let Some(dir) = app_data_dir() {
        let _ = std::fs::remove_file(dir.join(file_name));
    }
}

fn save_pending(mode: &SavedDisplayMode) -> Result<(), String> {
    save_pending_json("display_layout_pending.json", mode)
}

fn load_pending() -> Option<SavedDisplayMode> {
    load_pending_json("display_layout_pending.json")
}

fn clear_pending() {
    clear_pending_json("display_layout_pending.json");
}

#[cfg(windows)]
mod win {
    use super::*;
    use windows::core::PCWSTR;
    use windows::Win32::Graphics::Gdi::{
        ChangeDisplaySettingsExW, EnumDisplaySettingsW, CDS_TYPE, DEVMODEW,
        DEVMODE_DISPLAY_ORIENTATION, DISP_CHANGE_SUCCESSFUL, DM_BITSPERPEL, DM_DISPLAYFREQUENCY,
        DM_DISPLAYORIENTATION, DM_PELSHEIGHT, DM_PELSWIDTH, DM_POSITION, ENUM_CURRENT_SETTINGS,
    };

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// 以设备名为准构造 PCWSTR；空设备名时回退主显示器（`PCWSTR::null()`，兼容旧 pending）。
    fn device_ptr(device_name: &str) -> (Vec<u16>, PCWSTR) {
        let w = wide(device_name);
        if device_name.is_empty() {
            (Vec::new(), PCWSTR::null())
        } else {
            let ptr = PCWSTR(w.as_ptr());
            (w, ptr)
        }
    }

    fn current_mode() -> Option<SavedDisplayMode> {
        let mut dm = DEVMODEW {
            dmSize: std::mem::size_of::<DEVMODEW>() as u16,
            ..Default::default()
        };
        let ok = unsafe { EnumDisplaySettingsW(PCWSTR::null(), ENUM_CURRENT_SETTINGS, &mut dm) };
        if !ok.as_bool() {
            return None;
        }
        let end = dm
            .dmDeviceName
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(dm.dmDeviceName.len());
        let device_name = String::from_utf16_lossy(&dm.dmDeviceName[..end])
            .trim()
            .to_string();
        let (orientation, position_x, position_y) = unsafe {
            (
                dm.Anonymous1.Anonymous2.dmDisplayOrientation.0,
                dm.Anonymous1.Anonymous2.dmPosition.x,
                dm.Anonymous1.Anonymous2.dmPosition.y,
            )
        };
        Some(SavedDisplayMode {
            device_name,
            width: dm.dmPelsWidth as i32,
            height: dm.dmPelsHeight as i32,
            bits_per_pel: dm.dmBitsPerPel,
            display_frequency: dm.dmDisplayFrequency,
            orientation,
            position_x,
            position_y,
        })
    }

    fn apply_saved(mode: &SavedDisplayMode) -> Result<(), String> {
        let (_w, dev) = device_ptr(&mode.device_name);
        let mut dm = DEVMODEW {
            dmSize: std::mem::size_of::<DEVMODEW>() as u16,
            ..Default::default()
        };
        let ok = unsafe { EnumDisplaySettingsW(dev, ENUM_CURRENT_SETTINGS, &mut dm) };
        if !ok.as_bool() {
            return Err("EnumDisplaySettingsW(current) failed".into());
        }
        dm.dmPelsWidth = mode.width as u32;
        dm.dmPelsHeight = mode.height as u32;
        dm.dmBitsPerPel = mode.bits_per_pel;
        dm.dmDisplayFrequency = mode.display_frequency;
        dm.Anonymous1.Anonymous2.dmDisplayOrientation =
            DEVMODE_DISPLAY_ORIENTATION(mode.orientation);
        dm.Anonymous1.Anonymous2.dmPosition.x = mode.position_x;
        dm.Anonymous1.Anonymous2.dmPosition.y = mode.position_y;
        dm.dmFields = DM_PELSWIDTH
            | DM_PELSHEIGHT
            | DM_BITSPERPEL
            | DM_DISPLAYORIENTATION
            | DM_POSITION
            | if mode.display_frequency > 1 {
                DM_DISPLAYFREQUENCY
            } else {
                Default::default()
            };
        let res = unsafe { ChangeDisplaySettingsExW(dev, Some(&dm), None, CDS_TYPE(0), None) };
        if res == DISP_CHANGE_SUCCESSFUL {
            Ok(())
        } else {
            Err(format!(
                "ChangeDisplaySettingsExW restore failed: code {}",
                res.0
            ))
        }
    }

    fn find_mode(
        device_name: &str,
        width: u32,
        height: u32,
        bpp: u32,
        prefer_hz: u32,
    ) -> Option<DEVMODEW> {
        let (_w, dev) = device_ptr(device_name);
        let mut fallback: Option<DEVMODEW> = None;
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
            if dm.dmPelsWidth == width && dm.dmPelsHeight == height && dm.dmBitsPerPel == bpp {
                if prefer_hz > 1 && dm.dmDisplayFrequency == prefer_hz {
                    return Some(dm);
                }
                if fallback.is_none() {
                    fallback = Some(dm);
                }
            }
        }
        fallback
    }

    pub struct DisplayLayoutGuard {
        saved: Option<SavedDisplayMode>,
        switched: bool,
    }

    impl DisplayLayoutGuard {
        /// 在 Host 启动时调用：若上次会话异常退出留下 pending 快照，先恢复原显示模式。
        pub fn recover_pending() -> Option<SavedDisplayMode> {
            let saved = load_pending()?;
            match apply_saved(&saved) {
                Ok(()) => {
                    clear_pending();
                    Some(saved)
                }
                Err(e) => {
                    crate::log_diag(&format!(
                        "[rd-display] recover pending display layout failed: {e}"
                    ));
                    None
                }
            }
        }

        pub fn capture() -> Self {
            let saved = current_mode();
            Self {
                saved,
                switched: false,
            }
        }

        /// 临时切到指定分辨率（仅显式开启 follow_viewer_resolution 时由主控端请求触发）。
        pub fn apply_resolution(&mut self, width: u32, height: u32) -> bool {
            let Some(saved) = self.saved.clone() else {
                return false;
            };
            // 尺寸已是目标或超出 4K 上限时不做无意义的模式切换（避免闪烁）。
            if width == 0 || height == 0 || width > 3840 || height > 2160 {
                return false;
            }
            if width == saved.width as u32 && height == saved.height as u32 {
                if self.switched {
                    // 主控端切回原始分辨率：等价于立即恢复原显示模式并清理 pending 快照。
                    return match apply_saved(&saved) {
                        Ok(()) => {
                            clear_pending();
                            self.switched = false;
                            true
                        }
                        Err(e) => {
                            crate::log_diag(&format!(
                                "[rd-display] restore original layout failed: {e}"
                            ));
                            false
                        }
                    };
                }
                return false;
            }
            let Some(mode) = find_mode(
                &saved.device_name,
                width,
                height,
                saved.bits_per_pel.max(32),
                saved.display_frequency,
            ) else {
                return false;
            };
            // 先写 pending 快照再切换，保证切换过程中崩溃也能在下次启动恢复。
            if let Err(e) = save_pending(&saved) {
                crate::log_diag(&format!(
                    "[rd-display] refuse resolution switch without snapshot: {e}"
                ));
                return false;
            }
            let (_w, dev) = device_ptr(&saved.device_name);
            let res =
                unsafe { ChangeDisplaySettingsExW(dev, Some(&mode), None, CDS_TYPE(0), None) };
            if res == DISP_CHANGE_SUCCESSFUL {
                self.switched = true;
                true
            } else {
                // Wave 4：切换失败时当前模式未变，清理 pending 避免下次启动做无意义恢复。
                clear_pending();
                crate::log_diag(&format!(
                    "[rd-display] ChangeDisplaySettingsExW({width}x{height}) failed: code {}",
                    res.0
                ));
                false
            }
        }

        pub fn restore(&mut self) {
            if !self.switched {
                return;
            }
            if let Some(saved) = &self.saved {
                if let Err(e) = apply_saved(saved) {
                    // Wave 4：恢复失败保留 switched 与 pending 快照，便于后续重试/下次启动恢复。
                    crate::log_diag(&format!("[rd-display] restore original layout failed: {e}"));
                    return;
                }
            }
            self.switched = false;
            clear_pending();
        }
    }

    impl Drop for DisplayLayoutGuard {
        fn drop(&mut self) {
            self.restore();
        }
    }
}

#[cfg(not(windows))]
mod win {
    use super::*;

    pub struct DisplayLayoutGuard;

    impl DisplayLayoutGuard {
        pub fn recover_pending() -> Option<SavedDisplayMode> {
            None
        }
        pub fn capture() -> Self {
            Self
        }
        pub fn apply_resolution(&mut self, _width: u32, _height: u32) -> bool {
            false
        }
        pub fn restore(&mut self) {}
    }
}

pub use win::DisplayLayoutGuard;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saved_display_mode_json_roundtrip() {
        let m = SavedDisplayMode {
            device_name: r"\\.\DISPLAY2".into(),
            width: 2560,
            height: 1440,
            bits_per_pel: 32,
            display_frequency: 60,
            orientation: 1,
            position_x: 1920,
            position_y: 0,
        };
        let json = serde_json::to_string(&m).unwrap();
        let back: SavedDisplayMode = serde_json::from_str(&json).unwrap();
        assert_eq!(back, m);

        // Wave 4：兼容旧版 pending（无设备名/方向/坐标字段）。
        let legacy = r#"{"width":1920,"height":1080,"bits_per_pel":32,"display_frequency":60}"#;
        let old: SavedDisplayMode = serde_json::from_str(legacy).unwrap();
        assert!(old.device_name.is_empty());
        assert_eq!(old.orientation, 0);
        assert_eq!((old.position_x, old.position_y), (0, 0));
    }
}
