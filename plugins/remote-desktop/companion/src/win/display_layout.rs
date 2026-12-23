//! Phase 3：被控端显示器分辨率临时切换 + 显示布局自动恢复（含崩溃恢复）。
//!
//! 仅在显式开启 `follow_viewer_resolution` 且主控端请求时才会调用；任何模式切换前
//! 先把原始显示模式原子写入磁盘的 pending 文件，正常断连在 `Drop` 中恢复，进程崩溃
//! 或被杀后下一次 Host 启动调用 `recover_pending()` 自动恢复并清理记录。

use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SavedDisplayMode {
    pub width: i32,
    pub height: i32,
    pub bits_per_pel: u32,
    pub display_frequency: u32,
}

fn pending_path() -> Option<PathBuf> {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share")))
        .or_else(|| std::env::var_os("TMPDIR").map(PathBuf::from))?;
    Some(
        base.join("MobiHop")
            .join("remote-desktop")
            .join("display_layout_pending.json"),
    )
}

fn save_pending(mode: &SavedDisplayMode) -> Result<(), String> {
    let Some(path) = pending_path() else {
        return Err("no writable app data directory for display layout snapshot".into());
    };
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("create display layout dir failed: {e}"))?;
    }
    let tmp = path.with_extension("json.tmp");
    let json = serde_json::to_vec_pretty(mode)
        .map_err(|e| format!("serialize display layout snapshot failed: {e}"))?;
    std::fs::write(&tmp, json).map_err(|e| format!("write display layout tmp failed: {e}"))?;
    std::fs::rename(&tmp, &path).map_err(|e| format!("commit display layout snapshot failed: {e}"))
}

fn load_pending() -> Option<SavedDisplayMode> {
    let path = pending_path()?;
    let bytes = std::fs::read(path).ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn clear_pending() {
    if let Some(path) = pending_path() {
        let _ = std::fs::remove_file(path);
    }
}

#[cfg(windows)]
mod win {
    use super::*;
    use windows::core::PCWSTR;
    use windows::Win32::Graphics::Gdi::{
        ChangeDisplaySettingsExW, EnumDisplaySettingsW, CDS_TYPE, DEVMODEW, DISP_CHANGE_SUCCESSFUL,
        DM_BITSPERPEL, DM_DISPLAYFREQUENCY, DM_PELSHEIGHT, DM_PELSWIDTH, ENUM_CURRENT_SETTINGS,
    };

    fn current_mode() -> Option<SavedDisplayMode> {
        let mut dm = DEVMODEW {
            dmSize: std::mem::size_of::<DEVMODEW>() as u16,
            ..Default::default()
        };
        let ok = unsafe { EnumDisplaySettingsW(PCWSTR::null(), ENUM_CURRENT_SETTINGS, &mut dm) };
        if !ok.as_bool() {
            return None;
        }
        Some(SavedDisplayMode {
            width: dm.dmPelsWidth as i32,
            height: dm.dmPelsHeight as i32,
            bits_per_pel: dm.dmBitsPerPel,
            display_frequency: dm.dmDisplayFrequency,
        })
    }

    fn apply_saved(mode: &SavedDisplayMode) -> Result<(), String> {
        let mut dm = DEVMODEW {
            dmSize: std::mem::size_of::<DEVMODEW>() as u16,
            ..Default::default()
        };
        let ok = unsafe { EnumDisplaySettingsW(PCWSTR::null(), ENUM_CURRENT_SETTINGS, &mut dm) };
        if !ok.as_bool() {
            return Err("EnumDisplaySettingsW(current) failed".into());
        }
        dm.dmPelsWidth = mode.width as u32;
        dm.dmPelsHeight = mode.height as u32;
        dm.dmBitsPerPel = mode.bits_per_pel;
        dm.dmDisplayFrequency = mode.display_frequency;
        dm.dmFields = DM_PELSWIDTH
            | DM_PELSHEIGHT
            | DM_BITSPERPEL
            | if mode.display_frequency > 1 {
                DM_DISPLAYFREQUENCY
            } else {
                Default::default()
            };
        let res =
            unsafe { ChangeDisplaySettingsExW(PCWSTR::null(), Some(&dm), None, CDS_TYPE(0), None) };
        if res == DISP_CHANGE_SUCCESSFUL {
            Ok(())
        } else {
            Err(format!(
                "ChangeDisplaySettingsExW restore failed: code {}",
                res.0
            ))
        }
    }

    fn find_mode(width: u32, height: u32, bpp: u32, prefer_hz: u32) -> Option<DEVMODEW> {
        let mut fallback: Option<DEVMODEW> = None;
        for idx in 0u32..512 {
            let mut dm = DEVMODEW {
                dmSize: std::mem::size_of::<DEVMODEW>() as u16,
                ..Default::default()
            };
            let ok = unsafe {
                EnumDisplaySettingsW(
                    PCWSTR::null(),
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
            let res = unsafe {
                ChangeDisplaySettingsExW(PCWSTR::null(), Some(&mode), None, CDS_TYPE(0), None)
            };
            if res == DISP_CHANGE_SUCCESSFUL {
                self.switched = true;
                true
            } else {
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
            self.switched = false;
            if let Some(saved) = &self.saved {
                if let Err(e) = apply_saved(saved) {
                    crate::log_diag(&format!("[rd-display] restore original layout failed: {e}"));
                    return;
                }
            }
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
            width: 2560,
            height: 1440,
            bits_per_pel: 32,
            display_frequency: 60,
        };
        let json = serde_json::to_string(&m).unwrap();
        let back: SavedDisplayMode = serde_json::from_str(&json).unwrap();
        assert_eq!(back, m);
    }
}
