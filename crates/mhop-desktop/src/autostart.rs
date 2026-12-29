//! 桌面端开机启动项（Windows 当前用户 `Run` 注册表项）。
//!
//! 只登记 `mhop-desktop.exe --silent`，不在这里写系统服务或提权任务：
//! - 已安装后台服务时，服务随 Windows 启动在登录前拉起节点与开机加载的插件；
//!   登录后这里只启动托盘图标，默认不弹出控制台窗口；
//! - 未安装后台服务时，托盘启动后沿用既有 `ensure_backend` 逻辑，在需要时拉起
//!   前台节点（Windows 上通过 UAC 授权），关闭托盘退出时由桌面端停止该前台节点。
//!
//! 开机启动是**当前用户**偏好，不需要管理员权限即可开关；重复开启会刷新为当前
//! 可执行文件路径，避免程序升级或更换安装目录后仍指向旧路径。

use std::path::Path;

use serde::Serialize;

/// 开机启动状态（供完整控制台设置页读取）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AutostartState {
    pub supported: bool,
    pub enabled: bool,
}

/// 开机启动命令行：可执行文件路径加引号（兼容含空格路径），并静默进入托盘。
pub fn launch_command_for(exe: &Path) -> String {
    format!("\"{}\" --silent", exe.display())
}

/// 当前桌面端进程对应的开机启动命令行。
pub fn current_launch_command() -> Result<String, String> {
    let exe = std::env::current_exe().map_err(|e| format!("无法定位桌面端程序路径：{e}"))?;
    Ok(launch_command_for(&exe))
}

#[cfg(windows)]
mod imp {
    use std::ptr;

    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegQueryValueExW, RegSetValueExW, HKEY,
        HKEY_CURRENT_USER, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_OPTION_NON_VOLATILE, REG_SZ,
    };

    use super::{current_launch_command, AutostartState};

    pub(super) const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
    pub(super) const VALUE_NAME: &str = "MobiHop";
    const ERROR_FILE_NOT_FOUND: u32 = 2;

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn error_code_label(code: u32) -> String {
        format!("Windows 错误码 {code}")
    }

    fn open_run_key(access: u32) -> Result<HKEY, String> {
        let subkey = wide(RUN_KEY);
        let mut key: HKEY = ptr::null_mut();
        let rc = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                subkey.as_ptr(),
                0,
                ptr::null(),
                REG_OPTION_NON_VOLATILE,
                access,
                ptr::null(),
                &mut key,
                ptr::null_mut(),
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(format!(
                "打开开机启动注册表项失败（{}）",
                error_code_label(rc)
            ));
        }
        Ok(key)
    }

    pub(super) fn query_named(name: &str) -> Result<bool, String> {
        let key = open_run_key(KEY_QUERY_VALUE)?;
        let value = wide(name);
        let mut size = 0u32;
        let rc = unsafe {
            RegQueryValueExW(
                key,
                value.as_ptr(),
                ptr::null(),
                ptr::null_mut(),
                ptr::null_mut(),
                &mut size,
            )
        };
        unsafe { RegCloseKey(key) };
        match rc {
            ERROR_SUCCESS => Ok(true),
            ERROR_FILE_NOT_FOUND => Ok(false),
            other => Err(format!("读取开机启动项失败（{}）", error_code_label(other))),
        }
    }

    #[cfg(test)]
    pub(super) fn read_named(name: &str) -> Result<Option<String>, String> {
        let key = open_run_key(KEY_QUERY_VALUE)?;
        let value = wide(name);
        let mut size = 0u32;
        let rc = unsafe {
            RegQueryValueExW(
                key,
                value.as_ptr(),
                ptr::null(),
                ptr::null_mut(),
                ptr::null_mut(),
                &mut size,
            )
        };
        if rc == ERROR_FILE_NOT_FOUND {
            unsafe { RegCloseKey(key) };
            return Ok(None);
        }
        if rc != ERROR_SUCCESS {
            unsafe { RegCloseKey(key) };
            return Err(format!("读取开机启动项失败（{}）", error_code_label(rc)));
        }
        // REG_SZ 的字节数应为偶数；额外预留一个 UTF-16 终止符避免无终止符数据越界。
        let mut buffer = vec![0u16; (size as usize / 2).max(1) + 1];
        let mut byte_len = (buffer.len() * 2) as u32;
        let rc = unsafe {
            RegQueryValueExW(
                key,
                value.as_ptr(),
                ptr::null(),
                ptr::null_mut(),
                buffer.as_mut_ptr().cast(),
                &mut byte_len,
            )
        };
        unsafe { RegCloseKey(key) };
        if rc != ERROR_SUCCESS {
            return Err(format!("读取开机启动项失败（{}）", error_code_label(rc)));
        }
        let mut len = (byte_len as usize / 2).min(buffer.len());
        while len > 0 && buffer[len - 1] == 0 {
            len -= 1;
        }
        Ok(Some(String::from_utf16_lossy(&buffer[..len])))
    }

    pub(super) fn set_named(name: &str, command: &str) -> Result<(), String> {
        let key = open_run_key(KEY_QUERY_VALUE | KEY_SET_VALUE)?;
        let value = wide(name);
        let data = wide(command);
        let rc = unsafe {
            RegSetValueExW(
                key,
                value.as_ptr(),
                0,
                REG_SZ,
                data.as_ptr().cast(),
                (data.len() * 2) as u32,
            )
        };
        unsafe { RegCloseKey(key) };
        if rc != ERROR_SUCCESS {
            return Err(format!("写入开机启动项失败（{}）", error_code_label(rc)));
        }
        Ok(())
    }

    pub(super) fn delete_named(name: &str) -> Result<(), String> {
        let key = open_run_key(KEY_SET_VALUE)?;
        let value = wide(name);
        let rc = unsafe { RegDeleteValueW(key, value.as_ptr()) };
        unsafe { RegCloseKey(key) };
        match rc {
            ERROR_SUCCESS | ERROR_FILE_NOT_FOUND => Ok(()),
            other => Err(format!("删除开机启动项失败（{}）", error_code_label(other))),
        }
    }

    pub fn state() -> AutostartState {
        AutostartState {
            supported: true,
            enabled: query_named(VALUE_NAME).unwrap_or(false),
        }
    }

    pub fn set_enabled(enabled: bool) -> Result<AutostartState, String> {
        if enabled {
            let command = current_launch_command()?;
            set_named(VALUE_NAME, &command)?;
        } else {
            delete_named(VALUE_NAME)?;
        }
        Ok(AutostartState {
            supported: true,
            enabled: query_named(VALUE_NAME)?,
        })
    }
}

#[cfg(not(windows))]
mod imp {
    use super::AutostartState;

    pub fn state() -> AutostartState {
        AutostartState {
            supported: false,
            enabled: false,
        }
    }

    pub fn set_enabled(_enabled: bool) -> Result<AutostartState, String> {
        Err("当前平台暂不支持在控制台设置开机启动，请使用系统自带的登录项设置".into())
    }
}

/// 读取当前用户的开机启动开关状态。
pub fn state() -> AutostartState {
    imp::state()
}

/// 开启或关闭当前用户的开机启动。
pub fn set_enabled(enabled: bool) -> Result<AutostartState, String> {
    imp::set_enabled(enabled)
}

/// Tauri IPC：完整控制台设置页读取开机启动状态。
#[tauri::command]
pub fn mh_get_autostart() -> Result<AutostartState, String> {
    Ok(state())
}

/// Tauri IPC：完整控制台设置页切换开机启动状态。
#[tauri::command]
pub fn mh_set_autostart(enabled: bool) -> Result<AutostartState, String> {
    set_enabled(enabled)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::launch_command_for;

    #[test]
    fn launch_command_quotes_spaces_and_is_silent() {
        let command = launch_command_for(Path::new(r"C:\Program Files\MobiHop\mhop-desktop.exe"));
        assert_eq!(
            command,
            r#""C:\Program Files\MobiHop\mhop-desktop.exe" --silent"#
        );
    }

    #[cfg(windows)]
    #[test]
    fn registry_value_roundtrip_uses_current_user_run_key() {
        let name = format!("MobiHopAutostartTest-{}", std::process::id());
        let command = launch_command_for(Path::new(r"C:\Program Files\MobiHop\mhop-desktop.exe"));
        let _ = super::imp::delete_named(&name);
        assert!(!super::imp::query_named(&name).unwrap());
        super::imp::set_named(&name, &command).unwrap();
        assert!(super::imp::query_named(&name).unwrap());
        assert_eq!(
            super::imp::read_named(&name).unwrap().as_deref(),
            Some(command.as_str())
        );
        super::imp::delete_named(&name).unwrap();
        assert!(!super::imp::query_named(&name).unwrap());
        assert_eq!(super::imp::read_named(&name).unwrap(), None);
    }
}
