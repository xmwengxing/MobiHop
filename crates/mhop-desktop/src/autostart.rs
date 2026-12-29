//! 桌面端开机启动项（当前用户级）：Windows `Run` 注册表项、macOS LaunchAgent、
//! Linux XDG autostart。
//!
//! 只登记桌面端 `--silent`（静默进入托盘），不在这里写系统服务或提权任务：
//! - 已安装后台服务时，服务随系统启动（登录前）拉起节点与开机加载的插件；
//!   用户登录后这里只启动托盘图标，默认不弹出控制台窗口；
//! - 未安装后台服务时，托盘启动后沿用既有 `ensure_backend` 逻辑，在需要时拉起
//!   前台节点，关闭托盘退出时由桌面端停止该前台节点。
//!
//! 开机启动是**当前用户**偏好，不需要管理员权限即可开关；重复开启会刷新为当前
//! 可执行文件路径，避免程序升级或更换安装目录后仍指向旧路径。
//!
//! 与安装包默认自启项的关系：
//! - Windows：安装包不写当前用户 `Run`，设置页是唯一入口。
//! - macOS：安装包 postinstall 默认写入 `~/Library/LaunchAgents/dev.mobihop.desktop.plist`；
//!   设置页关闭时删除该 plist 并写入 `autostart-disabled` 标记，安装/升级脚本看到标记
//!   不会再强行恢复默认登录项。
//! - Linux：deb 默认写入系统级 `/etc/xdg/autostart/mobihop-desktop.desktop`；设置页关闭时
//!   写入同名用户级 `~/.config/autostart/mobihop-desktop.desktop`（`Hidden=true`）覆盖它，
//!   开启时改写为用户级启用项。这样不修改系统目录、也不需要 root。

use std::path::{Path, PathBuf};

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

fn current_exe_path() -> Result<PathBuf, String> {
    std::env::current_exe().map_err(|e| format!("无法定位桌面端程序路径：{e}"))
}

/// 当前桌面端进程对应的开机启动命令行。
pub fn current_launch_command() -> Result<String, String> {
    Ok(launch_command_for(&current_exe_path()?))
}

#[cfg(any(target_os = "macos", test))]
const MACOS_LAUNCH_AGENT_LABEL: &str = "dev.mobihop.desktop";

#[cfg(any(target_os = "macos", test))]
fn xml_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

/// macOS 用户级 LaunchAgent 路径（与安装包 postinstall 写入的路径一致）。
#[cfg(any(target_os = "macos", test))]
pub(crate) fn macos_launch_agent_path(home: &Path) -> PathBuf {
    home.join("Library")
        .join("LaunchAgents")
        .join(format!("{MACOS_LAUNCH_AGENT_LABEL}.plist"))
}

/// 用户主动关闭开机启动后留下的标记，安装/升级脚本据此保留用户选择。
#[cfg(any(target_os = "macos", test))]
pub(crate) fn macos_autostart_disabled_marker(home: &Path) -> PathBuf {
    home.join("Library")
        .join("Application Support")
        .join("MobiHop")
        .join("autostart-disabled")
}

/// macOS LaunchAgent plist 内容；ProgramArguments 指向当前桌面端可执行文件。
#[cfg(any(target_os = "macos", test))]
pub(crate) fn macos_launch_agent_plist(exe: &Path) -> String {
    let exe = xml_escape(&exe.to_string_lossy());
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key><string>{label}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{exe}</string>
        <string>--silent</string>
    </array>
    <key>RunAtLoad</key><true/>
    <key>LimitLoadToSessionType</key><string>Aqua</string>
    <key>ProcessType</key><string>Interactive</string>
    <key>StandardOutPath</key><string>/dev/null</string>
    <key>StandardErrorPath</key><string>/dev/null</string>
</dict>
</plist>
"#,
        label = MACOS_LAUNCH_AGENT_LABEL,
        exe = exe,
    )
}

#[cfg(any(target_os = "macos", test))]
pub(crate) fn macos_autostart_enabled_in(home: &Path) -> bool {
    macos_launch_agent_path(home).is_file()
}

#[cfg(any(target_os = "macos", test))]
pub(crate) fn macos_set_enabled_in(home: &Path, enabled: bool, exe: &Path) -> Result<bool, String> {
    let plist = macos_launch_agent_path(home);
    let marker = macos_autostart_disabled_marker(home);
    if enabled {
        remove_file_if_exists(&marker)?;
        if let Some(parent) = plist.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("创建 macOS LaunchAgents 目录失败：{e}"))?;
        }
        std::fs::write(&plist, macos_launch_agent_plist(exe))
            .map_err(|e| format!("写入 macOS 登录启动项失败：{e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&plist, std::fs::Permissions::from_mode(0o644));
        }
    } else {
        // 只移除 plist，不在当前桌面端正在运行时调用 launchctl bootout：
        // 若当前托盘正是由该 LaunchAgent 拉起，bootout 会直接结束当前进程。
        // 删除 plist 后下次登录不会加载；本次会话中的已启动进程可正常退出。
        remove_file_if_exists(&plist)?;
        if let Some(parent) = marker.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("创建 macOS 用户数据目录失败：{e}"))?;
        }
        std::fs::write(&marker, b"disabled\n")
            .map_err(|e| format!("写入 macOS 开机启动偏好标记失败：{e}"))?;
    }
    Ok(macos_autostart_enabled_in(home))
}

#[cfg(any(target_os = "linux", test))]
pub(crate) const LINUX_AUTOSTART_FILENAME: &str = "mobihop-desktop.desktop";

#[cfg(any(target_os = "linux", test))]
pub(crate) fn linux_autostart_user_path(config_home: &Path) -> PathBuf {
    config_home.join("autostart").join(LINUX_AUTOSTART_FILENAME)
}

#[cfg(any(target_os = "linux", test))]
fn desktop_exec_quote(path: &Path) -> String {
    let mut out = String::from("\"");
    for ch in path.to_string_lossy().chars() {
        match ch {
            '"' | '`' | '$' | '\\' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out.push('"');
    out
}

/// Linux 用户级启用项（覆盖系统级 `/etc/xdg/autostart/mobihop-desktop.desktop`）。
#[cfg(any(target_os = "linux", test))]
pub(crate) fn linux_autostart_entry(exe: &Path) -> String {
    format!(
        "[Desktop Entry]\nType=Application\nName=MobiHop 桌面托盘\nExec={} --silent\nIcon=mobihop\nTerminal=false\nNoDisplay=true\nX-GNOME-Autostart-enabled=true\nX-GNOME-Autostart-Delay=3\n",
        desktop_exec_quote(exe)
    )
}

/// XDG 标准禁用覆盖：同名用户级文件 + `Hidden=true`，桌面环境会忽略系统级条目。
#[cfg(any(target_os = "linux", test))]
pub(crate) fn linux_autostart_hidden_entry(exe: &Path) -> String {
    format!(
        "[Desktop Entry]\nType=Application\nName=MobiHop 桌面托盘\nExec={} --silent\nIcon=mobihop\nTerminal=false\nNoDisplay=true\nHidden=true\nX-GNOME-Autostart-enabled=false\n",
        desktop_exec_quote(exe)
    )
}

#[cfg(any(target_os = "linux", test))]
fn desktop_entry_is_enabled(content: &str) -> bool {
    let mut hidden = false;
    let mut gnome_enabled = true;
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('[') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        if key.eq_ignore_ascii_case("Hidden") && value.eq_ignore_ascii_case("true") {
            hidden = true;
        }
        if key.eq_ignore_ascii_case("X-GNOME-Autostart-enabled")
            && value.eq_ignore_ascii_case("false")
        {
            gnome_enabled = false;
        }
    }
    !hidden && gnome_enabled
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn linux_autostart_enabled_in(user_path: &Path, system_paths: &[PathBuf]) -> bool {
    if user_path.exists() {
        return std::fs::read_to_string(user_path)
            .map(|content| desktop_entry_is_enabled(&content))
            .unwrap_or(false);
    }
    system_paths.iter().any(|path| {
        if !path.is_file() {
            return false;
        }
        std::fs::read_to_string(path)
            .map(|content| desktop_entry_is_enabled(&content))
            .unwrap_or(true)
    })
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn linux_set_enabled_in(
    user_path: &Path,
    system_paths: &[PathBuf],
    enabled: bool,
    exe: &Path,
) -> Result<bool, String> {
    if enabled {
        if let Some(parent) = user_path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("创建 XDG autostart 目录失败：{e}"))?;
        }
        std::fs::write(user_path, linux_autostart_entry(exe))
            .map_err(|e| format!("写入 XDG autostart 启动项失败：{e}"))?;
    } else if system_paths.iter().any(|path| path.is_file()) {
        if let Some(parent) = user_path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("创建 XDG autostart 目录失败：{e}"))?;
        }
        std::fs::write(user_path, linux_autostart_hidden_entry(exe))
            .map_err(|e| format!("写入 XDG autostart 禁用覆盖失败：{e}"))?;
    } else {
        remove_file_if_exists(user_path)?;
    }
    Ok(linux_autostart_enabled_in(user_path, system_paths))
}

#[cfg(any(target_os = "linux", target_os = "macos", test))]
fn remove_file_if_exists(path: &Path) -> Result<(), String> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("删除开机启动项失败（{}）：{err}", path.display())),
    }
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

#[cfg(target_os = "macos")]
mod imp {
    use std::path::PathBuf;

    use super::{
        current_exe_path, macos_autostart_enabled_in, macos_set_enabled_in, AutostartState,
    };

    fn home_dir() -> Result<PathBuf, String> {
        std::env::var_os("HOME")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| "无法定位当前用户主目录（HOME）".to_string())
    }

    pub fn state() -> AutostartState {
        let enabled = home_dir()
            .map(|home| macos_autostart_enabled_in(&home))
            .unwrap_or(false);
        AutostartState {
            supported: true,
            enabled,
        }
    }

    pub fn set_enabled(enabled: bool) -> Result<AutostartState, String> {
        let home = home_dir()?;
        let exe = current_exe_path()?;
        let now_enabled = macos_set_enabled_in(&home, enabled, &exe)?;
        Ok(AutostartState {
            supported: true,
            enabled: now_enabled,
        })
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use std::path::{Path, PathBuf};

    use super::{
        current_exe_path, linux_autostart_enabled_in, linux_autostart_user_path,
        linux_set_enabled_in, AutostartState, LINUX_AUTOSTART_FILENAME,
    };

    fn user_config_home() -> Result<PathBuf, String> {
        if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME").filter(|value| !value.is_empty()) {
            return Ok(PathBuf::from(xdg));
        }
        std::env::var_os("HOME")
            .filter(|value| !value.is_empty())
            .map(|home| PathBuf::from(home).join(".config"))
            .ok_or_else(|| "无法定位当前用户配置目录（XDG_CONFIG_HOME / HOME）".to_string())
    }

    fn system_autostart_paths() -> Vec<PathBuf> {
        let config_dirs = std::env::var_os("XDG_CONFIG_DIRS")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/etc/xdg"));
        config_dirs
            .to_string_lossy()
            .split(':')
            .filter(|dir| !dir.is_empty())
            .map(|dir| {
                Path::new(dir)
                    .join("autostart")
                    .join(LINUX_AUTOSTART_FILENAME)
            })
            .collect()
    }

    pub fn state() -> AutostartState {
        let enabled = user_config_home()
            .map(|config_home| {
                let user_path = linux_autostart_user_path(&config_home);
                linux_autostart_enabled_in(&user_path, &system_autostart_paths())
            })
            .unwrap_or(false);
        AutostartState {
            supported: true,
            enabled,
        }
    }

    pub fn set_enabled(enabled: bool) -> Result<AutostartState, String> {
        let config_home = user_config_home()?;
        let user_path = linux_autostart_user_path(&config_home);
        let exe = current_exe_path()?;
        let now_enabled =
            linux_set_enabled_in(&user_path, &system_autostart_paths(), enabled, &exe)?;
        Ok(AutostartState {
            supported: true,
            enabled: now_enabled,
        })
    }
}

#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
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
    use std::path::{Path, PathBuf};
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::launch_command_for;
    #[cfg(any(target_os = "linux", test))]
    use super::{
        linux_autostart_enabled_in, linux_autostart_entry, linux_autostart_hidden_entry,
        linux_autostart_user_path, linux_set_enabled_in,
    };
    #[cfg(any(target_os = "macos", test))]
    use super::{
        macos_autostart_disabled_marker, macos_autostart_enabled_in, macos_launch_agent_path,
        macos_launch_agent_plist, macos_set_enabled_in,
    };

    fn temp_dir(tag: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "mobihop-autostart-test-{tag}-{}-{nonce}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn launch_command_quotes_spaces_and_is_silent() {
        let command = launch_command_for(Path::new(r"C:\Program Files\MobiHop\mhop-desktop.exe"));
        assert_eq!(
            command,
            r#""C:\Program Files\MobiHop\mhop-desktop.exe" --silent"#
        );
    }

    #[cfg(any(target_os = "macos", test))]
    #[test]
    fn macos_launch_agent_plist_is_valid_and_escapes_path() {
        let plist = macos_launch_agent_plist(Path::new(
            "/Applications/MobiHop.app/Contents/MacOS/mhop-desktop",
        ));
        assert!(plist.contains("<key>Label</key><string>dev.mobihop.desktop</string>"));
        assert!(plist
            .contains("<string>/Applications/MobiHop.app/Contents/MacOS/mhop-desktop</string>"));
        assert!(plist.contains("<string>--silent</string>"));
        assert!(plist.contains("<key>RunAtLoad</key><true/>"));
        assert!(plist.contains("<key>LimitLoadToSessionType</key><string>Aqua</string>"));

        let escaped = macos_launch_agent_plist(Path::new("/tmp/A & B <x>/mhop-desktop"));
        assert!(escaped.contains("<string>/tmp/A &amp; B &lt;x&gt;/mhop-desktop</string>"));
    }

    #[cfg(any(target_os = "macos", test))]
    #[test]
    fn macos_state_roundtrip_tracks_plist_and_marker() {
        let home = temp_dir("mac");
        let exe = Path::new("/Applications/MobiHop.app/Contents/MacOS/mhop-desktop");
        assert!(!macos_autostart_enabled_in(&home));
        assert!(macos_set_enabled_in(&home, true, exe).unwrap());
        assert!(macos_launch_agent_path(&home).is_file());
        assert!(!macos_autostart_disabled_marker(&home).exists());

        assert!(!macos_set_enabled_in(&home, false, exe).unwrap());
        assert!(!macos_launch_agent_path(&home).exists());
        assert!(macos_autostart_disabled_marker(&home).is_file());

        assert!(macos_set_enabled_in(&home, true, exe).unwrap());
        assert!(!macos_autostart_disabled_marker(&home).exists());
        let content = std::fs::read_to_string(macos_launch_agent_path(&home)).unwrap();
        assert!(content.contains("<string>--silent</string>"));
        let _ = std::fs::remove_dir_all(&home);
    }

    #[cfg(any(target_os = "linux", test))]
    #[test]
    fn linux_autostart_entries_have_expected_fields() {
        let entry = linux_autostart_entry(Path::new("/opt/Mobi Hop/mhop-desktop"));
        assert!(entry.contains("Exec=\"/opt/Mobi Hop/mhop-desktop\" --silent"));
        assert!(entry.contains("X-GNOME-Autostart-enabled=true"));
        assert!(!entry.contains("Hidden=true"));

        let hidden = linux_autostart_hidden_entry(Path::new("/opt/Mobi Hop/mhop-desktop"));
        assert!(hidden.contains("Hidden=true"));
        assert!(hidden.contains("X-GNOME-Autostart-enabled=false"));
    }

    #[cfg(any(target_os = "linux", test))]
    #[test]
    fn linux_state_and_override_track_system_default() {
        let dir = temp_dir("linux");
        let config_home = dir.join("config");
        let user_path = linux_autostart_user_path(&config_home);
        let system_path = dir.join("etc/xdg/autostart/mobihop-desktop.desktop");
        let system_paths = vec![system_path.clone()];
        let exe = Path::new("/usr/bin/mhop-desktop");

        assert!(!linux_autostart_enabled_in(&user_path, &system_paths));

        std::fs::create_dir_all(system_path.parent().unwrap()).unwrap();
        std::fs::write(
            &system_path,
            linux_autostart_entry(Path::new("/usr/bin/mhop-desktop")),
        )
        .unwrap();
        assert!(linux_autostart_enabled_in(&user_path, &system_paths));

        // 关闭：必须有用户级 Hidden=true 覆盖系统级默认项。
        assert!(!linux_set_enabled_in(&user_path, &system_paths, false, exe).unwrap());
        let hidden = std::fs::read_to_string(&user_path).unwrap();
        assert!(hidden.contains("Hidden=true"));
        assert!(!linux_autostart_enabled_in(&user_path, &system_paths));

        // 开启：用户级启用项覆盖系统级默认项。
        assert!(linux_set_enabled_in(&user_path, &system_paths, true, exe).unwrap());
        let enabled = std::fs::read_to_string(&user_path).unwrap();
        assert!(enabled.contains("Exec=\"/usr/bin/mhop-desktop\" --silent"));
        assert!(!enabled.contains("Hidden=true"));
        assert!(linux_autostart_enabled_in(&user_path, &system_paths));

        // 没有系统级默认项时，关闭直接删除用户级条目。
        let standalone_system_paths: Vec<PathBuf> = Vec::new();
        assert!(!linux_set_enabled_in(&user_path, &standalone_system_paths, false, exe).unwrap());
        assert!(!user_path.exists());
        let _ = std::fs::remove_dir_all(&dir);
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
