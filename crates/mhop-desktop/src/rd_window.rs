//! 远程桌面原生窗口（Stage B）：把远程桌面从「外部浏览器 --app 窗口」搬进桌面壳。
//!
//! 边界：
//! - 只接受**本机回环 HTTP** 的查看器地址（`http://127.0.0.1:<port>/`），
//!   窗口里不放任何宿主凭据，也不允许打开任意网页；
//! - 窗口用系统标题栏（关闭按钮由系统提供），关闭窗口时页面自己 `sendBeacon /stop`
//!   通知本机 Companion 结束会话，不需要宿主再回调；
//! - 浏览器访问（不在桌面壳里）时插件仍然走 `--app=` 回退路径，本模块不参与。

use tauri::{AppHandle, Manager, Runtime, Theme, WebviewUrl, WebviewWindow, WebviewWindowBuilder};

/// 远程桌面窗口的窗口标签前缀。
pub const LABEL_PREFIX: &str = "rd-";

/// 默认内容尺寸（逻辑像素）。
pub const DEFAULT_SIZE: (f64, f64) = (1360.0, 820.0);

/// 最小内容尺寸（逻辑像素）：再小就看不清 1080p 桌面了。
pub const MIN_SIZE: (f64, f64) = (800.0, 560.0);

/// 截图窗口给系统标题栏预留的尺寸（宽, 高）。
const FRAME_ALLOWANCE: (f64, f64) = (18.0, 48.0);

/// 一次开窗请求（已校验）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RdWindowTarget {
    pub session_id: String,
    pub label: String,
    pub url: String,
    pub title: String,
}

/// 由会话 id 推导窗口标签：只留 `[A-Za-z0-9_-]`，因此不会和宿主窗口撞名或触发
/// 非法标签（Tauri 标签只允许这些字符）。
pub fn label_for(session_id: &str) -> Result<String, String> {
    let cleaned: String = session_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    if cleaned.is_empty() {
        return Err("sessionId 不能为空".into());
    }
    if cleaned.len() > 64 {
        return Err("sessionId 过长".into());
    }
    Ok(format!("{LABEL_PREFIX}{cleaned}"))
}

/// 只放行 `http://127.0.0.1:<port>/`：不接受 query/fragment/路径/userinfo，
/// 也不接受 `localhost`、`[::1]` 或任何非回环地址。
///
/// 为什么这么严：窗口加载的是**远程页面**，页面一旦能指定任意地址，就等于给
/// 任意网页一个带宿主窗口的容器。查看器地址只应由 Companion 提供。
pub fn validate_viewer_url(raw: &str) -> Result<String, String> {
    let rest = raw
        .strip_prefix("http://")
        .ok_or_else(|| "查看器地址必须是 http://127.0.0.1:<port>/".to_string())?;
    if rest.contains('?') || rest.contains('#') || rest.contains('@') {
        return Err("查看器地址不允许携带 query/fragment/userinfo".into());
    }
    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a, p),
        None => (rest, ""),
    };
    if !path.is_empty() {
        return Err("查看器地址只能是根路径 '/'".into());
    }
    let (host, port) = authority
        .rsplit_once(':')
        .ok_or_else(|| "查看器地址缺少端口".to_string())?;
    if host != "127.0.0.1" {
        return Err("查看器地址必须是 127.0.0.1".into());
    }
    let port: u16 = port.parse().map_err(|_| "查看器端口非法".to_string())?;
    if port == 0 {
        return Err("查看器端口非法".into());
    }
    Ok(format!("http://127.0.0.1:{port}/"))
}

/// 系统标题栏里的窗口标题：去掉控制字符、限长，缺省给一个可读名。
pub fn sanitize_title(raw: Option<&str>, session_id: &str) -> String {
    let cleaned: String = raw
        .unwrap_or_default()
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    let cleaned = cleaned.trim();
    if cleaned.is_empty() {
        return format!("MobiHop 远程桌面 · {session_id}");
    }
    cleaned.chars().take(80).collect()
}

/// 组装并校验开窗请求（纯函数，可单测）。
pub fn parse_target(
    session_id: &str,
    raw_url: &str,
    title: Option<&str>,
) -> Result<RdWindowTarget, String> {
    let session_id = session_id.trim();
    if session_id.is_empty() {
        return Err("sessionId 不能为空".into());
    }
    Ok(RdWindowTarget {
        session_id: session_id.to_string(),
        label: label_for(session_id)?,
        url: validate_viewer_url(raw_url)?,
        title: sanitize_title(title, session_id),
    })
}

/// 把默认尺寸收进显示器工作区（逻辑像素），最小不低于 [`MIN_SIZE`]。
pub fn fit_size(work_area: (f64, f64)) -> (f64, f64) {
    let avail_w = (work_area.0 - FRAME_ALLOWANCE.0).max(0.0);
    let avail_h = (work_area.1 - FRAME_ALLOWANCE.1).max(0.0);
    let width = if avail_w.is_finite() && avail_w > 0.0 {
        DEFAULT_SIZE.0.min(avail_w).max(MIN_SIZE.0)
    } else {
        DEFAULT_SIZE.0
    };
    let height = if avail_h.is_finite() && avail_h > 0.0 {
        DEFAULT_SIZE.1.min(avail_h).max(MIN_SIZE.1)
    } else {
        DEFAULT_SIZE.1
    };
    (width.floor(), height.floor())
}

/// 同 label 的既有窗口能否直接复用：只有当它正加载着本次目标 URL 时才聚焦；
/// URL 已变化（每次连接查看器端口都不同）必须销毁重建——复用旧窗只会把用户
/// 留在已失效的旧会话页面上（端口已释放 → 白屏且关不掉）。
pub fn should_reuse_window(existing_url: Option<&str>, target_url: &str) -> bool {
    existing_url == Some(target_url)
}

/// 打开（或在 URL 一致时聚焦已存在的）远程桌面窗口；URL 变化则销毁重建。
pub fn open<R: Runtime>(
    app: &AppHandle<R>,
    target: &RdWindowTarget,
) -> Result<WebviewWindow<R>, String> {
    if let Some(existing) = app.get_webview_window(&target.label) {
        let existing_url = existing.url().ok().map(|u| u.to_string());
        if should_reuse_window(existing_url.as_deref(), &target.url) {
            crate::taskbar_identity::apply(&existing, &crate::taskbar_identity::REMOTE_DESKTOP);
            let _ = existing.set_focus();
            return Ok(existing);
        }
        existing
            .destroy()
            .map_err(|e| format!("关闭过期远程桌面窗口失败: {e}"))?;
    }
    let url = tauri::Url::parse(&target.url).map_err(|e| format!("查看器地址无法解析: {e}"))?;
    let work = app
        .primary_monitor()
        .ok()
        .flatten()
        .map(|m| {
            let scale = m.scale_factor();
            let size = m.work_area().size;
            (size.width as f64 / scale, size.height as f64 / scale)
        })
        .unwrap_or((1280.0, 720.0));
    let (width, height) = fit_size(work);
    // 系统标题栏 + 最小化/最大化/关闭显式打开：不依赖默认值，
    // 避免任何一处默认变更让查看器窗变成「只有画面、没有窗口按钮」的无边框窗
    // （真机反馈：独立窗标题栏没有控制按钮，所有操作无法进行）。
    let identity = &crate::taskbar_identity::REMOTE_DESKTOP;
    let builder = WebviewWindowBuilder::new(app, target.label.clone(), WebviewUrl::External(url))
        .title(target.title.clone())
        .decorations(true)
        .theme(Some(Theme::Dark))
        .inner_size(width, height)
        .min_inner_size(MIN_SIZE.0, MIN_SIZE.1)
        .resizable(true)
        .minimizable(true)
        .maximizable(true)
        .closable(true)
        .visible(false)
        .center()
        .shadow(true);
    let window = builder
        .build()
        .map_err(|e| format!("创建远程桌面窗口失败: {e}"))?;
    let _ = window.set_decorations(true);
    crate::webview_memory::attach(&window);
    // 显示前写入独立任务栏分组与专用大/小图标。
    crate::taskbar_identity::apply(&window, identity);
    Ok(window)
}

/// 关闭指定会话的窗口（不存在时静默成功，便于前端做幂等清理）。
pub fn close<R: Runtime>(app: &AppHandle<R>, session_id: &str) -> Result<bool, String> {
    let label = label_for(session_id)?;
    match app.get_webview_window(&label) {
        Some(window) => {
            window.destroy().map_err(|e| e.to_string())?;
            Ok(true)
        }
        None => Ok(false),
    }
}

// ============================================================================
// H-3：插件本机应用页面的桌面独立窗口（例如文件传输的传输面板 / 双栏文件浏览器）
// ============================================================================

/// 文件传输类应用页窗口默认/最小尺寸（逻辑像素）。
pub const APP_DEFAULT_SIZE: (f64, f64) = (1180.0, 820.0);
pub const APP_MIN_SIZE: (f64, f64) = (720.0, 520.0);

/// 应用页窗口目标（已校验）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppWindowTarget {
    pub label: String,
    pub url: String,
    pub title: String,
}

/// 只放行本机回环 HTTP 应用页：`http://127.0.0.1:<port>/?token=<hex>` 或
/// `http://127.0.0.1:<port>/browser?token=<hex>`（文件传输面板 / 双栏浏览器）。
///
/// 与 [`validate_viewer_url`] 同样严格：仅 `127.0.0.1`、仅白名单路径、仅 `token`
/// 查询参数（16–128 位十六进制），拒绝 fragment/userinfo/其他 query/其他主机。
pub fn validate_loopback_app_url(raw: &str) -> Result<String, String> {
    let rest = raw
        .strip_prefix("http://127.0.0.1:")
        .ok_or_else(|| "应用页地址必须是 http://127.0.0.1:<port>/…".to_string())?;
    if rest.contains('@') || rest.contains('#') {
        return Err("应用页地址不允许携带 userinfo/fragment".into());
    }
    let (authority, tail) = rest.split_once('/').unwrap_or((rest, ""));
    let port: u16 = authority
        .parse()
        .map_err(|_| "应用页端口非法".to_string())?;
    if port == 0 {
        return Err("应用页端口非法".into());
    }
    let (path, query) = match tail.split_once('?') {
        Some((path, query)) => (path, query),
        None => (tail, ""),
    };
    if !path.is_empty() && path != "browser" {
        return Err("应用页地址只能是根路径或 /browser".into());
    }
    let mut token: Option<&str> = None;
    for pair in query.split('&').filter(|pair| !pair.is_empty()) {
        let (key, value) = pair
            .split_once('=')
            .ok_or_else(|| "应用页查询参数非法".to_string())?;
        if key != "token" || token.is_some() {
            return Err("应用页地址只允许 token 查询参数".into());
        }
        token = Some(value);
    }
    let token = token.ok_or_else(|| "应用页地址缺少 token".to_string())?;
    if token.len() < 16 || token.len() > 128 || !token.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("应用页 token 格式非法".into());
    }
    let path_part = if path == "browser" { "/browser" } else { "/" };
    Ok(format!(
        "http://127.0.0.1:{port}{path_part}?token={}",
        token.to_ascii_lowercase()
    ))
}

/// 组装应用页窗口目标：标签按端口 + 页面类型区分，非法字符不进入标签。
pub fn parse_app_target(raw_url: &str, title: Option<&str>) -> Result<AppWindowTarget, String> {
    let url = validate_loopback_app_url(raw_url)?;
    let after = url.strip_prefix("http://127.0.0.1:").unwrap_or_default();
    let (port, tail) = after.split_once('/').unwrap_or((after, ""));
    let kind = if tail.starts_with("browser") {
        "browser"
    } else {
        "panel"
    };
    let label = format!("app-{port}-{kind}");
    let cleaned: String = title
        .unwrap_or_default()
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    let cleaned = cleaned.trim();
    let title = if cleaned.is_empty() {
        if kind == "browser" {
            "MobiHop 文件浏览器".to_string()
        } else {
            "MobiHop 文件传输".to_string()
        }
    } else {
        cleaned.chars().take(80).collect()
    };
    Ok(AppWindowTarget { label, url, title })
}

fn open_app_window<R: Runtime>(
    app: &AppHandle<R>,
    target: &AppWindowTarget,
) -> Result<WebviewWindow<R>, String> {
    if let Some(existing) = app.get_webview_window(&target.label) {
        let existing_url = existing.url().ok().map(|u| u.to_string());
        if should_reuse_window(existing_url.as_deref(), &target.url) {
            crate::taskbar_identity::apply(&existing, &crate::taskbar_identity::FILE_TRANSFER);
            let _ = existing.show();
            let _ = existing.set_focus();
            return Ok(existing);
        }
        existing
            .destroy()
            .map_err(|e| format!("关闭过期应用窗口失败: {e}"))?;
    }
    let url = tauri::Url::parse(&target.url).map_err(|e| format!("应用页地址无法解析: {e}"))?;
    let work = app
        .primary_monitor()
        .ok()
        .flatten()
        .map(|m| {
            let scale = m.scale_factor();
            let size = m.work_area().size;
            (size.width as f64 / scale, size.height as f64 / scale)
        })
        .unwrap_or((1280.0, 720.0));
    let width = APP_DEFAULT_SIZE
        .0
        .min((work.0 - FRAME_ALLOWANCE.0).max(0.0).max(f64::MIN_POSITIVE))
        .max(APP_MIN_SIZE.0)
        .floor();
    let height = APP_DEFAULT_SIZE
        .1
        .min((work.1 - FRAME_ALLOWANCE.1).max(0.0).max(f64::MIN_POSITIVE))
        .max(APP_MIN_SIZE.1)
        .floor();
    let identity = &crate::taskbar_identity::FILE_TRANSFER;
    let builder = WebviewWindowBuilder::new(app, target.label.clone(), WebviewUrl::External(url))
        .title(target.title.clone())
        .decorations(true)
        .theme(Some(Theme::Dark))
        .inner_size(width, height)
        .min_inner_size(APP_MIN_SIZE.0, APP_MIN_SIZE.1)
        .resizable(true)
        .minimizable(true)
        .maximizable(true)
        .closable(true)
        .visible(false)
        .center()
        .shadow(true);
    let window = builder
        .build()
        .map_err(|e| format!("创建应用窗口失败: {e}"))?;
    let _ = window.set_decorations(true);
    crate::webview_memory::attach(&window);
    crate::taskbar_identity::apply(&window, identity);
    Ok(window)
}

/// 在桌面壳内打开（或聚焦）插件本机应用页独立窗口（host.open.url 的落点）。
/// 与远程桌面窗同样走 async + 主线程回调，避免同步建窗卡死事件循环。
#[tauri::command]
pub async fn mh_open_url_window(
    app: AppHandle,
    url: String,
    title: Option<String>,
) -> Result<String, String> {
    let target = parse_app_target(&url, title.as_deref())?;
    tracing::info!(label = %target.label, "mh_open_url_window: creating app window");
    let (tx, rx) = tokio::sync::oneshot::channel::<Result<String, String>>();
    let app_on_main = app.clone();
    let target_on_main = target.clone();
    app.run_on_main_thread(move || {
        let result = open_app_window(&app_on_main, &target_on_main).map(|window| {
            let _ = window.show();
            let _ = window.set_focus();
            window.label().to_string()
        });
        if let Err(e) = &result {
            tracing::warn!(label = %target_on_main.label, error = %e, "mh_open_url_window: create failed");
        }
        let _ = tx.send(result);
    })
    .map_err(|e| e.to_string())?;
    match tokio::time::timeout(std::time::Duration::from_secs(10), rx).await {
        Ok(Ok(result)) => result,
        Ok(Err(_)) => Err("app window creation channel closed".into()),
        Err(_) => Err("app window creation timed out".into()),
    }
}

/// 打开远程桌面原生窗口（插件 UI 在桌面壳内调用）。
///
/// 必须是 async 命令 + 回主线程建窗：同步命令在 Tauri 主线程执行，而
/// `WebviewWindowBuilder::build()` 又要向同一事件循环投递建窗请求——直接同步调用
/// 会在窗口建一半（白屏）时死锁事件循环，invoke 永远不回（真机确认：
/// 白窗出现但前端等 host.open.viewer 回执超时，之后整个桌面壳假死）。
/// 与控制台窗口一致的正确形态：把建窗闭包投回主线程，本命令只等待结果通道。
#[tauri::command]
pub async fn mh_open_rd_window(
    app: AppHandle,
    session_id: String,
    url: String,
    title: Option<String>,
) -> Result<String, String> {
    let target = parse_target(&session_id, &url, title.as_deref())?;
    tracing::info!(label = %target.label, url = %target.url, "mh_open_rd_window: creating viewer window");
    let (tx, rx) = tokio::sync::oneshot::channel::<Result<String, String>>();
    let app_on_main = app.clone();
    let target_on_main = target.clone();
    app.run_on_main_thread(move || {
        let result = open(&app_on_main, &target_on_main).map(|window| {
            let _ = window.show();
            let _ = window.set_focus();
            window.label().to_string()
        });
        if let Err(e) = &result {
            tracing::warn!(label = %target_on_main.label, url = %target_on_main.url, error = %e, "mh_open_rd_window: create failed");
        }
        let _ = tx.send(result);
    })
    .map_err(|e| e.to_string())?;
    match tokio::time::timeout(std::time::Duration::from_secs(10), rx).await {
        Ok(Ok(result)) => {
            tracing::info!(label = %target.label, "mh_open_rd_window: viewer window shown");
            result
        }
        Ok(Err(_)) => Err("viewer window creation channel closed".into()),
        Err(_) => Err("viewer window creation timed out".into()),
    }
}

/// 关闭远程桌面原生窗口（用户关窗由系统处理，这里给前端「断开并关窗」用）。
/// 与开窗同理走主线程回调，避免同步命令销毁窗口时卡事件循环。
#[tauri::command]
pub async fn mh_close_rd_window(app: AppHandle, session_id: String) -> Result<bool, String> {
    let (tx, rx) = tokio::sync::oneshot::channel::<Result<bool, String>>();
    let app_on_main = app.clone();
    app.run_on_main_thread(move || {
        let _ = tx.send(close(&app_on_main, &session_id));
    })
    .map_err(|e| e.to_string())?;
    match tokio::time::timeout(std::time::Duration::from_secs(5), rx).await {
        Ok(Ok(result)) => result,
        Ok(Err(_)) => Err("viewer window close channel closed".into()),
        Err(_) => Err("viewer window close timed out".into()),
    }
}

/// 在系统默认浏览器里打开远程桌面查看器地址（插件 UI「浏览器打开」在桌面壳内的路径）。
/// 只接受 [`validate_viewer_url`] 的回环根地址——地址由控制方 companion 生成，
/// 不接受任意 URL，避免把宿主变成任意外链打开器。
/// 打开系统默认浏览器。
fn open_in_system_browser(url: &str) -> Result<(), String> {
    #[cfg(windows)]
    let spawned = std::process::Command::new("explorer.exe")
        .arg(url)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
    #[cfg(target_os = "linux")]
    let spawned = std::process::Command::new("xdg-open")
        .arg(url)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
    #[cfg(target_os = "macos")]
    let spawned = std::process::Command::new("open")
        .arg(url)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    return Err("当前平台不支持在浏览器中打开".into());
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    spawned.map_err(|e| format!("打开浏览器失败: {e}"))?;
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    Ok(())
}

/// 在系统默认浏览器里打开远程智能体 WebUI 入口（仅允许无凭据的 http/https）。
#[tauri::command]
pub fn mh_open_webui_in_browser(url: String) -> Result<(), String> {
    let url = validate_remote_webui_url(&url)?;
    open_in_system_browser(&url)
}

/// 校验远程 WebUI 入口地址：仅 `http`/`https`、有主机名、无 userinfo、无控制字符。
pub fn validate_remote_webui_url(raw: &str) -> Result<String, String> {
    let trimmed = raw;
    if trimmed.is_empty() || trimmed.len() > 4096 {
        return Err("远程 WebUI 地址长度非法".into());
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) || trimmed.contains('\\') {
        return Err("远程 WebUI 地址包含非法字符".into());
    }
    let after_scheme = trimmed
        .split_once("://")
        .map(|(_, rest)| rest)
        .ok_or_else(|| "远程 WebUI 地址无法解析".to_string())?;
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default();
    if authority.is_empty() {
        return Err("远程 WebUI 缺少主机名".into());
    }
    let parsed = tauri::Url::parse(trimmed).map_err(|_| "远程 WebUI 地址无法解析".to_string())?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err("远程 WebUI 仅支持 http/https".into());
    }
    if parsed.host_str().filter(|h| !h.is_empty()).is_none() {
        return Err("远程 WebUI 缺少主机名".into());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("远程 WebUI 地址不允许携带 userinfo".into());
    }
    if parsed.port() == Some(0) {
        return Err("远程 WebUI 端口非法".into());
    }
    Ok(parsed.to_string())
}

#[tauri::command]
pub fn mh_open_viewer_in_browser(url: String) -> Result<(), String> {
    let url = validate_viewer_url(&url)?;
    open_in_system_browser(&url)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn viewer_url_must_be_loopback_root() {
        assert_eq!(
            validate_viewer_url("http://127.0.0.1:47801/").unwrap(),
            "http://127.0.0.1:47801/"
        );
        // 带不带结尾斜杠都归一到同一个地址。
        assert_eq!(
            validate_viewer_url("http://127.0.0.1:47801").unwrap(),
            "http://127.0.0.1:47801/"
        );
        for bad in [
            "https://127.0.0.1:47801/",
            "http://localhost:47801/",
            "http://127.0.0.1/",
            "http://127.0.0.1:0/",
            "http://127.0.0.1:47801/viewer",
            "http://127.0.0.1:47801/?x=1",
            "http://127.0.0.1:47801/#frag",
            "http://user@127.0.0.1:47801/",
            "http://10.0.0.2:47801/",
            "http://[::1]:47801/",
            "file:///etc/passwd",
            "javascript:alert(1)",
        ] {
            assert!(
                validate_viewer_url(bad).is_err(),
                "{bad} 不应被接受为查看器地址"
            );
        }
    }

    #[test]
    fn label_is_sanitized_and_bounded() {
        assert_eq!(label_for("a1b2c3").unwrap(), "rd-a1b2c3");
        // 点号、斜杠、空格都不在允许集合里，直接丢弃（不会拼出奇怪的标签）。
        assert_eq!(label_for("sess/../x y").unwrap(), "rd-sessxy");
        assert!(label_for("").is_err());
        assert!(label_for("///").is_err());
        assert!(label_for(&"a".repeat(65)).is_err());
    }

    #[test]
    fn title_falls_back_and_drops_control_chars() {
        assert_eq!(
            sanitize_title(None, "s1"),
            "MobiHop 远程桌面 · s1".to_string()
        );
        assert_eq!(sanitize_title(Some("   "), "s1"), "MobiHop 远程桌面 · s1");
        assert_eq!(sanitize_title(Some("a\u{0}b\tc"), "s1"), "abc");
        assert_eq!(sanitize_title(Some(&"x".repeat(200)), "s1").len(), 80);
    }

    #[test]
    fn size_fits_screen_and_keeps_minimum() {
        assert_eq!(fit_size((1920.0, 1040.0)), (1360.0, 820.0));
        assert_eq!(fit_size((1024.0, 700.0)), (1006.0, 652.0));
        // 屏幕小到放不下最小尺寸时保留最小尺寸，而不是返回 0。
        assert_eq!(fit_size((320.0, 200.0)), MIN_SIZE);
        // 取不到显示器信息时用默认尺寸。
        assert_eq!(fit_size((0.0, 0.0)), DEFAULT_SIZE);
    }

    #[test]
    fn reuse_only_when_url_matches_target() {
        let target = "http://127.0.0.1:4941/";
        assert!(should_reuse_window(Some(target), target));
        // 上一会话的旧端口（已释放）：绝不许复用，否则窗内是死页面。
        assert!(!should_reuse_window(
            Some("http://127.0.0.1:11768/"),
            target
        ));
        assert!(!should_reuse_window(None, target));
    }

    #[test]
    fn parse_target_combines_validation() {
        let t = parse_target("sess-1", "http://127.0.0.1:41000/", Some("sample-host")).unwrap();
        assert_eq!(t.label, "rd-sess-1");
        assert_eq!(t.url, "http://127.0.0.1:41000/");
        assert_eq!(t.title, "sample-host");
        assert!(parse_target("", "http://127.0.0.1:41000/", None).is_err());
        assert!(parse_target("s", "http://example.com/", None).is_err());
    }

    #[test]
    fn loopback_app_url_accepts_transfer_panel_and_browser_only() {
        let token = "0123456789abcdef0123456789abcdef";
        assert_eq!(
            validate_loopback_app_url(&format!("http://127.0.0.1:47820/?token={token}")).unwrap(),
            format!("http://127.0.0.1:47820/?token={token}")
        );
        assert_eq!(
            validate_loopback_app_url(&format!("http://127.0.0.1:47820/browser?token={token}"))
                .unwrap(),
            format!("http://127.0.0.1:47820/browser?token={token}")
        );
        // 大写 token 归一为小写，避免同一地址因大小写被当成新窗口。
        assert_eq!(
            validate_loopback_app_url(&format!(
                "http://127.0.0.1:47820/?token={}",
                token.to_ascii_uppercase()
            ))
            .unwrap(),
            format!("http://127.0.0.1:47820/?token={token}")
        );
        for bad in [
            "https://127.0.0.1:47820/?token=0123456789abcdef".to_string(),
            "http://localhost:47820/?token=0123456789abcdef".to_string(),
            "http://10.0.0.2:47820/?token=0123456789abcdef".to_string(),
            "http://127.0.0.1:47820/".to_string(),
            "http://127.0.0.1:47820/?token=short".to_string(),
            format!("http://127.0.0.1:47820/?token={token}&x=1"),
            format!("http://127.0.0.1:47820/other?token={token}"),
            format!("http://127.0.0.1:47820/?token={token}#frag"),
            format!("http://user@127.0.0.1:47820/?token={token}"),
            "javascript:alert(1)".to_string(),
        ] {
            assert!(validate_loopback_app_url(&bad).is_err(), "{bad}");
        }
        let target = parse_app_target(
            &format!("http://127.0.0.1:47820/browser?token={token}"),
            Some("我的文件"),
        )
        .unwrap();
        assert_eq!(target.label, "app-47820-browser");
        assert_eq!(target.title, "我的文件");
        let target =
            parse_app_target(&format!("http://127.0.0.1:47821/?token={token}"), None).unwrap();
        assert_eq!(target.label, "app-47821-panel");
        assert_eq!(target.title, "MobiHop 文件传输");
    }

    #[test]
    fn remote_webui_url_accepts_only_http_without_credentials() {
        assert_eq!(
            validate_remote_webui_url("http://rh-abc.localhost:41873/grant/xyz").unwrap(),
            "http://rh-abc.localhost:41873/grant/xyz"
        );
        assert_eq!(
            validate_remote_webui_url("https://console.example.test/remote?peer=p1").unwrap(),
            "https://console.example.test/remote?peer=p1"
        );
        for bad in [
            "file:///etc/passwd",
            "javascript:alert(1)",
            "http://user:pass@127.0.0.1:41873/",
            "http://127.0.0.1:0/",
            "http:///no-host",
            " http://127.0.0.1:41873/\n",
            "",
        ] {
            assert!(validate_remote_webui_url(bad).is_err(), "{bad}");
        }
    }
}
