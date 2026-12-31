//! MobiHop 桌面端（`mhop-desktop`）。
//!
//! 三层架构中的**最上层**：原生系统托盘 + 按需销毁的 GUI 面板窗口。
//! 中层是 `mhop-rpc`（守护进程内的本地控制 API + 内嵌前端），
//! 下层是数据面 / 控制面（`mobihop-*` crates）。
//!
//! 纪律：
//! - 桌面端**不承载任何隧道数据**，只是控制 API 的可视化外壳；
//! - 静默启动时**不创建 WebView**，保证后台内存占用极低；
//! - 关闭控制台窗口时**销毁 WebView 实例**（而非隐藏），释放内存。

pub mod autostart;
pub mod backend;
pub mod daemon;
pub mod elevate;
pub mod rd_window;
pub mod shell;
pub mod single_instance;
pub mod taskbar_identity;
pub mod token;
pub mod tray;
pub mod webview_memory;

use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use tauri::tray::TrayIconBuilder;
use tauri::{Manager, RunEvent};

use daemon::DaemonLink;
use token::TokenSource;
use tray::{DesktopState, NetworkMenuState};

/// Linux/WebKitGTK：VMware 等虚拟机或无 `/dev/dri/renderD128` 的环境里，DMA-BUF 渲染器
/// 会只画出一块黑色 WebView（G6 真机复现：窗口/标题正常，内容全黑；设置
/// `WEBKIT_DISABLE_DMABUF_RENDERER=1` 后恢复正常）。显式设置过该变量的用户不受影响。
#[cfg(target_os = "linux")]
pub fn configure_linux_webkit_env() {
    if std::env::var_os("WEBKIT_DISABLE_DMABUF_RENDERER").is_some() {
        return;
    }
    let read = |path: &str| std::fs::read_to_string(path).unwrap_or_default();
    let vendor = read("/sys/class/dmi/id/sys_vendor");
    let product = read("/sys/class/dmi/id/product_name");
    let has_render_node = std::path::Path::new("/dev/dri/renderD128").exists();
    if linux_needs_software_webkit(&vendor, &product, has_render_node) {
        // SAFETY: 启动 Tauri/GTK 之前、main 线程最早期设置进程环境变量，无并发读取。
        std::env::set_var("WEBKIT_DISABLE_DMABUF_RENDERER", "1");
    }
}

/// 纯函数：判断当前 Linux 机器是否需要禁用 WebKitGTK DMA-BUF 渲染器。
#[cfg(target_os = "linux")]
fn linux_needs_software_webkit(vendor: &str, product: &str, has_render_node: bool) -> bool {
    if !has_render_node {
        return true;
    }
    let hay = format!("{vendor} {product}").to_ascii_lowercase();
    [
        "vmware",
        "virtualbox",
        "qemu",
        "kvm",
        "bochs",
        "xen",
        "hyper-v",
        "microsoft corporation",
        "parallels",
        "openstack",
    ]
    .iter()
    .any(|needle| hay.contains(needle))
}

/// 桌面端启动参数（来自环境变量 / CLI）。
#[derive(Clone, Debug)]
pub struct DesktopOptions {
    /// `mhopd` 本地控制 API 基址（默认 `http://127.0.0.1:19900`）。
    pub api_base: String,
    /// GUI 面板窗口 URL（默认指向本地控制 API 的精简前端 `/gui`）。
    pub console_url: String,
    /// Bearer Token（明文，仅内存持有；WS 用其 SHA-256 摘要）。
    pub token: Option<String>,
    /// 节点数据目录（Token 文件所在目录；`None` = 用与服务一致的默认值）。
    pub data_dir: Option<PathBuf>,
    /// 节点启动配置（安装服务与前台节点共用；`None` = 自动探测）。
    pub config_path: Option<PathBuf>,
    /// 是否启动时即打开控制台窗口。
    ///
    /// 默认 `true`：桌面端就是「打开面板 + 托盘常驻」，启动后只留在托盘里会让
    /// 用户以为没启动成。设置 `MHOP_OPEN_CONSOLE=0` 可恢复静默启动。
    pub open_console: bool,
}

impl Default for DesktopOptions {
    fn default() -> Self {
        Self {
            api_base: format!("http://{}", mhop_rpc::DEFAULT_LISTEN),
            console_url: format!("http://{}/gui", mhop_rpc::DEFAULT_LISTEN),
            token: None,
            data_dir: None,
            config_path: None,
            open_console: true,
        }
    }
}

/// 读取桌面端启动参数（环境变量覆盖）。
pub fn options_from_env() -> DesktopOptions {
    let mut opts = DesktopOptions::default();
    if let Ok(v) = std::env::var("MHOP_API_BASE") {
        // 与 `console_url` 一样去掉首尾空白/末尾斜杠，避免 `api_base` 带斜杠而
        // `console_url` 不带导致后面的路径拼接出现双斜杠或 Origin 不匹配。
        let base = v.trim().trim_end_matches('/').to_string();
        opts.console_url = format!("{base}/gui");
        opts.api_base = base;
    }
    if let Ok(v) = std::env::var("MHOP_CONSOLE_URL") {
        opts.console_url = v;
    }
    if let Ok(v) = std::env::var("MHOP_TOKEN") {
        opts.token = Some(v);
    }
    if let Some(v) = std::env::var_os("MHOP_DATA_DIR") {
        opts.data_dir = Some(PathBuf::from(v));
    }
    if let Some(v) = std::env::var_os("MHOP_CONFIG") {
        opts.config_path = Some(PathBuf::from(v));
    }
    if let Ok(v) = std::env::var("MHOP_OPEN_CONSOLE") {
        opts.open_console = v == "1" || v.eq_ignore_ascii_case("true");
    }
    opts
}

/// 运行桌面端（托盘常驻）。
pub fn run(opts: DesktopOptions) -> anyhow::Result<()> {
    anyhow::ensure!(
        tray::loopback_addr(&opts.api_base).is_some(),
        "桌面端控制 API 必须是带端口的本机 HTTP 回环地址"
    );
    let link = DaemonLink::new(opts.api_base.clone());
    // Token 解析：显式（`--token` / `MHOP_TOKEN`）→ `<data_dir>/mhop-rpc.token`。
    // 只记录来源路径，绝不记录 Token 内容。
    let tokens = TokenSource::new(opts.token.clone(), opts.data_dir.clone());
    match tokens.token() {
        Some(_) => tracing::info!(
            source = if tokens.is_explicit() { "explicit" } else { "file" },
            token_file = %tokens.path().display(),
            "控制 API Token 已就绪（将注入 WebView）"
        ),
        None => tracing::warn!(
            token_file = %tokens.path().display(),
            "未找到控制 API Token（服务未启动？打开控制台前会再次尝试）"
        ),
    }
    let (network_actions, network_receiver) = tokio::sync::mpsc::channel(1);
    let config_path = opts
        .config_path
        .clone()
        .unwrap_or_else(backend::default_config_path);
    tracing::info!(config = %config_path.display(), "节点启动配置");
    let state = Arc::new(DesktopState {
        link: link.clone(),
        owner: Mutex::new(backend::BackendOwner::None),
        config_path: config_path.clone(),
        network_menu: Mutex::new(NetworkMenuState::Checking),
        network_actions,
        security: Mutex::new(None),
        identity: Mutex::new(tray::TrayIdentity::default()),
        security_baseline: tokio::sync::Mutex::new(None),
        open_pending: Mutex::new(Vec::new()),
        window_label: "console".to_string(),
        console_url: opts.console_url.clone(),
        api_base: opts.api_base.clone(),
        tokens: tokens.clone(),
        quitting: AtomicBool::new(false),
        service_busy: AtomicBool::new(false),
        locale: Mutex::new(tray::load_saved_locale()),
    });

    tauri::Builder::default()
        .plugin(tauri_plugin_clipboard_manager::init())
        .manage(state.clone())
        // 前端自绘标题栏需要「开另一个窗口」的能力（两个界面各有自己的窗口）。
        .invoke_handler(tauri::generate_handler![
            tray::mh_open_quick_panel,
            tray::mh_open_full_console,
            tray::mh_open_full_console_at,
            tray::mh_open_plugin_window,
            tray::mh_set_locale,
            tray::mh_service_transition,
            autostart::mh_get_autostart,
            autostart::mh_set_autostart,
            rd_window::mh_open_rd_window,
            rd_window::mh_close_rd_window,
            rd_window::mh_open_viewer_in_browser,
            rd_window::mh_open_webui_in_browser,
            rd_window::mh_open_url_window,
        ])
        .setup(move |app| {
            let handle = app.handle().clone();
            let link = link.clone();

            // 托盘图标 + 菜单。
            let parts = tray::build_menu(&handle)?;
            let clicked_item = parts.network_item.clone();
            let menu_event_security = parts.security_menu.clone();
            let menu_event_service = parts.service_item.clone();
            // 只创建**一个**托盘：`tauri.conf.json` 的 `app.trayIcon` 在 v2 会额外
            // 自动创建一个无菜单图标，右键点到它时没有任何反应。
            let mut tray_builder = TrayIconBuilder::with_id("main")
                .menu(&parts.menu)
                .show_menu_on_left_click(false)
                .on_menu_event(move |app, event| {
                    tray::on_menu_event(
                        app,
                        &event,
                        &clicked_item,
                        &menu_event_security,
                        &menu_event_service,
                    )
                })
                .on_tray_icon_event(|tray, event| {
                    tray::on_tray_event(tray.app_handle(), &event);
                });
            // 直接用打包进二进制的 PNG 作为托盘图标；不依赖 `app.trayIcon` 配置
            // （它在 Tauri v2 会额外创建一个无菜单图标）。macOS 用单色模板图，
            // 系统自动适配深浅色菜单栏。
            #[cfg(target_os = "macos")]
            let icon = tauri::include_image!("icons/tray-template.png");
            #[cfg(not(target_os = "macos"))]
            let icon = tauri::image::Image::from_bytes(include_bytes!("../icons/icon.png"))?;
            tray_builder = tray_builder.icon(icon);
            #[cfg(target_os = "macos")]
            {
                tray_builder = tray_builder.icon_as_template(true);
            }
            let tray = tray_builder.build(app)?;
            handle.manage(parts.clone());
            tauri::async_runtime::spawn(tray::run_network_menu(
                parts.network_item.clone(),
                parts.security_menu.clone(),
                parts.clone(),
                state.clone(),
                network_receiver,
            ));

            // 后台连接 `mhopd`（托盘状态联动）。Token 可能稍后才出现或已轮换，
            // `run_link` 每次重连都从 `TokenSource` 重算摘要；状态变化必须回到
            // 主线程更新托盘（muda 的实现要求），不再只打日志。
            let app_for_link = handle.clone();
            let tray_for_link = tray.clone();
            let state_for_link = state.clone();
            tauri::async_runtime::spawn(async move {
                daemon::run_link(link, tokens.clone(), move |link_state| {
                    tracing::debug!(?link_state, "托盘状态变化");
                    let app = app_for_link.clone();
                    let tray = tray_for_link.clone();
                    let locale = *state_for_link
                        .locale
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    let _ = app.run_on_main_thread(move || {
                        tray::apply_link_state_for(&tray, link_state, locale);
                    });
                })
                .await;
            });

            // 重复启动不创建第二个托盘：唤醒已有实例并聚焦/打开快速面板。
            {
                let app = handle.clone();
                crate::single_instance::spawn_activation_listener(move || {
                    let app_inner = app.clone();
                    let _ = app.run_on_main_thread(move || {
                        tray::open_console(&app_inner);
                    });
                });
            }

            // 先把后端拉起来再开窗：GUI 由 `mhopd` 自己提供，服务没起来时窗口只会
            // 显示浏览器级的「无法访问此网站」，用户看到的正是「Failed to fetch」。
            // 起不来时 `open_console` 会弹原生对话框，用真实日志说明原因与下一步。
            {
                let handle = handle.clone();
                let api_base = opts.api_base.clone();
                let open_console = opts.open_console;
                let state = state.clone();
                let config_path = config_path.clone();
                std::thread::spawn(move || {
                    // 所有权是退出语义的唯一依据：服务已安装就只做客户端；
                    // 服务未安装则通过 UAC 拉起独立前台节点。
                    let start_error = match backend::ensure_backend(&api_base, &config_path) {
                        Ok(owner) => {
                            *state.owner.lock().unwrap_or_else(|e| e.into_inner()) = owner;
                            tracing::info!(owner = owner.label(), "后端已就绪");
                            None
                        }
                        Err(err) => {
                            tracing::error!(error = %err, "后端启动失败");
                            Some(err)
                        }
                    };
                    let ready = start_error.is_none()
                        && backend::wait_api(&api_base, std::time::Duration::from_secs(5));
                    if !ready {
                        tracing::error!(
                            api = %api_base,
                            log_dir = %backend::log_dir().display(),
                            "后端控制 API 未就绪；准备弹出失败原因"
                        );
                    }
                    if !open_console {
                        return;
                    }
                    // `open_console` 自己会探测控制 API：失败时弹出带真实日志原因的原生
                    // 对话框（`explain_startup_failure`），而不是留一块白屏。
                    let app = handle.clone();
                    let _ = handle.run_on_main_thread(move || {
                        tray::open_console_after_startup_wait(&app);
                    });
                });
            }
            Ok(())
        })
        .build(tauri::generate_context!())
        .map_err(|e| anyhow::anyhow!("桌面端构建失败: {e}"))?
        .run(|app, event| {
            // 关闭最后一个 WebView 窗口时 Tauri 默认会退出进程；托盘常驻要求
            // 「窗口销毁 ≠ 应用退出」。只有托盘「退出」菜单置位 quitting 后才放行。
            match event {
                RunEvent::ExitRequested { api, .. } => {
                    let state = app.state::<Arc<DesktopState>>();
                    if !state.quitting.load(std::sync::atomic::Ordering::SeqCst) {
                        api.prevent_exit();
                    }
                    // 托盘「退出」已在后台线程按所有者停好前台节点，并明确不停止系统服务。
                    // 这里绝不能在主事件循环同步等待进程退出（会触发 Windows AppHangB1）。
                }
                // 最后一个窗口销毁后，不在事件栈内同步操作：后台延迟 5 秒再次确认
                // 仍然没有打开的窗口后，整理主进程堆并裁剪工作集（主要降低 WS/专用工作集）。
                RunEvent::WindowEvent {
                    event: tauri::WindowEvent::Destroyed,
                    ..
                } if app.webview_windows().is_empty() => {
                    let handle = app.clone();
                    std::thread::spawn(move || {
                        std::thread::sleep(std::time::Duration::from_secs(5));
                        if handle.webview_windows().is_empty() {
                            webview_memory::trim_process_memory();
                        }
                    });
                }
                // macOS：应用已在后台常驻（LSUIElement）时，用户再次从 Finder / Dock / `open -a`
                // 打开会触发 Reopen 而不是新进程；应显示/聚焦快速面板，否则看起来毫无反应。
                #[cfg(target_os = "macos")]
                RunEvent::Reopen { .. } => {
                    let handle = app.clone();
                    let _ = app.run_on_main_thread(move || {
                        tray::open_console(&handle);
                    });
                }
                _ => {}
            }
        });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_console_url_targets_fast_panel() {
        let opts = DesktopOptions::default();
        assert_eq!(opts.console_url, "http://127.0.0.1:19900/gui");
        assert_eq!(opts.api_base, "http://127.0.0.1:19900");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn virtual_machines_disable_webkit_dmabuf_renderer() {
        // G6（VMware）真机复现：不禁用 DMA-BUF 时 WebView 只显示黑屏。
        assert!(linux_needs_software_webkit(
            "VMware, Inc.\n",
            "VMware Virtual Platform\n",
            true
        ));
        assert!(linux_needs_software_webkit("QEMU\n", "Standard PC\n", true));
        // 无 render node（纯软件环境）也必须禁用。
        assert!(linux_needs_software_webkit("ASUS\n", "ROG\n", false));
        // 物理机有 render node 时保留硬件渲染路径。
        assert!(!linux_needs_software_webkit(
            "ASUS\n",
            "ROG STRIX B650\n",
            true
        ));
    }

    /// 桌面端默认启动即开快速面板（否则用户看不到任何反应，只会以为没启动）。
    #[test]
    fn desktop_opens_console_on_start_by_default() {
        assert!(DesktopOptions::default().open_console);
    }

    #[test]
    fn default_token_source_matches_service_data_dir() {
        let tokens = TokenSource::new(None, None);
        assert!(tokens.path().ends_with("mhop-rpc.token"));
        assert!(tokens.path().starts_with(token::default_data_dir()));
    }
}
