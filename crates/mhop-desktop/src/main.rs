#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! MobiHop 桌面端可执行文件。
//!
//! 用法：
//! ```text
//! mhop-desktop                 # 启动并打开快速面板（默认）；--silent 仅进托盘
//! mhop-desktop --silent        # 静默进入系统托盘
//! mhop-desktop --console       # 显式要求启动即打开控制台
//! MHOP_API_BASE=http://127.0.0.1:19900 mhop-desktop
//! mhop-desktop --data-dir C:\\ProgramData\\MobiHop\\data
//! mhop-desktop --config C:\\ProgramData\\MobiHop\\node.toml
//! ```
//!
//! Token 解析顺序：`--token` / `MHOP_TOKEN` → `<data_dir>/mhop-rpc.token`
//! （`--data-dir` / `MHOP_DATA_DIR`，默认与服务安装路径一致）。

fn main() -> anyhow::Result<()> {
    // 必须在初始化 Tauri/WebKit 之前：虚拟机里 DMA-BUF 渲染器会黑屏。
    #[cfg(target_os = "linux")]
    mhop_desktop_lib::configure_linux_webkit_env();

    // GUI 子系统无 stdout 可看：日志同时落盘到 log_dir/desktop.log，开窗/ACL 类
    // 故障才能事后取证（RD21.2 白屏问题即因此无日志可查）。
    // macOS：/Library/Logs/MobiHop 属于 root（守护进程日志），普通用户通常不可写，
    // 此时回退到 ~/Library/Logs/MobiHop/desktop.log，避免托盘启动失败。
    // 日志只是诊断设施，绝不能因为打不开日志就退出：Windows 上 ProgramData 下的
    // desktop.log 可能由高权限进程创建（普通用户只读），此前直接 return Err 导致
    // GUI 子系统双击图标毫无反应。打不开时依次回退到用户目录，最后退化为丢弃日志。
    let primary_log = mhop_desktop_lib::backend::desktop_log_path();
    if let Some(parent) = primary_log.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let open_log = |path: &std::path::Path| {
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
    };
    let log_file: Box<dyn std::io::Write + Send> = match open_log(&primary_log) {
        Ok(file) => Box::new(file),
        Err(primary_err) => {
            let mut fallback_file = None;
            if let Some(fallback) = mhop_desktop_lib::backend::desktop_log_fallback() {
                if let Some(parent) = fallback.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                match open_log(&fallback) {
                    Ok(file) => {
                        fallback_file = Some(Box::new(file) as Box<dyn std::io::Write + Send>);
                    }
                    Err(e) => eprintln!("打开回退桌面日志 {fallback:?} 失败: {e}"),
                }
            }
            match fallback_file {
                Some(file) => file,
                None => {
                    eprintln!(
                        "打开桌面日志 {primary_log:?} 失败: {primary_err}；继续启动但不写日志"
                    );
                    Box::new(std::io::sink())
                }
            }
        }
    };
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_env("MHOP_LOG")
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        // desktop.log 是纯文本文件：关 ANSI，否则排查时在记事本里全是方块。
        .with_ansi(false)
        .with_writer(std::sync::Mutex::new(log_file))
        .init();

    if !mhop_desktop_lib::single_instance::acquire_single_instance() {
        tracing::info!("检测到已有 MobiHop 实例，已通知其显示窗口后退出");
        return Ok(());
    }

    let mut opts = mhop_desktop_lib::options_from_env();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            // `--console` 强制启动即打开控制台。
            "--console" | "--open-console" => opts.open_console = true,
            // `--silent`：只进托盘（登录自启用），不弹窗打扰。
            "--silent" | "--tray-only" => opts.open_console = false,
            // 兼容 `--token <v>` 与 `--token=<v>`（显式 Token 仅用于调试/测试）。
            // 缺值时保留环境变量/默认值，不能把已配置的 MHOP_TOKEN 覆盖成 None。
            "--token" => {
                if let Some(value) = args.get(i + 1) {
                    opts.token = Some(value.clone());
                    i += 1;
                }
            }
            s if s.starts_with("--token=") => {
                opts.token = Some(s["--token=".len()..].to_string());
            }
            "--data-dir" => {
                if let Some(value) = args.get(i + 1) {
                    opts.data_dir = Some(std::path::PathBuf::from(value));
                    i += 1;
                }
            }
            s if s.starts_with("--data-dir=") => {
                opts.data_dir = Some(std::path::PathBuf::from(&s["--data-dir=".len()..]));
            }
            "--config" => {
                if let Some(value) = args.get(i + 1) {
                    opts.config_path = Some(std::path::PathBuf::from(value));
                    i += 1;
                }
            }
            s if s.starts_with("--config=") => {
                opts.config_path = Some(std::path::PathBuf::from(&s["--config=".len()..]));
            }
            _ => {}
        }
        i += 1;
    }

    tracing::info!(api = %opts.api_base, "MobiHop 桌面端启动");
    mhop_desktop_lib::run(opts)
}
