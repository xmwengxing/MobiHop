//! 迭代 1：节点运行状态、系统路径与系统服务控制的本地实现。
//!
//! 设计取舍：
//! - **停止**暂停业务数据面，保留控制 API。否则用户无法从同一个页面重新启动。
//! - **重启**走独立 helper：前台进程重新拉起 `up --config`；服务模式交给 SCM /
//!   systemd 重启。这样磁盘配置会被重新加载，且不会在旧进程里留下半更新状态。
//! - 服务启停 / 卸载由 helper 延迟执行，先让 HTTP 响应返回；控制台随后会断开。

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, TryLockError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mhop_rpc::system::{
    NodeRuntimeStatus, NodeSystemControl, RuntimeAction, ServiceAction, ServiceActionResult,
    ServiceStatus, SystemError, SystemInfo,
};
use mobihop_routing::Router;
use tokio::sync::mpsc;

use crate::config::Config;
use crate::service;

/// 本地系统控制实现（由节点启动控制 API 时注入）。
pub struct LocalSystemControl {
    router: Router,
    config: Config,
    config_path: Option<PathBuf>,
    token_path: Option<PathBuf>,
    down_tx: mpsc::Sender<()>,
    runtime_action_lock: Mutex<()>,
    restarting: AtomicBool,
    audit_path: PathBuf,
    admission_halt: Option<Arc<crate::node::AdmissionHaltState>>,
}

impl LocalSystemControl {
    /// `down_tx` 用于重启时请求当前节点优雅停机。
    pub fn new(
        router: Router,
        config: Config,
        config_path: Option<PathBuf>,
        down_tx: mpsc::Sender<()>,
    ) -> Arc<Self> {
        let audit_path = config.data_dir.join("runtime-audit.jsonl");
        let token_path = config
            .local_api_listen
            .map(|_| mhop_rpc::TokenAuth::path(&config.data_dir));
        Arc::new(Self {
            router,
            config,
            config_path,
            token_path,
            down_tx,
            runtime_action_lock: Mutex::new(()),
            restarting: AtomicBool::new(false),
            audit_path,
            admission_halt: None,
        })
    }

    /// 注入准入安全锁定状态：吊销或准入 fail-closed 时拒绝「启动」重新打开数据面。
    pub fn with_admission_halt(
        mut self: Arc<Self>,
        halt: Arc<crate::node::AdmissionHaltState>,
    ) -> Arc<Self> {
        if let Some(inner) = Arc::get_mut(&mut self) {
            inner.admission_halt = Some(halt);
        }
        self
    }

    fn supports_restart(&self) -> bool {
        self.config_path.is_some() && !cfg!(target_os = "android")
    }

    fn status(&self) -> NodeRuntimeStatus {
        if self.restarting.load(Ordering::SeqCst) {
            return NodeRuntimeStatus::restarting();
        }
        if self.router.dataplane_enabled() {
            NodeRuntimeStatus::running(self.supports_restart())
        } else {
            NodeRuntimeStatus::paused(self.supports_restart())
        }
    }

    fn audit(&self, action: &str, enabled: bool, ok: bool, detail: Option<&str>) {
        let at_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let entry = serde_json::json!({
            "atMs": at_ms,
            "action": action,
            "enabled": enabled,
            "ok": ok,
            "source": "local-api",
            "detail": detail,
        });
        let result = (|| -> io::Result<()> {
            if let Some(parent) = self.audit_path.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut options = OpenOptions::new();
            options.create(true).append(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut file = options.open(&self.audit_path)?;
            serde_json::to_writer(&mut file, &entry).map_err(io::Error::other)?;
            file.write_all(b"\n")?;
            file.flush()
        })();
        if let Err(e) = result {
            tracing::warn!(error = %e, path = %self.audit_path.display(), "运行审计写入失败");
        }
    }

    fn restart(&self) -> Result<NodeRuntimeStatus, SystemError> {
        let path = self.config_path.as_ref().ok_or_else(|| {
            SystemError::Unsupported(
                "当前节点未暴露启动配置路径，无法从控制台重启；请用 CLI/service 启动".into(),
            )
        })?;
        self.restarting.store(true, Ordering::SeqCst);
        let previous = self.router.dataplane_enabled();
        self.router.set_dataplane_enabled(false);
        if let Err(e) = spawn_restart_helper(path, &self.config.data_dir) {
            self.router.set_dataplane_enabled(previous);
            self.restarting.store(false, Ordering::SeqCst);
            return Err(SystemError::Internal(format!("启动重启助手失败: {e}")));
        }
        // 多网模式下同进程还有其它实例：必须请求整个 supervisor 停机，
        // 仅停当前实例会让旧进程继续存活，重启助手永远等不到父进程退出。
        let multi_shutdown_requested = crate::multi::request_process_shutdown();

        self.audit(
            "restart",
            false,
            true,
            Some(if multi_shutdown_requested {
                "multi supervisor will exit and reload startup mode"
            } else {
                "node will exit and reload config"
            }),
        );
        let down = self.down_tx.clone();
        tokio::spawn(async move {
            // 先让 HTTP 响应写完，再触发停机。
            tokio::time::sleep(Duration::from_millis(300)).await;
            let _ = down.send(()).await;
        });
        Ok(NodeRuntimeStatus::restarting())
    }

    fn queue_service_action(&self, action: &str) -> Result<ServiceActionResult, SystemError> {
        let state = service::status_info();
        if !state.supported {
            return Err(SystemError::Unsupported(
                state
                    .detail
                    .unwrap_or_else(|| "当前平台不支持系统服务控制".into()),
            ));
        }
        if !state.installed {
            return Err(SystemError::Unsupported(
                "系统服务尚未安装；请先安装服务".into(),
            ));
        }
        spawn_service_helper(action, &self.config.data_dir)?;
        self.audit(&format!("service.{action}"), false, true, None);
        Ok(ServiceActionResult {
            accepted: true,
            message: format!("已请求系统服务 {action}；控制台可能短暂断开，请稍后刷新。"),
            state,
        })
    }
}

impl NodeSystemControl for LocalSystemControl {
    fn runtime_status(&self) -> NodeRuntimeStatus {
        self.status()
    }

    fn runtime_action(&self, action: RuntimeAction) -> Result<NodeRuntimeStatus, SystemError> {
        let _guard = self
            .runtime_action_lock
            .try_lock()
            .map_err(|error| match error {
                TryLockError::WouldBlock => {
                    SystemError::Conflict("另一项节点操作正在执行，请稍后重试".into())
                }
                TryLockError::Poisoned(_) => SystemError::Internal("节点运行控制不可用".into()),
            })?;
        if self.restarting.load(Ordering::SeqCst) {
            return Err(SystemError::Conflict("节点正在重启，请稍后重试".into()));
        }
        match action {
            RuntimeAction::Start => {
                // 没有网络身份时「启动」只会打开一个空数据面：拒绝并发给出可操作提示，
                // 而不是让面板显示「运行中」却没有可用的网络。优先检查磁盘最新配置，
                // 防止删除激活档案清空 node.toml 后仍按启动旧快照误启动。
                let configured = self
                    .config_path
                    .as_ref()
                    .and_then(|path| Config::load(path).ok())
                    .map(|cfg| cfg.is_network_configured())
                    .unwrap_or_else(|| self.config.is_network_configured());
                if !configured {
                    return Err(SystemError::Unsupported(
                        "尚未加入任何网络：请先在面板创建网络或粘贴邀请链接".into(),
                    ));
                }
                if self.admission_halt.as_ref().is_some_and(|h| h.is_halted()) {
                    return Err(SystemError::Conflict(
                        "设备处于控制面吊销或准入安全锁定状态，数据面保持关闭".into(),
                    ));
                }
                self.router.set_dataplane_enabled(true);
                self.audit("start", true, true, None);
                Ok(self.status())
            }
            RuntimeAction::Stop => {
                self.router.set_dataplane_enabled(false);
                self.audit("stop", false, true, None);
                Ok(self.status())
            }
            RuntimeAction::Restart => self.restart(),
        }
    }

    fn system_info(&self) -> Result<SystemInfo, SystemError> {
        let config_path = self.config_path.as_ref().map(|p| display_path(p));
        let log_path = self
            .config_path
            .as_ref()
            .and_then(|p| p.parent())
            .map(|dir| dir.join("service.log"))
            .filter(|p| p.is_file())
            .map(|p| display_path(&p));
        Ok(SystemInfo {
            version: env!("CARGO_PKG_VERSION").into(),
            config_path,
            data_dir: Some(display_path(&self.config.data_dir)),
            token_path: self.token_path.as_ref().map(|p| display_path(p)),
            log_path,
            runtime: self.status(),
            service: service::status_info(),
        })
    }

    fn service_action(&self, action: ServiceAction) -> Result<ServiceActionResult, SystemError> {
        match action {
            ServiceAction::Install => {
                let config_path = self.config_path.as_ref().ok_or_else(|| {
                    SystemError::Unsupported("当前节点未暴露启动配置路径，无法安装系统服务".into())
                })?;
                let command = service::install(config_path, &self.config.data_dir)
                    .map_err(map_service_error)?;
                self.audit(
                    "service.install",
                    false,
                    true,
                    Some(command.image_path().as_str()),
                );
                Ok(ServiceActionResult {
                    accepted: true,
                    message: "系统服务已安装并设为开机自启；由桌面托盘负责启动与切换。".into(),
                    state: service::status_info(),
                })
            }
            ServiceAction::Uninstall => self.queue_service_action("uninstall"),
            ServiceAction::Start => self.queue_service_action("start"),
            ServiceAction::Stop => self.queue_service_action("stop"),
            ServiceAction::Restart => self.queue_service_action("restart"),
        }
    }

    fn shutdown(&self) -> Result<(), SystemError> {
        self.audit("shutdown", false, true, Some("node will exit"));
        let down = self.down_tx.clone();
        tokio::spawn(async move {
            // 先让 HTTP 响应写完，再触发停机。
            tokio::time::sleep(Duration::from_millis(150)).await;
            let _ = down.send(()).await;
        });
        Ok(())
    }

    fn log_tail(&self, limit: usize) -> Result<mhop_rpc::logs::LogTail, SystemError> {
        if cfg!(target_os = "android") {
            return Ok(mhop_rpc::logs::LogTail::unavailable(
                "Android 嵌入式节点日志写入系统日志（logcat），不提供 service.log 文件读取。",
            ));
        }
        let path = self
            .config_path
            .as_ref()
            .and_then(|path| path.parent())
            .map(|dir| dir.join("service.log"));
        let Some(path) = path else {
            return Ok(mhop_rpc::logs::LogTail::unavailable(
                "当前节点没有启动配置路径；前台运行时日志输出到终端。",
            ));
        };
        mhop_rpc::logs::tail_file(&path, limit).map_err(SystemError::Internal)
    }

    fn log_level(&self) -> mhop_rpc::logs::LogLevelView {
        mhop_rpc::logs::level_view()
    }

    fn set_log_level(&self, level: &str) -> Result<mhop_rpc::logs::LogLevelView, SystemError> {
        if !mhop_rpc::logs::available() {
            return Err(SystemError::Unsupported(
                "当前进程未装配 tracing 重载句柄，日志级别不可切换".into(),
            ));
        }
        mhop_rpc::logs::set_level(level).map_err(SystemError::Internal)
    }
}

fn map_service_error(err: anyhow::Error) -> SystemError {
    let message = format!("{err:#}");
    let denied = message.contains("1314")
        || message.contains("os error 5")
        || message.contains("拒绝访问")
        || message.contains("需要管理员")
        || message.contains("需要 root");
    if denied {
        SystemError::Forbidden(format!("权限不足：{message}"))
    } else {
        SystemError::Internal(message)
    }
}

fn helper_log_path(data_dir: &Path) -> PathBuf {
    data_dir.join("service-helper.log")
}

/// 启动延迟重启助手。助手先等旧进程退出，再用同一配置拉起新进程。
fn spawn_restart_helper(config: &Path, data_dir: &Path) -> Result<(), SystemError> {
    let exe = std::env::current_exe()
        .map_err(|e| SystemError::Internal(format!("获取当前可执行文件失败: {e}")))?;
    let mut args = vec![
        "relaunch".to_string(),
        "--config".to_string(),
        config.display().to_string(),
        "--delay-ms".to_string(),
        "1200".to_string(),
        "--parent-pid".to_string(),
        std::process::id().to_string(),
    ];
    if service::service_mode() {
        args.push("--service".to_string());
    }
    spawn_detached(exe, &args, &helper_log_path(data_dir))
        .map_err(|e| SystemError::Internal(format!("启动重启助手失败: {e}")))
}

/// 启动延迟服务动作助手。
fn spawn_service_helper(action: &str, data_dir: &Path) -> Result<(), SystemError> {
    let exe = std::env::current_exe()
        .map_err(|e| SystemError::Internal(format!("获取当前可执行文件失败: {e}")))?;
    let args = vec![
        "service-helper".to_string(),
        "--action".to_string(),
        action.to_string(),
        "--delay-ms".to_string(),
        "1200".to_string(),
    ];
    spawn_detached(exe, &args, &helper_log_path(data_dir))
        .map_err(|e| SystemError::Internal(format!("启动服务助手失败: {e}")))
}

fn spawn_detached(program: PathBuf, args: &[String], log_path: &Path) -> io::Result<()> {
    if let Some(parent) = log_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let log = OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path)?;
    let log_err = log.try_clone()?;
    let mut command = std::process::Command::new(program);
    command
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::from(log))
        .stderr(std::process::Stdio::from(log_err));
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW
        command.creation_flags(0x0000_0008 | 0x0000_0200 | 0x0800_0000);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    command.spawn()?;
    Ok(())
}

/// 给 CLI 的重启助手使用：等待旧进程退出后重新拉起节点。
///
/// 旧进程在主循环返回后可能仍被 Windows 的阻塞线程拖住（TUN/通知线程），
/// 因此助手必须**等父进程真正退出**；超过宽限期则按 PID 强制终止。
/// 只有旧进程释放 TUN / 端口 / node.lock 后才启动新进程，否则新进程会卡在 TUN。
pub async fn run_relaunch(
    config: PathBuf,
    delay_ms: u64,
    service_mode: bool,
    parent_pid: u32,
) -> anyhow::Result<()> {
    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
    if service_mode {
        // 服务模式不能在这里 `sc stop` 再 `sc start`：助手的父进程就是服务本身，
        // 停止服务会打断助手，而 `sc start` 撞上 STOP_PENDING 会返回 1056/1062，
        // 结果服务停在 STOPPED、19900 再也不监听（真机实测：面板报 Failed to fetch，
        // 所有按钮变灰）。正确顺序是**等父进程退出**（SCM 因此把服务标为 STOPPED），
        // 再 `sc start`；并给 SCM 留出状态收敛时间后重试。
        if parent_pid != 0 {
            let grace = Duration::from_secs(8);
            if !wait_for_exit(parent_pid, grace).await {
                // 不杀父进程：它是 SCM 托管的服务进程，强杀会留下 TUN/路由残留。
                anyhow::bail!("旧服务进程 {parent_pid} 在 {grace:?} 内未退出，放弃重启");
            }
        }
        let mut last = None;
        for attempt in 1..=6u32 {
            // STOPPED 状态收敛通常 <1s；冷却到 1.5s 再试，避免 1056/1062。
            tokio::time::sleep(Duration::from_millis(500 * u64::from(attempt))).await;
            match service::control("start") {
                Ok(()) => {
                    eprintln!("服务重启成功（第 {attempt} 次尝试）");
                    return Ok(());
                }
                Err(e) => {
                    eprintln!("服务启动失败（第 {attempt} 次尝试）: {e}");
                    last = Some(e);
                }
            }
        }
        return Err(anyhow::anyhow!(
            "重启系统服务失败: {}",
            last.map(|e| e.to_string()).unwrap_or_default()
        ));
    }
    if parent_pid != 0 {
        let grace = Duration::from_secs(3);
        if !wait_for_exit(parent_pid, grace).await {
            eprintln!("旧节点 {parent_pid} 在 {grace:?} 内未退出，强制终止后继续重启");
            force_kill(parent_pid)?;
            if !wait_for_exit(parent_pid, Duration::from_secs(3)).await {
                anyhow::bail!("旧节点 {parent_pid} 强制终止后仍未退出，放弃启动新进程");
            }
        }
        // 让 Wintun / 端口 / node.lock 的释放对内核可见。
        tokio::time::sleep(Duration::from_millis(800)).await;
    }
    let exe = std::env::current_exe()?;
    let log_path = config
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("relaunch.log");
    spawn_detached(
        exe,
        &[
            "up".to_string(),
            "--config".to_string(),
            config.display().to_string(),
        ],
        &log_path,
    )
    .map_err(|e| anyhow::anyhow!("重新拉起节点失败: {e}"))
}

async fn wait_for_exit(pid: u32, timeout: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        if !process_alive(pid) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    !process_alive(pid)
}

#[cfg(windows)]
fn process_alive(pid: u32) -> bool {
    let filter = format!("PID eq {pid}");
    let Ok(output) = std::process::Command::new("tasklist")
        .args(["/FI", &filter, "/FO", "CSV", "/NH"])
        .output()
    else {
        return true;
    };
    String::from_utf8_lossy(&output.stdout).contains(&format!("\"{pid}\""))
}

#[cfg(unix)]
fn process_alive(pid: u32) -> bool {
    std::process::Command::new("kill")
        .args(["-0", &pid.to_string()])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|status| status.success())
        .unwrap_or(true)
}

#[cfg(windows)]
fn force_kill(pid: u32) -> anyhow::Result<()> {
    let output = std::process::Command::new("taskkill")
        .args(["/PID", &pid.to_string(), "/F"])
        .output()?;
    if output.status.success() || !process_alive(pid) {
        Ok(())
    } else {
        anyhow::bail!(
            "taskkill {pid} 失败: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )
    }
}

#[cfg(unix)]
fn force_kill(pid: u32) -> anyhow::Result<()> {
    let output = std::process::Command::new("kill")
        .args(["-9", &pid.to_string()])
        .output()?;
    if output.status.success() || !process_alive(pid) {
        Ok(())
    } else {
        anyhow::bail!(
            "kill -9 {pid} 失败: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )
    }
}

/// 给 CLI 的延迟服务助手使用。
pub async fn run_service_helper(action: String, delay_ms: u64) -> anyhow::Result<()> {
    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
    match action.as_str() {
        "start" | "stop" | "restart" => service::control(&action),
        "uninstall" => service::uninstall(),
        other => anyhow::bail!("未知服务动作: {other}"),
    }
}

fn display_path(path: &Path) -> String {
    path.display().to_string().replace('\\', "/")
}

/// 当前系统页的服务状态（供 CLI/测试直接使用）。
pub fn service_status() -> ServiceStatus {
    service::status_info()
}

#[cfg(test)]
mod tests {
    use super::*;
    use mobihop_crypto::identity::{IdentityKey, TunnelKey};

    const PSK_MARKER: &str = "SYSTEM-CONTROL-PSK-MARKER";

    fn test_control(dir: &Path) -> (Arc<LocalSystemControl>, Router) {
        let config_path = dir.join("mobihop.toml");
        fs::write(
            &config_path,
            format!(
                r#"network_name = "test-net"
psk = "{PSK_MARKER}"
listen = "127.0.0.1:0"
virtual_ipv4 = "10.77.0.1/24"
interface_name = "mobihop-test"
data_dir = "{}"
"#,
                dir.display().to_string().replace('\\', "/")
            ),
        )
        .unwrap();
        let config = Config::load(&config_path).unwrap();
        let (router, _data_rx) =
            Router::new(IdentityKey::generate(), TunnelKey::generate()).unwrap();
        let (down_tx, _down_rx) = mpsc::channel(1);
        let control = LocalSystemControl::new(router.clone(), config, None, down_tx);
        (control, router)
    }

    #[tokio::test]
    async fn stop_pauses_dataplane_start_resumes_and_audit_has_no_secret() {
        let dir = tempfile::tempdir().unwrap();
        let (control, router) = test_control(dir.path());

        let stopped = control.runtime_action(RuntimeAction::Stop).unwrap();
        assert!(!stopped.enabled);
        assert_eq!(stopped.state, "paused");
        assert!(!router.dataplane_enabled());

        let started = control.runtime_action(RuntimeAction::Start).unwrap();
        assert!(started.enabled);
        assert_eq!(started.state, "running");
        assert!(router.dataplane_enabled());

        let audit = fs::read_to_string(dir.path().join("runtime-audit.jsonl")).unwrap();
        assert!(audit.contains(r#""action":"stop"#));
        assert!(audit.contains(r#""action":"start"#));
        assert!(!audit.contains(PSK_MARKER), "运行审计不得记录 PSK");
    }

    #[tokio::test]
    async fn restart_without_config_path_is_explicitly_unsupported() {
        let dir = tempfile::tempdir().unwrap();
        let (control, router) = test_control(dir.path());
        let err = control.runtime_action(RuntimeAction::Restart).unwrap_err();
        assert!(matches!(err, SystemError::Unsupported(_)));
        assert!(router.dataplane_enabled(), "拒绝重启时不应暂停现有数据面");
    }

    #[tokio::test]
    async fn admission_halt_blocks_runtime_start() {
        let dir = tempfile::tempdir().unwrap();
        let (control, router) = test_control(dir.path());
        let halt = Arc::new(crate::node::AdmissionHaltState::default());
        halt.control_revoked
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let control = control.with_admission_halt(halt);
        router.set_dataplane_enabled(false);
        let err = control.runtime_action(RuntimeAction::Start).unwrap_err();
        assert!(matches!(err, SystemError::Conflict(_)), "{err:?}");
        assert!(!router.dataplane_enabled(), "准入锁定时不得重开数据面");
    }

    #[tokio::test]
    async fn restarting_rejects_runtime_actions_without_resuming_dataplane() {
        let dir = tempfile::tempdir().unwrap();
        let (control, router) = test_control(dir.path());
        router.set_dataplane_enabled(false);
        control.restarting.store(true, Ordering::SeqCst);

        for action in [
            RuntimeAction::Start,
            RuntimeAction::Stop,
            RuntimeAction::Restart,
        ] {
            assert!(matches!(
                control.runtime_action(action),
                Err(SystemError::Conflict(_))
            ));
        }
        assert!(!router.dataplane_enabled());
        assert!(!control.audit_path.exists());
    }
}
