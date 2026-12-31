//! M8：服务化 —— 把 `mobihop` 注册为系统服务。
//!
//! 设计要点：
//! - **单一二进制、零额外运行时**：服务只是「以服务身份运行同一条 `up` 命令」；
//! - **Windows**：用 `windows-service` crate（MIT/Apache-2.0）实现 `ServiceControlHandler`；
//! - **Linux**：提供 systemd 单元文件模板（`deploy/systemd/`），由安装脚本安装；
//! - 服务**不改变数据面语义**，只负责进程生命周期与自动重启。
//!
//! 纪律：服务模式下**默认关闭控制 API**（`local_api_listen` 需显式配置），
//! 避免在服务器上意外暴露管理面；控制面（`control_endpoint`）同理。

use std::path::{Path, PathBuf};

use mhop_rpc::ServiceStatus;

/// 服务名（Windows 服务 / systemd unit 的统一标识）。
pub const SERVICE_NAME: &str = "MobiHop";

/// 服务显示名。
pub const SERVICE_DISPLAY_NAME: &str = "MobiHop 异地组网";

/// 服务描述。
pub const SERVICE_DESCRIPTION: &str = "MobiHop 异地组网守护进程（虚拟网卡 + 加密隧道）";

/// 服务可执行文件与参数（Windows 服务的实际命令行）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceCommand {
    /// 可执行文件路径。
    pub program: PathBuf,
    /// 参数（如 `up --config <path>`）。
    pub args: Vec<String>,
    /// 工作目录。
    pub working_dir: Option<PathBuf>,
}

impl ServiceCommand {
    /// 构造命令。
    pub fn new(program: impl Into<PathBuf>, args: Vec<String>) -> Self {
        Self {
            program: program.into(),
            args,
            working_dir: None,
        }
    }

    /// 设置工作目录。
    pub fn with_working_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.working_dir = Some(dir.into());
        self
    }

    /// 渲染为 Windows `ImagePath` 字符串（服务注册用）。
    ///
    /// Windows 服务的 `ImagePath` 需自行加引号（不含 `cmd /c`）。
    /// **参数一律加引号**：Windows 路径常含反斜杠且可能含空格，
    /// 未加引号时 SCM 会按空格切分导致启动失败。
    pub fn image_path(&self) -> String {
        // 仅用于打印/人工核对：**不能**直接当作 `executable_path` 交给 SCM
        // （SCM 会再包一层引号，变成 `"\"exe\" "arg""` → 启动报“拒绝访问”）。
        let (program, args) = self.install_parts();
        let mut s = format!("\"{}\"", program.display());
        for a in args {
            s.push_str(&format!(" \"{a}\""));
        }
        s
    }

    /// 服务注册需要的两段：可执行文件（不含引号）与参数列表（不含引号）。
    ///
    /// Windows SCM 自己会负责引号规则；把已拼好的整串再交回去会双重引号。
    pub fn install_parts(&self) -> (PathBuf, Vec<String>) {
        (self.program.clone(), self.args.clone())
    }

    /// 渲染为 systemd `ExecStart` 行。
    pub fn exec_start(&self) -> String {
        let mut s = self.program.display().to_string();
        for a in &self.args {
            s.push(' ');
            if a.contains(' ') {
                s.push_str(&format!("\"{a}\""));
            } else {
                s.push_str(a);
            }
        }
        s
    }
}

/// systemd 单元文件内容（Linux 服务化）。
pub fn systemd_unit(command: &ServiceCommand, config_path: &str, data_dir: &str) -> String {
    format!(
        r#"[Unit]
Description={desc}
Documentation=https://example.invalid/mobihop
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
Environment=MHOP_SERVICE_MODE=1
ExecStart={exec}
WorkingDirectory={wd}
# `always`（而不是 `on-failure`）：节点被 SIGKILL / OOM / 崩溃杀也要拉起；
# 正常退出同样拉起（服务语义：常驻守护）。
Restart=always
RestartSec=5s
# 保留 ProtectSystem/PrivateTmp 加固，但关闭 ProtectHome 以便降权后的插件子进程
# 读写桌面用户自己的 $HOME（known-hosts、偏好设置与下载目录）。
PrivateTmp=true
ProtectSystem=strict
ProtectHome=false
# 数据/日志目录必须可写（密钥/descriptor-seq/审计，systemd 追加写 node*.log）。
ReadWritePaths={config_path} {data_dir} {log_dir}
StandardOutput=append:{log_dir}/node.log
StandardError=append:{log_dir}/node.err.log
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
"#,
        desc = SERVICE_DESCRIPTION,
        exec = command.exec_start(),
        // WorkingDirectory 必须是**已存在**的目录，否则 systemd 直接 200/CHDIR 起不来
        // （真机首次安装就参加了这个坑）。数据目录是服务必然要写且应存在的那个。
        wd = data_dir,
        config_path = config_path,
        data_dir = data_dir,
        log_dir = mhop_rpc::paths::LINUX_LOG_DIR,
    )
}

/// XML 文本转义（plist `<string>` 内不允许裸 `& < >`）。
fn xml_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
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

/// macOS LaunchDaemon plist 内容（`/Library/LaunchDaemons/dev.mobihop.node.plist`）。
///
/// - `ProgramArguments` 来自 [`ServiceCommand`]（`mobihop up --config <path>`）；
/// - `RunAtLoad` + `KeepAlive`：开机/加载即启动，崩溃或被 SIGKILL 也拉起；
/// - `MHOP_SERVICE_MODE=1` 与 Windows 服务 / systemd 单元同一语义；
/// - 标准输出/错误写到 [`mhop_rpc::paths::MACOS_LOG_DIR`]，供桌面端「打开日志」查看。
pub fn launchd_plist(command: &ServiceCommand, data_dir: &str, log_dir: &str) -> String {
    let mut args = String::new();
    for arg in &command.args {
        args.push_str(&format!("        <string>{}</string>\n", xml_escape(arg)));
    }
    let working_dir = command
        .working_dir
        .as_ref()
        .map(|dir| dir.display().to_string())
        .unwrap_or_else(|| data_dir.to_string());
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{label}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{program}</string>
{args}    </array>
    <key>EnvironmentVariables</key>
    <dict>
        <key>MHOP_SERVICE_MODE</key>
        <string>1</string>
        <key>MOBIHOP_RPC_ACCESS_GROUP</key>
        <string>admin</string>
    </dict>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>ThrottleInterval</key>
    <integer>5</integer>
    <key>WorkingDirectory</key>
    <string>{working_dir}</string>
    <key>StandardOutPath</key>
    <string>{log_dir}/node.log</string>
    <key>StandardErrorPath</key>
    <string>{log_dir}/node.err.log</string>
</dict>
</plist>
"#,
        label = xml_escape(mhop_rpc::paths::MACOS_LAUNCHD_LABEL),
        program = xml_escape(&command.program.display().to_string()),
        working_dir = xml_escape(&working_dir),
        log_dir = xml_escape(log_dir),
    )
}

/// 解析 `launchctl print system/<label>` 的输出。
///
/// 返回 `Some(true)` = 运行中，`Some(false)` = 已加载但未运行，
/// `None` = 没有该服务（未加载 / 未安装）。
pub fn parse_launchctl_state(text: &str) -> Option<bool> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.contains("Could not find service")
        || trimmed.contains("service not found")
        || trimmed.contains("Bad request")
    {
        return None;
    }
    for line in text.lines() {
        if let Some(rest) = line.trim().strip_prefix("state = ") {
            return Some(rest.trim() == "running");
        }
    }
    Some(false)
}

/// 群晖 DSM 等**没有 systemd** 的 Linux 上，rc.d 开机脚本的安装路径。
///
/// DSM 启动时会执行 `/usr/local/etc/rc.d/*.sh`，并以 `start` / `stop` / `restart` /
/// `status` 作为第一个参数调用（与 SysV init 约定一致）。
pub const RC_D_SCRIPT_PATH: &str = "/usr/local/etc/rc.d/mobihop.sh";

/// 单个 shell 参数的引用：安全字符原样输出，其余用双引号包裹并转义。
pub fn sh_quote(value: &str) -> String {
    let safe = !value.is_empty()
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_./:@%+=,^".contains(c));
    if safe {
        return value.to_string();
    }
    let mut out = String::from("\"");
    for ch in value.chars() {
        if matches!(ch, '"' | '$' | '`' | '\\') {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push('"');
    out
}

/// 服务启动命令行（每个 token 单独引用，路径含空格也安全）。
pub fn sh_command_line(command: &ServiceCommand) -> String {
    let mut parts = vec![sh_quote(&command.program.display().to_string())];
    parts.extend(command.args.iter().map(|a| sh_quote(a)));
    parts.join(" ")
}

/// rc.d 启停脚本内容（无 systemd 的 Linux：DSM / 老发行版 / 精简 rootfs）。
///
/// 脚本自带：
/// - **TUN 兜底**：DSM 默认不加载 `tun` 模块，`/dev/net/tun` 也可能不存在；
/// - **PID 文件**：没有 systemd 就没有 cgroup，只能靠 PID 判活；
/// - `start|stop|restart|status` 四个动作（DSM 开机时会调用）。
pub fn rcd_script(
    command: &ServiceCommand,
    data_dir: &str,
    pid_file: &str,
    log_file: &str,
) -> String {
    let template = r##"#!/bin/sh
# MobiHop 启停脚本（群晖 DSM 等无 systemd 的 Linux）
# 由 mobihop service install --init rc 生成，重新安装会覆盖本文件。
set -u
# DSM 开机调用 rc.d 脚本时 PATH 可能不含 /usr/sbin、/sbin：显式补齐，
# 否则 `ip` / `iptables` / `modprobe` 会静默找不到。
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH
BIN=@BIN@
DATA_DIR=@DATA@
PID_FILE=@PID@
LOG_FILE=@LOG@

# DSM 默认不加载 tun 模块，/dev/net/tun 可能不存在：启动前兜底创建。
tun_ready() {
    if [ -c /dev/net/tun ]; then return 0; fi
    modprobe tun >/dev/null 2>&1 || true
    if [ ! -c /dev/net/tun ]; then
        mkdir -p /dev/net 2>/dev/null || true
        mknod /dev/net/tun c 10 200 2>/dev/null || true
    fi
    [ -c /dev/net/tun ]
}

running() {
    [ -f "$PID_FILE" ] || return 1
    pid=$(cat "$PID_FILE" 2>/dev/null)
    [ -n "${pid:-}" ] || return 1
    kill -0 "$pid" 2>/dev/null
}

start() {
    if running; then
        echo "MobiHop 已在运行 (pid $(cat "$PID_FILE"))"
        return 0
    fi
    if ! tun_ready; then
        echo "MobiHop: /dev/net/tun 不可用（tun 模块缺失或权限不足）" >&2
        return 1
    fi
    mkdir -p "$DATA_DIR" 2>/dev/null || true
    mkdir -p "$(dirname "$LOG_FILE")" 2>/dev/null || true
    # 参数逐个作为位置参数传入（`"$@"`），路径含空格也不会被再切分。
    set -- @ARGS@
    MHOP_SERVICE_MODE=1 nohup "$BIN" "$@" >>"$LOG_FILE" 2>&1 &
    echo $! >"$PID_FILE"
    sleep 1
    if running; then
        echo "MobiHop 已启动 (pid $(cat "$PID_FILE"))，日志 $LOG_FILE"
        return 0
    fi
    echo "MobiHop 启动失败，见 $LOG_FILE" >&2
    return 1
}

stop() {
    if ! running; then
        rm -f "$PID_FILE"
        echo "MobiHop 未运行"
        return 0
    fi
    pid=$(cat "$PID_FILE")
    kill "$pid" 2>/dev/null || true
    i=0
    while kill -0 "$pid" 2>/dev/null && [ "$i" -lt 20 ]; do
        sleep 1
        i=$((i + 1))
    done
    if kill -0 "$pid" 2>/dev/null; then
        kill -9 "$pid" 2>/dev/null || true
    fi
    rm -f "$PID_FILE"
    echo "MobiHop 已停止 (pid $pid)"
}

case "${1:-start}" in
    start) start ;;
    stop) stop ;;
    restart) stop; start ;;
    status)
        if running; then
            echo "MobiHop 运行中 (pid $(cat "$PID_FILE"))"
            exit 0
        fi
        echo "MobiHop 未运行"
        exit 3
        ;;
    *)
        echo "Usage: $0 {start|stop|restart|status}" >&2
        exit 2
        ;;
esac
"##;
    template
        .replace("@BIN@", &sh_quote(&command.program.display().to_string()))
        .replace("@DATA@", &sh_quote(data_dir))
        .replace("@PID@", &sh_quote(pid_file))
        .replace("@LOG@", &sh_quote(log_file))
        .replace(
            "@ARGS@",
            &command
                .args
                .iter()
                .map(|a| sh_quote(a))
                .collect::<Vec<_>>()
                .join(" "),
        )
}

/// Windows 服务的注册参数（供 `windows-service` 写入 SCM）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowsServiceSpec {
    pub name: String,
    pub display_name: String,
    pub description: String,
    /// `ImagePath` 字符串。
    pub image_path: String,
    /// 失败自动重启。
    pub restart: bool,
}

impl WindowsServiceSpec {
    /// 由命令构造注册参数。
    pub fn from_command(command: &ServiceCommand) -> Self {
        Self {
            name: SERVICE_NAME.to_string(),
            display_name: SERVICE_DISPLAY_NAME.to_string(),
            description: SERVICE_DESCRIPTION.to_string(),
            image_path: command.image_path(),
            restart: true,
        }
    }
}

/// 当前进程是否由系统服务管理器启动。
///
/// Windows 服务入口与生成的 systemd unit 都会设置该变量；前台运行不设置。
pub fn service_mode() -> bool {
    std::env::var("MHOP_SERVICE_MODE")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false)
}

/// 当前平台的服务名。
pub fn platform_service_name() -> &'static str {
    #[cfg(windows)]
    {
        SERVICE_NAME
    }
    #[cfg(target_os = "macos")]
    {
        mhop_rpc::paths::MACOS_LAUNCHD_LABEL
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        "mobihop.service"
    }
}

/// 查询系统服务状态（只读，不包含凭据）。
///
/// 查询失败不伪造 `running=false`；`detail` 会带出可操作的原因。
pub fn status_info() -> ServiceStatus {
    #[cfg(windows)]
    {
        let query = run_capture("sc.exe", &["query", SERVICE_NAME]);
        let config = run_capture("sc.exe", &["qc", SERVICE_NAME]);
        match query {
            Ok(text) => {
                let (installed, running) = parse_windows_query(&text);
                let auto_start = config
                    .ok()
                    .map(|c| parse_windows_start_type(&c))
                    .unwrap_or(false);
                ServiceStatus {
                    supported: true,
                    installed,
                    running,
                    mode: mode_label(),
                    name: SERVICE_NAME.into(),
                    auto_start,
                    detail: installed.then_some("Windows SCM".into()),
                }
            }
            Err(e) => ServiceStatus {
                supported: true,
                installed: false,
                running: false,
                mode: mode_label(),
                name: SERVICE_NAME.into(),
                auto_start: false,
                detail: Some(format!("查询 SCM 失败: {e}")),
            },
        }
    }
    #[cfg(target_os = "macos")]
    {
        let label = format!("system/{}", mhop_rpc::paths::MACOS_LAUNCHD_LABEL);
        let plist_path = mhop_rpc::paths::MACOS_LAUNCHD_PLIST;
        let plist_installed = Path::new(plist_path).is_file();
        let print = run_capture("launchctl", &["print", &label]).ok();
        let state = print.as_deref().and_then(parse_launchctl_state);
        let installed = plist_installed || state.is_some();
        let running = state == Some(true);
        let auto_start = plist_installed
            && std::fs::read_to_string(plist_path)
                .map(|text| text.contains("<key>RunAtLoad</key>"))
                .unwrap_or(false);
        ServiceStatus {
            supported: true,
            installed,
            running,
            mode: mode_label(),
            name: mhop_rpc::paths::MACOS_LAUNCHD_LABEL.into(),
            auto_start,
            detail: Some(if installed {
                format!("LaunchDaemon: {plist_path}")
            } else {
                "尚未安装 LaunchDaemon".into()
            }),
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let installed = systemd_unit_installed();
        let active = run_capture("systemctl", &["is-active", "mobihop.service"])
            .map(|s| s.trim() == "active")
            .unwrap_or(false);
        let enabled = run_capture("systemctl", &["is-enabled", "mobihop.service"])
            .map(|s| s.trim() == "enabled")
            .unwrap_or(false);
        ServiceStatus {
            supported: true,
            installed,
            running: active,
            mode: mode_label(),
            name: "mobihop.service".into(),
            auto_start: enabled,
            detail: Some(if installed {
                "systemd unit: mobihop.service".into()
            } else {
                "尚未安装 systemd unit".into()
            }),
        }
    }
}

fn mode_label() -> String {
    if service_mode() {
        "service".into()
    } else {
        "foreground".into()
    }
}

/// systemd 单元是否真实存在。
///
/// `is-active` 对不存在的单元也输出 `inactive`；只看它会把「未安装」误报成
/// 「已安装但停止」，并让托盘误以为应该执行 `systemctl start`。
#[cfg(all(unix, not(target_os = "macos")))]
pub const SYSTEMD_UNIT_PATHS: [&str; 3] = [
    "/etc/systemd/system/mobihop.service",
    "/lib/systemd/system/mobihop.service",
    "/usr/lib/systemd/system/mobihop.service",
];

#[cfg(all(unix, not(target_os = "macos")))]
fn systemd_unit_installed() -> bool {
    if let Ok(out) = run_capture(
        "systemctl",
        &["show", "-p", "LoadState", "--value", "mobihop.service"],
    ) {
        let state = out.trim();
        if !state.is_empty() {
            return state != "not-found";
        }
    }
    SYSTEMD_UNIT_PATHS
        .iter()
        .any(|path| Path::new(path).is_file())
}

/// 安装系统服务。Windows 需要管理员；Linux 需要 root 写 unit。
pub fn install(config: &Path, data_dir: &Path) -> anyhow::Result<ServiceCommand> {
    let command = current_service_command(config)?;
    #[cfg(windows)]
    {
        let spec = WindowsServiceSpec::from_command(&command);
        windows_install(&spec, &command)?;
        crate::keystore::grant_service_read(data_dir)?;
    }
    #[cfg(target_os = "macos")]
    {
        let log_dir = mhop_rpc::paths::MACOS_LOG_DIR;
        let plist_path = mhop_rpc::paths::MACOS_LAUNCHD_PLIST;
        let plist = launchd_plist(&command, &data_dir.display().to_string(), log_dir);
        std::fs::create_dir_all(data_dir)
            .map_err(|e| anyhow::anyhow!("创建数据目录 {} 失败: {e}", data_dir.display()))?;
        std::fs::create_dir_all(log_dir)
            .map_err(|e| anyhow::anyhow!("创建日志目录 {log_dir} 失败: {e}"))?;
        crate::keystore::grant_service_read(data_dir)?;
        if let Some(parent) = Path::new(plist_path).parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| anyhow::anyhow!("创建 {} 失败: {e}", parent.display()))?;
        }
        std::fs::write(plist_path, &plist)
            .map_err(|e| anyhow::anyhow!("写入 {plist_path} 失败: {e}（需要 root）"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(plist_path, std::fs::Permissions::from_mode(0o644));
        }
        let label = format!("system/{}", mhop_rpc::paths::MACOS_LAUNCHD_LABEL);
        // 先卸载旧实例（升级 / 重装），再按新 plist 加载。
        let _ = run_command("launchctl", &["bootout", &label]);
        std::thread::sleep(std::time::Duration::from_millis(300));
        let boot = run_command("launchctl", &["bootstrap", "system", plist_path])?;
        if !boot.status.success()
            && run_command("launchctl", &["print", &label])
                .map(|o| !o.status.success())
                .unwrap_or(true)
        {
            anyhow::bail!(
                "launchctl bootstrap system {plist_path} 失败: {}",
                String::from_utf8_lossy(&boot.stderr).trim()
            );
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let unit_path = Path::new("/etc/systemd/system/mobihop.service");
        let _ = std::fs::create_dir_all(mhop_rpc::paths::LINUX_LOG_DIR);
        let unit = systemd_unit(
            &command,
            &config.display().to_string(),
            &data_dir.display().to_string(),
        );
        std::fs::write(unit_path, unit)
            .map_err(|e| anyhow::anyhow!("写入 {} 失败: {e}（需要 root）", unit_path.display()))?;
        let _ = run_capture("systemctl", &["daemon-reload"]);
        let _ = run_capture("systemctl", &["enable", "mobihop.service"]);
    }
    Ok(command)
}

/// 卸载系统服务。
pub fn uninstall() -> anyhow::Result<()> {
    #[cfg(windows)]
    {
        windows_uninstall()
    }
    #[cfg(target_os = "macos")]
    {
        let label = format!("system/{}", mhop_rpc::paths::MACOS_LAUNCHD_LABEL);
        let _ = run_command("launchctl", &["bootout", &label]);
        match std::fs::remove_file(mhop_rpc::paths::MACOS_LAUNCHD_PLIST) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(anyhow::anyhow!(
                    "删除 {} 失败: {e}",
                    mhop_rpc::paths::MACOS_LAUNCHD_PLIST
                ));
            }
        }
        Ok(())
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = run_capture("systemctl", &["disable", "--now", "mobihop.service"]);
        // The package installs the unit under /lib (dpkg multiarch); the CLI may
        // have written /etc. Remove every copy, otherwise `systemctl is-enabled`
        // only says "disabled" and the tray still classifies the service as
        // installed, so it never falls back to a foreground node.
        for unit_path in SYSTEMD_UNIT_PATHS {
            match std::fs::remove_file(unit_path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(anyhow::anyhow!("删除 {} 失败: {e}", unit_path));
                }
            }
        }
        let _ = run_capture("systemctl", &["daemon-reload"]);
        Ok(())
    }
}

/// 启停 / 重启系统服务（供 CLI 与延迟 helper 调用）。
pub fn control(action: &str) -> anyhow::Result<()> {
    match action {
        "start" => run_service_command(&["start"]),
        "stop" => run_service_command(&["stop"]),
        "restart" => run_service_command(&["restart"]),
        other => anyhow::bail!("未知服务动作: {other}"),
    }
}

/// 构造当前二进制对应的服务启动命令。
pub fn current_service_command(config: &Path) -> anyhow::Result<ServiceCommand> {
    let exe =
        std::env::current_exe().map_err(|e| anyhow::anyhow!("获取当前可执行文件失败: {e}"))?;
    #[cfg(windows)]
    let args = vec![
        "service".into(),
        "run".into(),
        "--config".into(),
        config.display().to_string(),
    ];
    #[cfg(not(windows))]
    let args = vec!["up".into(), "--config".into(), config.display().to_string()];
    Ok(ServiceCommand::new(exe, args))
}

fn run_service_command(args: &[&str]) -> anyhow::Result<()> {
    #[cfg(windows)]
    {
        // 显式匹配，避免将动作名误当成 SCM 选项。
        let action = args.first().copied().unwrap_or("");
        let mut sc = vec![action, SERVICE_NAME];
        if action == "restart" {
            // `sc.exe` 没有 restart；先 stop，再 start。
            let _ = run_capture("sc.exe", &["stop", SERVICE_NAME]);
            std::thread::sleep(std::time::Duration::from_millis(800));
            sc = vec!["start", SERVICE_NAME];
        }
        let output = run_command("sc.exe", &sc)?;
        if output.status.success() {
            Ok(())
        } else {
            anyhow::bail!(
                "sc.exe {} 失败: {}",
                sc.join(" "),
                String::from_utf8_lossy(&output.stderr).trim()
            )
        }
    }
    #[cfg(target_os = "macos")]
    {
        let action = args.first().copied().unwrap_or("");
        let label = format!("system/{}", mhop_rpc::paths::MACOS_LAUNCHD_LABEL);
        let plist = mhop_rpc::paths::MACOS_LAUNCHD_PLIST;
        let loaded = || {
            run_command("launchctl", &["print", &label])
                .map(|out| out.status.success())
                .unwrap_or(false)
        };
        match action {
            "start" => {
                if loaded() {
                    return Ok(());
                }
                if !Path::new(plist).is_file() {
                    anyhow::bail!(
                        "LaunchDaemon plist 不存在: {plist}（先执行 mobihop service install）"
                    );
                }
                let boot = run_command("launchctl", &["bootstrap", "system", plist])?;
                if !boot.status.success() && !loaded() {
                    anyhow::bail!(
                        "launchctl bootstrap system {plist} 失败: {}（需要 root）",
                        String::from_utf8_lossy(&boot.stderr).trim()
                    );
                }
                Ok(())
            }
            "stop" => {
                // KeepAlive=true 时 kill 会被 launchd 重新拉起，停止必须 bootout 卸载；
                // plist 保留，所以仍算「已安装、已停止」。
                let _ = run_command("launchctl", &["bootout", &label])?;
                Ok(())
            }
            "restart" => {
                let _ = run_command("launchctl", &["bootout", &label])?;
                std::thread::sleep(std::time::Duration::from_millis(300));
                if !Path::new(plist).is_file() {
                    anyhow::bail!(
                        "LaunchDaemon plist 不存在: {plist}（先执行 mobihop service install）"
                    );
                }
                let boot = run_command("launchctl", &["bootstrap", "system", plist])?;
                if !boot.status.success() && !loaded() {
                    anyhow::bail!(
                        "launchctl bootstrap system {plist} 失败: {}（需要 root）",
                        String::from_utf8_lossy(&boot.stderr).trim()
                    );
                }
                Ok(())
            }
            other => anyhow::bail!("未知服务动作: {other}"),
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let action = args.first().copied().unwrap_or("");
        let output = run_command("systemctl", &[action, "mobihop.service"])?;
        if output.status.success() {
            Ok(())
        } else {
            anyhow::bail!(
                "systemctl {action} mobihop.service 失败: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            )
        }
    }
}

fn run_command(program: &str, args: &[&str]) -> anyhow::Result<std::process::Output> {
    let mut command = std::process::Command::new(program);
    command.args(args);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    command
        .output()
        .map_err(|e| anyhow::anyhow!("执行 {program} 失败: {e}"))
}

fn run_capture(program: &str, args: &[&str]) -> anyhow::Result<String> {
    let output = run_command(program, args)?;
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    if output.status.success() || !text.trim().is_empty() {
        Ok(text)
    } else {
        anyhow::bail!("{program} 退出码 {:?}", output.status.code())
    }
}

#[cfg(windows)]
fn parse_windows_query(text: &str) -> (bool, bool) {
    let installed = text.contains("SERVICE_NAME:")
        || text.contains("SERVICE_NAME")
        || text.contains("\u{670d}\u{52a1}\u{540d}");
    let running = text.contains("RUNNING") || text.contains("\u{6b63}\u{5728}\u{8fd0}\u{884c}");
    (installed, running)
}

#[cfg(windows)]
fn parse_windows_start_type(text: &str) -> bool {
    text.contains("AUTO_START") || text.contains("\u{81ea}\u{52a8}")
}

/// 服务安装/卸载的抽象（Linux 侧由脚本实现，Windows 侧由 `windows-service` 实现）。
#[derive(Debug, thiserror::Error)]
pub enum ServiceError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("权限不足: {0}")]
    Permission(String),
    #[error("平台不支持: {0}")]
    Unsupported(String),
    #[error("其它: {0}")]
    Other(String),
}

// ---------------------------------------------------------------------------
// Windows：真正的 SCM 写入 + 服务主函数（P5.3）
// ---------------------------------------------------------------------------

#[cfg(windows)]
mod windows {
    use std::ffi::OsString;
    use std::path::PathBuf;
    use std::time::Duration;

    use windows_service::service::{
        Service, ServiceAccess, ServiceControl, ServiceControlAccept, ServiceErrorControl,
        ServiceExitCode, ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
    };
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
    use windows_service::{define_windows_service, service_dispatcher};

    use super::{WindowsServiceSpec, SERVICE_NAME};

    define_windows_service!(ffi_service_main, service_main);

    /// 交互用户（IU）与提权用户（SU）可启停、查询并读取服务状态。
    const INTERACTIVE_SDDL: &str = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWRPWPDTLOCRRC;;;IU)(A;;CCLCSWRPWPDTLOCRRC;;;SU)";

    fn hidden_command(program: &str) -> std::process::Command {
        let mut cmd = std::process::Command::new(program);
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW：安装器/托盘下不得弹出控制台
        cmd
    }

    fn grant_interactive_control(name: &str) -> anyhow::Result<()> {
        let output = hidden_command("sc.exe")
            .args(["sdset", name, INTERACTIVE_SDDL])
            .output()
            .map_err(|e| anyhow::anyhow!("授予服务启停权限失败：{e}"))?;
        if output.status.success() {
            return Ok(());
        }
        let detail = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        Err(anyhow::anyhow!(
            "授予当前用户启动/停止服务权限失败（{}）；服务已回滚",
            detail.trim()
        ))
    }

    /// 是否为 Win32 错误码（如 1060 = 服务不存在、1072 = 已标记删除）。
    fn raw_error_code(err: &windows_service::Error) -> Option<i32> {
        match err {
            windows_service::Error::Winapi(io) => io.raw_os_error(),
            _ => None,
        }
    }

    fn service_missing(err: &windows_service::Error) -> bool {
        raw_error_code(err) == Some(1060)
    }

    fn service_marked_for_delete(err: &windows_service::Error) -> bool {
        raw_error_code(err) == Some(1072)
    }

    /// 停止服务并等到 SCM 真正进入 STOPPED（最多等 `timeout`）。
    ///
    /// 旧实现打开的句柄缺少 `QUERY_STATUS`，`query_status()` 立刻 Access Denied
    /// 被当成「已停止」，随后在服务仍在运行时调用 DeleteService，把服务留成
    /// “标记删除”直到重启；也容易让安装器覆盖文件时碰到仍被占用的二进制。
    fn stop_and_wait(service: &Service, timeout: Duration) -> anyhow::Result<()> {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            let status = match service.query_status() {
                Ok(status) => status,
                // 服务已不存在 / 已标记删除：无需再等。
                Err(e) if service_missing(&e) || service_marked_for_delete(&e) => return Ok(()),
                Err(e) => return Err(anyhow::anyhow!("查询服务状态失败：{e}")),
            };
            match status.current_state {
                ServiceState::Stopped => return Ok(()),
                ServiceState::StopPending => {}
                // Running / StartPending：请求停止；1061/1062 表示当前状态暂不接受
                // 控制或本来就没运行，下一轮继续查询即可。
                _ => {
                    let _ = service.stop();
                }
            }
            if std::time::Instant::now() >= deadline {
                anyhow::bail!(
                    "服务未能在 {} 秒内停止（当前状态: {:?}）",
                    timeout.as_secs(),
                    status.current_state
                );
            }
            std::thread::sleep(Duration::from_millis(300));
        }
    }

    fn service_info(spec: &WindowsServiceSpec, command: &super::ServiceCommand) -> ServiceInfo {
        let (program, args) = command.install_parts();
        ServiceInfo {
            name: OsString::from(&spec.name),
            display_name: OsString::from(&spec.display_name),
            service_type: ServiceType::OWN_PROCESS,
            start_type: ServiceStartType::AutoStart,
            error_control: ServiceErrorControl::Normal,
            // 必须拆成“程序 + 参数”：SCM 拿到已带引号的整串会判非法路径。
            executable_path: program,
            launch_arguments: args.into_iter().map(OsString::from).collect(),
            dependencies: vec![],
            account_name: None, // LocalSystem：TUN 创建/密钥读写在服务身份下无需再提权
            account_password: None,
        }
    }

    /// 写入 SCM（需管理员）：创建或**原地更新**服务 → 设置描述 → 配恢复策略。
    ///
    /// 升级/修复时旧服务已存在：先停止旧服务，再用 `ChangeServiceConfig` 更新
    /// 二进制路径与启动类型，而不是先删除再新建（删除服务在句柄未释放时会被
    /// 标记删除，导致重启前无法重新注册）。`os error 1314`（客户端没有所需的
    /// 特权）就是当前会话未提权；服务运行身份是 LocalSystem，节点侧创建 TUN
    /// 不需要再给用户提权。
    pub fn install(
        spec: &WindowsServiceSpec,
        command: &super::ServiceCommand,
    ) -> anyhow::Result<()> {
        let manager = ServiceManager::local_computer(
            None::<&str>,
            ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
        )
        .map_err(|e| anyhow::anyhow!("无法访问 SCM：{e}（os error 1314/5 = 需要管理员权限）"))?;

        let info = service_info(spec, command);
        let service = match manager.open_service(
            &spec.name,
            ServiceAccess::CHANGE_CONFIG | ServiceAccess::STOP | ServiceAccess::QUERY_STATUS,
        ) {
            Ok(existing) => {
                stop_and_wait(&existing, Duration::from_secs(30))
                    .map_err(|e| anyhow::anyhow!("停止旧服务 {} 失败：{e}", spec.name))?;
                existing.change_config(&info).map_err(|e| {
                    anyhow::anyhow!("更新服务 {} 配置失败：{e}", spec.name)
                })?;
                existing
            }
            Err(e) if service_missing(&e) => manager
                .create_service(&info, ServiceAccess::CHANGE_CONFIG)
                .map_err(|e| {
                    // 1073 = ERROR_SERVICE_EXISTS；1072 = MARKED_FOR_DELETE。
                    if service_marked_for_delete(&e) {
                        anyhow::anyhow!(
                            "旧服务 {} 仍在等待系统删除；请重启 Windows 后再安装/修复",
                            spec.name
                        )
                    } else if raw_error_code(&e) == Some(1073) {
                        anyhow::anyhow!(
                            "服务 {} 已存在；请先重试安装（安装器会原地更新服务），若仍失败请重启 Windows",
                            spec.name
                        )
                    } else {
                        anyhow::anyhow!("创建服务失败：{e}")
                    }
                })?,
            Err(e) if service_marked_for_delete(&e) => {
                anyhow::bail!(
                    "旧服务 {} 正在等待系统删除；请重启 Windows 后再安装/修复",
                    spec.name
                );
            }
            Err(e) => anyhow::bail!("打开现有服务 {} 失败：{e}", spec.name),
        };
        let _ = service.set_description(&spec.description);

        // 崩溃自动重启：5s → 10s → 30s，1 天后重置计数（`sc.exe` 是稳定可用的接口）。
        // 安装前 ForceStop 可能把 actions 清空以阻止恢复策略拉起旧进程，这里重新写回。
        if spec.restart {
            let _ = hidden_command("sc.exe")
                .args([
                    "failure",
                    &spec.name,
                    "reset=",
                    "86400",
                    "actions=",
                    "restart/5000/restart/10000/restart/30000",
                ])
                .status();
        }
        // 授予交互用户启动/停止与读取权限：桌面托盘以普通权限运行，
        // 若只依赖安装器里的 sdset，便携版或从面板安装的服务会一启动就 Access Denied。
        if let Err(error) = grant_interactive_control(&spec.name) {
            // 服务已创建但不可用；回滚，避免留下一个托盘永远点不动的半成品。
            let _ = uninstall();
            return Err(error);
        }
        Ok(())
    }

    /// 删除服务（需管理员）：先停稳再删，服务本来不存在视为成功。
    pub fn uninstall() -> anyhow::Result<()> {
        let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
            .map_err(|e| anyhow::anyhow!("无法访问 SCM：{e}（需要管理员权限）"))?;
        let service = match manager.open_service(
            SERVICE_NAME,
            ServiceAccess::STOP | ServiceAccess::DELETE | ServiceAccess::QUERY_STATUS,
        ) {
            Ok(service) => service,
            Err(e) if service_missing(&e) || service_marked_for_delete(&e) => return Ok(()),
            Err(e) => return Err(anyhow::anyhow!("打开服务失败：{e}")),
        };
        stop_and_wait(&service, Duration::from_secs(30))?;
        match service.delete() {
            Ok(()) => Ok(()),
            // 1060 = 已不存在；1072 = 已被标记删除（重启后消失），都视为已卸载。
            Err(e) if service_missing(&e) || service_marked_for_delete(&e) => Ok(()),
            Err(e) => Err(anyhow::anyhow!("删除服务失败：{e}")),
        }
    }

    /// 查询服务状态（`sc query` 的等价物，无参数解析开销）。
    pub fn status() -> anyhow::Result<()> {
        let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
            .map_err(|e| anyhow::anyhow!("无法访问 SCM：{e}"))?;
        let service = manager
            .open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS)
            .map_err(|e| anyhow::anyhow!("打开服务失败：{e}"))?;
        let s = service
            .query_status()
            .map_err(|e| anyhow::anyhow!("查询状态失败：{e}"))?;
        println!("服务名:   {SERVICE_NAME}");
        println!("状态:     {:?}", s.current_state);
        println!("退出码:   {:?}", s.exit_code);
        println!("进程 ID:  {:?}", s.process_id);
        Ok(())
    }

    /// SCM 入口：`mobihop service run --config <toml>`（**只由 SCM 调用**）。
    ///
    /// 普通 `mobihop up` 交给 SCM 会报 error 1053（进程未在 30s 内调用派发器），
    /// 这也是服务化必须走独立入口的原因。
    pub fn run_service() -> anyhow::Result<()> {
        service_dispatcher::start(SERVICE_NAME, ffi_service_main)
            .map_err(|e| anyhow::anyhow!("服务派发失败：{e}（该子命令必须由 SCM 启动）"))
    }

    fn service_main(_args: Vec<OsString>) {
        // 服务上下文**没有控制台**：把每次运行的结局落到配置旁（即使 SCM 随后杀掉进程，
        // 也能事后判断是“崩溃/配置错/被停机”哪一种）。
        let cfg_dir = config_dir_from_args().unwrap_or_else(std::env::temp_dir);
        tracing::info!(dir = %cfg_dir.display(), "服务主函数进入");
        match run_inner(&cfg_dir) {
            Ok(()) => {
                append_log(
                    &cfg_dir,
                    "service-exit.log",
                    "节点运行结束并返回 Ok（无停机请求 ⇒ 异常）",
                );
                tracing::warn!("节点运行结束并返回 Ok（无停机请求 ⇒ 异常）");
            }
            Err(e) => {
                append_log(&cfg_dir, "service-error.log", &format!("{e:#}"));
                tracing::error!(error = %format!("{e:#}"), "服务运行失败");
            }
        }
    }

    fn config_dir_from_args() -> Option<PathBuf> {
        std::env::args()
            .collect::<Vec<_>>()
            .windows(2)
            .find(|w| w[0] == "--config")
            .map(|w| {
                PathBuf::from(&w[1])
                    .parent()
                    .unwrap_or_else(|| std::path::Path::new("."))
                    .to_path_buf()
            })
    }

    fn append_log(dir: &std::path::Path, name: &str, text: &str) {
        use std::io::Write as _;
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(dir.join(name))
        {
            let _ = writeln!(f, "[{:?}] {text}", std::time::SystemTime::now());
        }
    }

    fn run_inner(cfg_dir: &std::path::Path) -> anyhow::Result<()> {
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let stop_tx = std::sync::Arc::new(std::sync::Mutex::new(Some(stop_tx)));
        let tx_for_handler = stop_tx.clone();
        let handler = move |control| match control {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                if let Ok(mut guard) = tx_for_handler.lock() {
                    if let Some(tx) = guard.take() {
                        let _ = tx.send(());
                    }
                }
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        };
        let status_handle = service_control_handler::register(SERVICE_NAME, handler)
            .map_err(|e| anyhow::anyhow!("注册服务控制处理器失败：{e}"))?;
        let set = |state: ServiceState, accept: ServiceControlAccept| {
            status_handle.set_service_status(ServiceStatus {
                service_type: ServiceType::OWN_PROCESS,
                current_state: state,
                controls_accepted: accept,
                exit_code: ServiceExitCode::Win32(0),
                checkpoint: 0,
                wait_hint: Duration::from_secs(10),
                process_id: None,
            })
        };
        set(ServiceState::StartPending, ServiceControlAccept::empty())?;

        let config_path = std::env::args()
            .collect::<Vec<_>>()
            .windows(2)
            .find(|w| w[0] == "--config")
            .map(|w| PathBuf::from(&w[1]))
            .ok_or_else(|| anyhow::anyhow!("服务启动参数缺少 --config"))?;
        tracing::info!(config = %config_path.display(), "加载节点配置");
        // 运行状态 / 服务控制据此区分“SCM 托管”与前台进程。
        std::env::set_var("MHOP_SERVICE_MODE", "1");
        let config = crate::config::Config::load(&config_path)?;
        // 记录本次期望监听的本地 API 地址（未配置则说明桌面端不可用，不是错误）。
        let api_listen = config.local_api_listen;

        // **不能在节点真正起来之前就报 Running**：SCM 会把 Running 当作「服务可用」，
        // 而节点可能因 TUN/wintun/密钥权限等原因立刻失败。旧实现先 set(Running) 再跑节点，
        // 导致安装程序看到 Running、用户却只看到 127.0.0.1 拒绝连接（真机实测）。
        // 新流程：StartPending → 后台线程跑节点 → 探测 API 端口 → 成功才报 Running。
        let node_handle = std::thread::spawn(move || {
            let rt = tokio::runtime::Runtime::new()?;
            let out = rt.block_on(crate::node::run_with_shutdown_config_path(
                config,
                config_path,
                async move {
                    let _ = stop_rx.await;
                },
            ));
            // 显式限时关闭运行时：默认析构会**无限期等待**仍在跑的 blocking 线程
            // （`NotifyAddrChange` / netsh 轮询），线程因此不退出 → SCM 永远停在
            // RUNNING → `sc stop` 超时、覆盖安装无法替换 exe（真机实测）。
            rt.shutdown_timeout(Duration::from_secs(1));
            out
        });

        // 等本地 API 开始监听（最多 75s）。单次 TUN 创建上限 20s（需大于驱动内部
        // 约 15s 的失败返回时间，避免超时后仍在后台创建导致幽灵适配器），
        // 换名重试可与平台配置耗时叠加；等待期间定期上报 StartPending 进度，
        // 避免超过 SCM 的等待提示后被误判启动超时。
        match api_listen {
            Some(addr) => {
                let probe = std::net::SocketAddr::from((addr.ip(), addr.port()));
                let deadline = std::time::Instant::now() + Duration::from_secs(75);
                let mut ready = false;
                let mut checkpoint = 0u32;
                let mut last_report = std::time::Instant::now();
                while std::time::Instant::now() < deadline {
                    if node_handle.is_finished() {
                        break; // 节点已退出（失败），不再等
                    }
                    if std::net::TcpStream::connect_timeout(&probe, Duration::from_millis(300))
                        .is_ok()
                    {
                        ready = true;
                        break;
                    }
                    if last_report.elapsed() >= Duration::from_secs(4) {
                        checkpoint = checkpoint.wrapping_add(1);
                        last_report = std::time::Instant::now();
                        let _ = status_handle.set_service_status(ServiceStatus {
                            service_type: ServiceType::OWN_PROCESS,
                            current_state: ServiceState::StartPending,
                            controls_accepted: ServiceControlAccept::empty(),
                            exit_code: ServiceExitCode::Win32(0),
                            checkpoint,
                            wait_hint: Duration::from_secs(30),
                            process_id: None,
                        });
                    }
                    std::thread::sleep(Duration::from_millis(300));
                }
                if ready {
                    set(ServiceState::Running, ServiceControlAccept::STOP)?;
                    tracing::info!(%addr, "本地控制 API 已监听，服务状态 Running");
                } else {
                    let why = if node_handle.is_finished() {
                        "节点在 API 就绪前已退出（见下方真实错误）"
                    } else {
                        "等待本地 API 监听超时（见 service-error.log）"
                    };
                    append_log(cfg_dir, "service-error.log", why);
                    // 若节点已退出，join 立即返回并带回**真实失败原因**（TUN/wintun/密钥等），
                    // 这段文本会直接显示在安装程序的弹窗里，避免用户只看到「拒绝连接」。
                    if node_handle.is_finished() {
                        if let Ok(Err(e)) = node_handle.join() {
                            append_log(cfg_dir, "service-error.log", &format!("真实错误：{e:#}"));
                        }
                    } else {
                        append_log(
                            cfg_dir,
                            "service-error.log",
                            "提示：本地 API 在 TUN 创建之后启动；TUN 创建超时会先自动换名重试，仍失败时 19900 不会监听。原因见 service.log 的 TUN 行。",
                        );
                    }
                    set(ServiceState::Stopped, ServiceControlAccept::empty())?;
                    anyhow::bail!("{why}");
                }
            }
            None => {
                // 未配置本地 API：服务只是数据面守护进程，直接 Running 即可。
                set(ServiceState::Running, ServiceControlAccept::STOP)?;
                append_log(
                    cfg_dir,
                    "service-warn.log",
                    "node.toml 未启用 local_api_listen：桌面托盘/WebUI 将无法连接（127.0.0.1 拒绝连接）",
                );
                tracing::warn!("未配置 local_api_listen，桌面控制台不可用");
            }
        }

        let result = node_handle
            .join()
            .unwrap_or_else(|_| Err(anyhow::anyhow!("节点线程 panic")));
        // 先把结局写盘，再报告 Stopped：SCM 看到 Stopped 后随时可能回收进程。
        match &result {
            Ok(()) => append_log(cfg_dir, "service-exit.log", "run_with_shutdown 返回 Ok"),
            Err(e) => append_log(cfg_dir, "service-error.log", &format!("{e:#}")),
        }
        set(ServiceState::Stopped, ServiceControlAccept::empty())?;
        // **必须立即退出进程**：节点运行时里的阻塞线程（`NotifyAddrChange`、netsh 轮询）
        // 在 tokio `Runtime` 析构时可能迟迟不返回，`service_main` 因此永不返回，SCM 就
        // 一直把服务看成 RUNNING —— 实测后果：`sc stop` 永远超时、覆盖安装无法替换
        // `mobihop.exe`（文件被占用）。节点本身已完成停机 reconcile，这里直接退出即可。
        std::process::exit(if result.is_ok() { 0 } else { 1 });
    }
}

#[cfg(windows)]
pub use windows::{
    install as windows_install, run_service as windows_run_service, status as windows_status,
    uninstall as windows_uninstall,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn install_parts_are_raw_program_and_args() {
        let cmd = ServiceCommand::new(r"C:\Program Files\MobiHop\mobihop.exe", {
            vec![
                "service".into(),
                "run".into(),
                "--config".into(),
                r"C:\ProgramData\MobiHop\node.toml".into(),
            ]
        });
        let (program, args) = cmd.install_parts();
        // 交给 SCM 的必须是不带引号的原始值，否则 SCM 会再包一层引号。
        assert_eq!(
            program,
            PathBuf::from(r"C:\Program Files\MobiHop\mobihop.exe")
        );
        assert_eq!(args.first().map(String::as_str), Some("service"));
        assert!(args.iter().all(|a| !a.contains('"')));
    }

    #[test]
    fn image_path_quotes_program_and_args_with_spaces() {
        let cmd = ServiceCommand::new(
            r"C:\Program Files\MobiHop\mobihop.exe",
            vec![
                "up".into(),
                "--config".into(),
                r"C:\ProgramData\MobiHop\node.toml".into(),
            ],
        );
        let p = cmd.image_path();
        assert!(p.starts_with('"'), "程序路径应加引号：{p}");
        assert!(p.contains(r#""C:\Program Files\MobiHop\mobihop.exe""#));
        assert!(p.contains(r#""C:\ProgramData\MobiHop\node.toml""#));
    }

    #[test]
    fn exec_start_has_no_leading_quote_on_program() {
        let cmd = ServiceCommand::new("/usr/bin/mobihop", vec!["up".into()]);
        assert_eq!(cmd.exec_start(), "/usr/bin/mobihop up");
    }

    #[test]
    fn systemd_unit_contains_required_sections() {
        let cmd = ServiceCommand::new("/usr/bin/mobihop", vec!["up".into()])
            .with_working_dir("/var/lib/mobihop");
        let unit = systemd_unit(&cmd, "/etc/mobihop/node.toml", "/var/lib/mobihop");
        for section in ["[Unit]", "[Service]", "[Install]"] {
            assert!(unit.contains(section), "缺少 {section}");
        }
        assert!(unit.contains("ExecStart=/usr/bin/mobihop up"));
        // 崩溃/被杀都要拉起（P5.3：不能因为正常退出就不重启）。
        assert!(unit.contains("Restart=always"));
        assert!(
            unit.contains(
                "ReadWritePaths=/etc/mobihop/node.toml /var/lib/mobihop /var/log/mobihop"
            ),
            "数据/日志目录必须可写：{unit}"
        );
        assert!(unit.contains("ProtectHome=false"));
        assert!(unit.contains("StandardOutput=append:/var/log/mobihop/node.log"));
        assert!(unit.contains("StandardError=append:/var/log/mobihop/node.err.log"));
    }

    #[test]
    fn launchd_plist_has_label_arguments_keepalive_and_logs() {
        let cmd = ServiceCommand::new(
            "/Applications/MobiHop.app/Contents/MacOS/mobihop",
            vec![
                "up".into(),
                "--config".into(),
                "/Library/Application Support/MobiHop/node.toml".into(),
            ],
        );
        let plist = launchd_plist(
            &cmd,
            "/Library/Application Support/MobiHop/data",
            "/Library/Logs/MobiHop",
        );
        assert!(plist.contains(&format!(
            "<key>Label</key>\n    <string>{}</string>",
            mhop_rpc::paths::MACOS_LAUNCHD_LABEL
        )));
        assert!(plist.contains("<string>/Applications/MobiHop.app/Contents/MacOS/mobihop</string>"));
        assert!(plist.contains("<string>--config</string>"));
        assert!(plist.contains("<string>/Library/Application Support/MobiHop/node.toml</string>"));
        assert!(plist.contains("<key>RunAtLoad</key>\n    <true/>"));
        assert!(plist.contains("<key>KeepAlive</key>\n    <true/>"));
        assert!(plist.contains("<key>MHOP_SERVICE_MODE</key>\n        <string>1</string>"));
        assert!(
            plist.contains("<key>MOBIHOP_RPC_ACCESS_GROUP</key>\n        <string>admin</string>")
        );
        assert!(plist.contains("<string>/Library/Logs/MobiHop/node.log</string>"));
        assert!(plist.contains("<string>/Library/Logs/MobiHop/node.err.log</string>"));
        assert!(plist.contains("<string>/Library/Application Support/MobiHop/data</string>"));
    }

    #[test]
    fn launchd_plist_escapes_xml_special_characters() {
        let cmd = ServiceCommand::new("/tmp/a&b/<x>/mobihop", vec!["up".into()]);
        let plist = launchd_plist(&cmd, "/tmp/data", "/tmp/logs");
        assert!(plist.contains("<string>/tmp/a&amp;b/&lt;x&gt;/mobihop</string>"));
        assert!(!plist.contains("/tmp/a&b"));
    }

    #[test]
    fn launchctl_print_state_parsing() {
        let running =
            "system/dev.mobihop.node = {\n\tactive count = 5\n\tstate = running\n\tpid = 4242\n}";
        assert_eq!(parse_launchctl_state(running), Some(true));
        let waiting = "system/dev.mobihop.node = {\n\tstate = waiting\n}";
        assert_eq!(parse_launchctl_state(waiting), Some(false));
        assert_eq!(
            parse_launchctl_state(
                "Could not find service \"dev.mobihop.node\" in domain for system"
            ),
            None
        );
        assert_eq!(parse_launchctl_state("  "), None);
    }

    #[test]
    fn windows_spec_uses_service_name() {
        let cmd = ServiceCommand::new("C:/mobihop.exe", vec!["up".into()]);
        let spec = WindowsServiceSpec::from_command(&cmd);
        assert_eq!(spec.name, "MobiHop");
        assert!(spec.image_path.contains("mobihop.exe"));
        assert!(spec.restart);
    }
}
