//! MobiHop 命令行入口（M3 基础 + M5 子网代理观测）：
//! keygen / up / down / status / peers / routes。
//!
//! `up` 前台运行守护进程核心（需管理员/root 创建 TUN）；其余命令经本地 RPC
//! （Windows 命名管道 / Unix socket）与运行中的节点通信，端点由数据目录派生。

use std::path::{Path, PathBuf};
use std::sync::Arc;

/// 服务日志的写入目标（多线程共享一个 `File`；tracing 的 `MakeWriter` 要 `Clone`）。
#[derive(Clone)]
struct SharedFile(Arc<std::sync::Mutex<std::fs::File>>);

impl std::io::Write for SharedFile {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let mut f = self
            .0
            .lock()
            .map_err(|_| std::io::Error::other("service.log 互斥锁中毒"))?;
        f.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        let mut f = self
            .0
            .lock()
            .map_err(|_| std::io::Error::other("service.log 互斥锁中毒"))?;
        f.flush()
    }
}

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use mobihop_node::config::{self, hex_encode, Config};
use mobihop_node::rpc::{self, RpcRequest, RpcResponse};
use mobihop_node::{keystore, node};

mod diag;
mod intent_cmd;
mod join;
mod plugin_cmd;
mod plugin_market;
mod relay_deploy;
mod update_cmd;

#[derive(Parser)]
#[command(name = "mobihop", version, about = "MobiHop · 莫比乌斯跳板 mesh 组网")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum DiagAction {
    /// 采集配置/日志/事件/体检报告 + RPC 快照，写出 mobihop-diag-*.tar
    Export {
        /// 输出文件（默认当前目录 `mobihop-diag-<node>-<ts>.tar`）
        #[arg(long)]
        out: Option<PathBuf>,
        /// 数据目录（默认 ~/.mobihop，须与节点一致）
        #[arg(long)]
        data_dir: Option<PathBuf>,
        /// 节点配置（默认 ./mobihop.toml；亦用于定位同目录的 service.log）
        #[arg(long, short)]
        config: Option<PathBuf>,
        /// service.log 尾部行数
        #[arg(long, default_value_t = 400)]
        log_lines: usize,
        /// 事件日志最多行数
        #[arg(long, default_value_t = 4000)]
        event_lines: usize,
    },
}

/// R8：`mobihop relay-deploy` 的子动作。
#[derive(Subcommand)]
enum RelayDeployAction {
    /// 一键部署 Cloudflare 盲中继（Worker + Durable Objects + D1 + 自定义域）
    Cloudflare {
        /// Cloudflare API Token（`cfat_` 前缀）；也可用环境变量 MH_CLOUDFLARE_TOKEN
        #[arg(long)]
        api_token: Option<String>,
        /// Cloudflare 账号 ID（32 位 hex）；也可用环境变量 MH_CLOUDFLARE_ACCOUNT_ID
        #[arg(long)]
        account_id: Option<String>,
        /// 自定义域名（必须是账号下某个 active zone 的子域）
        #[arg(long)]
        domain: String,
        /// Worker 名称（缺省 mobihop-edge-relay）
        #[arg(long)]
        worker_name: Option<String>,
        /// D1 数据库名（缺省 <worker>-monitor）
        #[arg(long)]
        d1_name: Option<String>,
        /// 纯信令模式：仅转发信令帧（Gossip / Ping / HolePunch / Handshake /
        /// DeviceCredential / Revocation），Data / AgentRpcStream / RelayMgmt 丢弃；
        /// 保留 D1 云监测台与面板
        #[arg(long)]
        signaling_only: bool,
        /// 显式确认（会创建云资源；缺省拒绝执行）
        #[arg(long)]
        yes: bool,
        /// 数据目录（默认 ~/.mobihop，须与节点一致）
        #[arg(long)]
        data_dir: Option<PathBuf>,
        /// 输出 JSON
        #[arg(long)]
        json: bool,
    },
    /// 生成云服务器自建中继的一键安装命令（不代跑：节点不接触你的服务器凭据）
    SelfHosted {
        /// 服务器公网地址（IP 或 域名，可带端口）
        #[arg(long)]
        public_addr: String,
        /// 中继监听端口（缺省 52018，MobiHop 专用端口）
        #[arg(long, default_value_t = 52018)]
        port: u16,
        /// 使用零知识盲中继模式（默认开；`--blind false` 关闭，则使用准入令牌）
        #[arg(
            long,
            default_value_t = true,
            num_args = 0..=1,
            default_missing_value = "true",
            value_name = "BLIND"
        )]
        blind: bool,
        /// 数据目录（默认 ~/.mobihop，须与节点一致）
        #[arg(long)]
        data_dir: Option<PathBuf>,
        /// 输出 JSON
        #[arg(long)]
        json: bool,
    },
    /// 把 Cloudflare Worker 回滚到历史版本（Versions API；不需要旧代码）
    Rollback {
        /// Cloudflare API Token（cfat_ 前缀；也可用环境变量 MH_CLOUDFLARE_TOKEN）
        #[arg(long)]
        api_token: Option<String>,
        /// Cloudflare 账号 ID（32 位 hex；也可用环境变量 MH_CLOUDFLARE_ACCOUNT_ID）
        #[arg(long)]
        account_id: Option<String>,
        /// Worker 名称；缺省 mobihop-edge-relay
        #[arg(long)]
        worker_name: Option<String>,
        /// 要回滚到的版本号；缺省回滚到「上一个」版本
        #[arg(long)]
        version_number: Option<u64>,
        /// 显式确认（会改变线上生效版本，等价于 API 的 confirm=true）
        #[arg(long)]
        yes: bool,
        /// 数据目录（默认 ~/.mobihop，存放控制面 Token）
        #[arg(long)]
        data_dir: Option<PathBuf>,
        /// 输出 JSON
        #[arg(long)]
        json: bool,
    },
    /// 列出账号下已有的中继实例（让重复实例可见）
    Instances {
        /// Cloudflare API Token（cfat_ 前缀；也可用环境变量 MH_CLOUDFLARE_TOKEN）
        #[arg(long)]
        api_token: Option<String>,
        /// Cloudflare 账号 ID（32 位 hex；也可用环境变量 MH_CLOUDFLARE_ACCOUNT_ID）
        #[arg(long)]
        account_id: Option<String>,
        /// 数据目录（默认 ~/.mobihop，存放控制面 Token）
        #[arg(long)]
        data_dir: Option<PathBuf>,
        /// 输出 JSON
        #[arg(long)]
        json: bool,
    },
    /// 把到达点写进本机配置（部署 → 回填一次做完）
    Apply {
        /// 到达点类型：cloudflareEdgeRoom 或 selfHosted
        #[arg(long)]
        kind: String,
        /// 到达点地址：域名（CF）或 IP:端口（自建）
        #[arg(long)]
        addr: String,
        /// 中继 NodeId；盲中继可留空
        #[arg(long)]
        node_id: Option<String>,
        /// 是否盲中继（省略时由控制面按到达点类型取默认值；也可写 `--blind true|false`）
        #[arg(long, num_args = 0..=1, default_missing_value = "true", value_name = "BLIND")]
        blind: Option<bool>,
        /// 显式确认（会改写本机配置，等价于 API 的 confirm=true）
        #[arg(long)]
        yes: bool,
        /// 数据目录（默认 ~/.mobihop，存放控制面 Token）
        #[arg(long)]
        data_dir: Option<PathBuf>,
        /// 输出 JSON
        #[arg(long)]
        json: bool,
    },
    /// 把部署输出回填成到达点（纯本地离线解析 `MOBIHOP_RELAY_*` / JSON 行 / `[[relays]]` 片段，无需节点运行）
    Parse {
        /// 部署输出（缺省从 stdin 读）
        #[arg(long)]
        output: Option<String>,
        /// 数据目录（保留兼容参数；纯本地解析不读取它，也不需要控制 Token）
        #[arg(long)]
        data_dir: Option<PathBuf>,
        /// 输出 JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum Command {
    /// 声明式意图：预览将改哪些字段（只读，不改动磁盘）
    Plan {
        /// 节点配置文件路径（读取当前状态并计算差异）
        #[arg(long, short, default_value = "mobihop.toml")]
        config: PathBuf,
        /// 意图文件（缺省 ./mobihop.intent.toml；`-` 表示 stdin）
        #[arg(long)]
        file: Option<PathBuf>,
        /// 输出 JSON（便于脚本/GitOps 流水线）
        #[arg(long)]
        json: bool,
    },
    /// 声明式意图：把意图写入配置（保留上一版回滚快照，需 --yes）
    Apply {
        /// 节点配置文件路径
        #[arg(long, short, default_value = "mobihop.toml")]
        config: PathBuf,
        /// 意图文件（缺省 ./mobihop.intent.toml；`-` 表示 stdin）
        #[arg(long)]
        file: Option<PathBuf>,
        /// 显式确认写入（缺省只打印计划并拒绝写入）
        #[arg(long)]
        yes: bool,
        /// 期望的当前 revision（缺省用本次 plan 读到的值；不一致即拒绝）
        #[arg(long)]
        expect_revision: Option<String>,
        /// 输出 JSON
        #[arg(long)]
        json: bool,
    },
    /// 导出本地诊断包（Phase B：脱敏后打包成一个 tar，便于附在问题反馈里）
    Diag {
        #[command(subcommand)]
        action: DiagAction,
    },
    /// 导出 Agent 审计日志并用节点身份签名（P5.2：旁路清单可独立验签）
    AuditExport {
        /// 数据目录（默认 ~/.mobihop，须与节点一致）
        #[arg(long)]
        data_dir: Option<PathBuf>,
        /// 导出目标文件（清单写在其旁：`<out>.manifest.json`）
        #[arg(long)]
        out: PathBuf,
    },
    /// 生成/加载身份与隧道密钥，打印 NodeId 与公钥（用于填写 seed）
    Keygen {
        /// 数据目录（默认 ~/.mobihop）
        #[arg(long)]
        data_dir: Option<PathBuf>,
    },
    /// 前台启动节点（需管理员/root 创建 TUN 适配器）
    Up {
        /// TOML 配置文件路径
        #[arg(long, short, default_value = "mobihop.toml")]
        config: PathBuf,
    },
    /// 同一进程运行多个独立网络实例（D8-P1 清单/状态；需管理员/root）
    Multi {
        /// 每个实例一份 TOML（至少两个；各自独立 data_dir / interface / listen / 虚拟网段）
        #[arg(long, short = 'c', value_name = "CONFIG", num_args = 1.., conflicts_with = "manifest")]
        config: Vec<PathBuf>,
        /// 多网络实例清单（推荐；与 --config 二选一）
        #[arg(long, value_name = "MANIFEST", conflicts_with = "config")]
        manifest: Option<PathBuf>,
        /// 读取清单对应的状态文件（只读，不启动实例）
        #[arg(long, requires = "manifest")]
        status: bool,
        /// 状态以 JSON 输出（需与 --status 同用）
        #[arg(long, requires = "status")]
        json: bool,
    },
    /// 请求运行中的节点停机
    Down {
        /// 数据目录（默认 ~/.mobihop，须与节点一致）
        #[arg(long)]
        data_dir: Option<PathBuf>,
    },
    /// 查询节点状态
    Status {
        /// 数据目录（默认 ~/.mobihop，须与节点一致）
        #[arg(long)]
        data_dir: Option<PathBuf>,
        /// 以 JSON 格式输出（便于脚本/CI 消费）
        #[arg(long)]
        json: bool,
    },
    /// 列出已知对端与转发/会话观测
    Peers {
        /// 数据目录（默认 ~/.mobihop，须与节点一致）
        #[arg(long)]
        data_dir: Option<PathBuf>,
        /// 以 JSON 格式输出（便于脚本/CI 消费）
        #[arg(long)]
        json: bool,
    },
    /// 列出虚拟 IP / 子网转发表（M5 子网代理）
    Routes {
        /// 数据目录（默认 ~/.mobihop，须与节点一致）
        #[arg(long)]
        data_dir: Option<PathBuf>,
        /// 以 JSON 格式输出（便于脚本/CI 消费）
        #[arg(long)]
        json: bool,
    },
    /// 列出 Path Manager 切换原因日志（M6）
    Paths {
        /// 数据目录（默认 ~/.mobihop，须与节点一致）
        #[arg(long)]
        data_dir: Option<PathBuf>,
        /// 以 JSON 格式输出（便于脚本/CI 消费）
        #[arg(long)]
        json: bool,
    },
    /// R8：部署中继（Cloudflare 盲中继 / 云服务器自建），产出可直接回填的到达点
    #[command(name = "relay-deploy")]
    RelayDeploy {
        #[command(subcommand)]
        action: RelayDeployAction,
    },
    /// 内部：延迟重启当前节点（由控制台调用，勿手动执行）
    #[command(hide = true)]
    Relaunch {
        #[arg(long, short)]
        config: PathBuf,
        #[arg(long, default_value_t = 1200)]
        delay_ms: u64,
        /// 当前进程由系统服务托管时，交给 SCM / systemd 重启
        #[arg(long)]
        service: bool,
        /// 旧节点 PID；0 表示不等待（仅用于手工诊断）
        #[arg(long, default_value_t = 0)]
        parent_pid: u32,
    },
    /// 内部：延迟执行系统服务动作（由控制台调用，勿手动执行）
    #[command(name = "service-helper", hide = true)]
    ServiceHelper {
        #[arg(long)]
        action: String,
        #[arg(long, default_value_t = 1200)]
        delay_ms: u64,
    },
    /// 内部：在 GUI 用户会话里托管一个原生插件 Companion（macOS 远程桌面采集需要
    /// Aqua 会话与绑定到 MobiHop.app 的 TCC 身份，父进程保持 mobihop 以便归属正确）
    #[command(name = "__spawn-companion", hide = true)]
    SpawnCompanion {
        /// Companion 可执行文件路径
        program: PathBuf,
    },
    /// 安装期配置迁移：补齐本地控制 API 与空 data_dir（幂等，保留用户配置与注释）
    #[command(name = "config-ensure")]
    ConfigEnsure {
        /// 配置文件路径（安装程序传 %ProgramData%\MobiHop\node.toml）
        #[arg(long)]
        config: PathBuf,
        /// 空 data_dir 要替换成的目标目录；缺省按配置文件位置推导 `<config 目录>\data`
        #[arg(long)]
        data_dir: Option<PathBuf>,
    },
    /// Windows 便携版：显式联网下载并校验 wintun.dll（安装版已随包提供）
    #[cfg(target_os = "windows")]
    #[command(name = "fetch-wintun")]
    FetchWintun {
        /// 便携版目录（DLL 写为 `<dir>\wintun.dll`）
        #[arg(long)]
        dir: PathBuf,
    },
    /// 升级：生成/校验签名清单，应用升级并在健康检查失败时自动回滚（Phase E）
    Update {
        /// 子动作
        #[command(subcommand)]
        action: update_cmd::UpdateAction,
    },
    /// 服务化：安装/卸载系统服务（M8）
    Service {
        /// 子动作
        #[arg(value_enum)]
        action: ServiceAction,
        /// 节点配置文件路径（服务的启动命令）
        #[arg(long, short, default_value = "mobihop.toml")]
        config: PathBuf,
        /// 预览将要写入的内容（不落盘）
        #[arg(long)]
        dry_run: bool,
        /// Linux 服务管理器：auto（有 systemd 用 systemd，否则 rc.d）/ systemd / rc（DSM）
        #[arg(long, value_enum, default_value = "auto")]
        init: InitSystem,
    },
    /// 从现有配置生成一键入网邀请链接（P3.1；URI 含 PSK，等价入网凭据）
    Invite {
        /// 已跑通的节点配置文件（提供 network_name / psk / 引导节点）
        #[arg(long)]
        config: PathBuf,
        /// 追加盲中继 <ADDR>=<NODE_ID>（可重复；零知识公共中继，无需令牌）
        #[arg(long = "blind-relay")]
        blind_relay: Vec<String>,
        /// 追加 seed <ADDR>=<NODE_ID>=<IDENTITY_PUBKEY_HEX>（可重复）
        #[arg(long = "seed")]
        seed: Vec<String>,
        /// 有效期（秒）；0 = 永久（默认）
        #[arg(long, default_value_t = 0)]
        ttl_seconds: u64,
        /// 给新节点建议的虚拟 IPv4（CIDR，如 10.91.0.3/24）
        #[arg(long)]
        virtual_ipv4: Option<String>,
        /// 可选网络别名（写入载荷 alias）
        #[arg(long)]
        alias: Option<String>,
        /// 只打印脱敏预览，不输出完整 URI
        #[arg(long)]
        dry_run: bool,
    },
    /// 用邀请链接一条命令生成可运行配置（P3.1）
    Join {
        /// `mobihop://join/v1/<...>` 邀请链接
        uri: String,
        /// 数据目录（默认 ~/.mobihop；身份在此复用/生成）
        #[arg(long)]
        data_dir: Option<PathBuf>,
        /// 输出 TOML（默认 <data-dir>/mobihop.toml）
        #[arg(long)]
        config: Option<PathBuf>,
        /// 覆盖建议虚拟 IPv4（CIDR）
        #[arg(long)]
        virtual_ipv4: Option<String>,
        /// 本机友好别名（写入 TOML 注释，不参与协议）
        #[arg(long)]
        node_alias: Option<String>,
        /// 覆盖监听地址（默认 0.0.0.0:0）
        #[arg(long)]
        listen: Option<String>,
        /// 只打印脱敏后的 TOML 预览，不写盘、不生成身份
        #[arg(long)]
        dry_run: bool,
        /// 允许覆盖已存在的配置文件（默认拒绝）
        #[arg(long)]
        force: bool,
    },
    /// 插件平台：Manifest 校验、包完整性、本地安装/升级、权限启停与审计（MEP）
    Plugin {
        /// 数据目录（默认 ~/.mobihop，须与节点一致）
        #[arg(long, global = true)]
        data_dir: Option<PathBuf>,
        /// 子动作
        #[command(subcommand)]
        action: plugin_cmd::PluginAction,
    },
    /// MCP 桥接器：把本网格内各设备的工具聚合给本地 AI 客户端（H1）
    #[cfg(feature = "agent")]
    McpBridge {
        /// 传输模式
        #[arg(value_enum, default_value = "stdio")]
        transport: McpTransport,
        /// 本节点别名（决定远端工具的命名空间前缀）
        #[arg(long, default_value = "local")]
        node_alias: String,
        /// 数据目录（审计日志与节点目录来源）
        #[arg(long)]
        data_dir: Option<PathBuf>,
        /// 允许访问的目录（可重复；缺省则**拒绝一切文件访问**；带 --config 同进程模式时以节点沙箱策略为准）
        #[arg(long = "allow-dir")]
        allow_dir: Vec<PathBuf>,
        /// 节点配置文件；本机控制面在线时附着转发，离线时同进程启动节点与桥接
        #[arg(long, short)]
        config: Option<PathBuf>,
        /// HTTP 模式监听地址（仅 `transport=http` 时生效）
        #[arg(long, default_value = "127.0.0.1:8765")]
        listen: String,
    },
}

/// MCP 桥接器的传输模式。
#[cfg(feature = "agent")]
#[derive(Clone, Copy, Debug, clap::ValueEnum)]
enum McpTransport {
    /// 标准输入输出（Claude Code / Cursor / Cline 等客户端的标准接入方式）
    Stdio,
    /// 本地 Streamable HTTP（SSE）
    Http,
}

/// 服务化管理子动作。
#[derive(Clone, Copy, Debug, clap::ValueEnum)]
enum ServiceAction {
    /// 安装服务（Windows SCM / systemd）
    Install,
    /// 卸载服务
    Uninstall,
    /// 打印服务状态
    Status,
    /// 启动系统服务
    Start,
    /// 停止系统服务
    Stop,
    /// 重启系统服务
    Restart,
    /// **由 Windows SCM 调用**（勿手动执行）：以服务身份运行节点
    Run,
}

/// Linux 服务管理器选型。
///
/// 群晖 DSM 没有 systemd，开机脚本走 `/usr/local/etc/rc.d`（以 start/stop/restart/status 调用），
/// 因此安装服务必须能显式选择形态；`auto` 用 `/run/systemd/system` 是否存在来判断。
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
enum InitSystem {
    /// 自动探测：有 systemd 用 systemd，否则用 rc.d
    Auto,
    /// systemd unit（`/etc/systemd/system/mobihop.service`）
    Systemd,
    /// rc.d 脚本（`/usr/local/etc/rc.d/mobihop.sh`，群晖 DSM 等）
    Rc,
}

fn command_uses_json(cmd: &Command) -> bool {
    match cmd {
        Command::Plan { json, .. }
        | Command::Apply { json, .. }
        | Command::Multi { json, .. }
        | Command::Status { json, .. }
        | Command::Peers { json, .. }
        | Command::Routes { json, .. }
        | Command::Paths { json, .. } => *json,
        Command::RelayDeploy { action } => matches!(
            action,
            RelayDeployAction::Cloudflare { json: true, .. }
                | RelayDeployAction::SelfHosted { json: true, .. }
                | RelayDeployAction::Rollback { json: true, .. }
                | RelayDeployAction::Instances { json: true, .. }
                | RelayDeployAction::Apply { json: true, .. }
                | RelayDeployAction::Parse { json: true, .. }
        ),
        Command::Update { action } => matches!(
            action,
            update_cmd::UpdateAction::Manifest { json: true, .. }
                | update_cmd::UpdateAction::Verify { json: true, .. }
                | update_cmd::UpdateAction::Apply { json: true, .. }
        ),
        Command::Plugin { action, .. } => plugin_cmd::action_uses_json(action),
        _ => false,
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    // clap 的 debug 构建在 Windows 默认 1 MiB 主线程栈上会溢出（Phase D 扩展
    // 子命令后触发）。放到 tokio blocking 线程（2 MiB 栈）解析；--help 仍由
    // clap 直接 exit，行为不变。
    let cli = tokio::task::spawn_blocking(Cli::parse)
        .await
        .context("命令行解析线程异常退出")?;
    // ⚠️ **stdout 归属**：MCP 的 stdio 传输用 stdout 承载 JSON-RPC ⇒
    // **同一进程的 stdout 只能给 MCP 用**。若日志也写 stdout，会把协议流打乱
    // （客户端解析失败）。故 MCP 模式强制日志走 **stderr**。
    #[cfg(feature = "agent")]
    let is_mcp = matches!(cli.command, Command::McpBridge { .. });
    #[cfg(not(feature = "agent"))]
    let is_mcp = false;
    let is_json = command_uses_json(&cli.command);
    // 服务上下文**没有控制台**：stdout 写下去就是空气。Windows 服务（由 SCM 启动）
    // 把日志落到配置文件旁的 `service.log`，否则“服务自己退了”根本无从查起。
    let service_log = match &cli.command {
        Command::Service {
            action: ServiceAction::Run,
            config,
            ..
        } => {
            let dir = config.parent().unwrap_or_else(|| Path::new("."));
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(dir.join("service.log"))
                .ok()
                .map(|f| SharedFile(Arc::new(std::sync::Mutex::new(f))))
        }
        _ => None,
    };
    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::util::SubscriberInitExt;

    let raw_filter = std::env::var("RUST_LOG").unwrap_or_else(|_| "info".to_string());
    let (initial_level, initial_filter) = match tracing_subscriber::EnvFilter::try_new(&raw_filter)
    {
        Ok(filter) => (raw_filter, filter),
        Err(_) => (
            "info".to_string(),
            tracing_subscriber::EnvFilter::new("info"),
        ),
    };
    let (filter_layer, reload_handle) = tracing_subscriber::reload::Layer::new(initial_filter);
    let _ = mhop_rpc::logs::install_level_control(std::sync::Arc::new(
        mhop_rpc::logs::EnvFilterControl::new(reload_handle, initial_level),
    ));
    let registry = tracing_subscriber::registry().with(filter_layer);
    if is_mcp || is_json {
        // MCP / JSON 模式：日志 → stderr（stdout 留给协议或结构化输出）。
        registry
            .with(
                tracing_subscriber::fmt::layer()
                    .with_ansi(false)
                    .with_writer(std::io::stderr),
            )
            .init();
    } else if let Some(file) = service_log {
        // 文件不是终端：色彩序列只会在 WebUI <pre> / 记事本里渲染成方块乱码。
        registry
            .with(
                tracing_subscriber::fmt::layer()
                    .with_ansi(false)
                    .with_writer(move || file.clone()),
            )
            .init();
    } else {
        registry.with(tracing_subscriber::fmt::layer()).init();
    }

    match cli.command {
        Command::Plan { config, file, json } => intent_cmd::run_plan(config, file, json),
        Command::Apply {
            config,
            file,
            yes,
            expect_revision,
            json,
        } => intent_cmd::run_apply(config, file, yes, expect_revision, json),
        Command::Update { action } => update_cmd::run(action),
        Command::Diag { action } => match action {
            DiagAction::Export {
                out,
                data_dir,
                config,
                log_lines,
                event_lines,
            } => {
                let path = diag::export(diag::ExportArgs {
                    data_dir: resolve_data_dir(data_dir),
                    config,
                    out,
                    log_lines,
                    event_lines,
                })
                .await?;
                let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
                println!("已导出诊断包：{}", path.display());
                println!("包大小：{} 字节（已脱敏：PSK/Token/邀请 URI/私钥）", size);
                println!("提示：包内含配置与日志，发送前请自行确认无其他敏感信息。");
                Ok(())
            }
        },
        #[cfg(feature = "agent")]
        Command::AuditExport { data_dir, out } => {
            let data_dir = resolve_data_dir(data_dir);
            let (identity, _) = keystore::load_or_generate(&data_dir)?;
            let audit = data_dir.join("agent-audit.jsonl");
            let manifest = mobihop_node::audit_export::export_signed(&audit, &out, &identity)?;
            println!("已签名导出：{}", out.display());
            println!("验签清单：{}", manifest.display());
            Ok(())
        }
        #[cfg(not(feature = "agent"))]
        Command::AuditExport { .. } => anyhow::bail!("此构建未启用 agent feature，无法导出审计"),
        Command::Keygen { data_dir } => keygen(&resolve_data_dir(data_dir)),
        Command::Up { config } => {
            let config_path = config;
            let config = Config::load(&config_path)?;
            match node::run_with_config_path(config, config_path).await {
                Ok(()) => {
                    // 前台节点停机后，NotifyAddrChange 等 blocking 线程可能仍挂在
                    // 运行时里；默认析构会无限期等待，表现为 `mobihop down` 已返回、
                    // 进程却赖着不走。节点清理已完成，直接退出进程。
                    std::process::exit(0);
                }
                Err(error) => {
                    eprintln!("Error: {error:?}");
                    std::process::exit(1);
                }
            }
        }
        Command::Multi {
            config,
            manifest,
            status,
            json,
        } => {
            if status {
                let manifest = manifest.context("--status 需要 --manifest")?;
                let status = mobihop_node::read_status(&manifest)?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&status)?);
                } else {
                    print_multi_status(&status);
                }
                return Ok(());
            }
            if let Some(manifest) = manifest {
                if !config.is_empty() {
                    bail!("--manifest 与 --config 只能二选一");
                }
                return mobihop_node::run_manifest(&manifest).await;
            }
            if config.len() < 2 {
                bail!("mhop multi 需要 --manifest 或至少两个 --config（一份配置一个独立网络）");
            }
            let mut configs = Vec::with_capacity(config.len());
            for path in config {
                let loaded = Config::load(&path)
                    .with_context(|| format!("加载多实例配置失败: {}", path.display()))?;
                configs.push(loaded);
            }
            node::run_multi(configs).await
        }
        Command::Down { data_dir } => {
            match call(&resolve_data_dir(data_dir), RpcRequest::Down).await? {
                RpcResponse::Down => {
                    println!("已请求节点停机");
                    Ok(())
                }
                other => unexpected(other),
            }
        }
        Command::Status { data_dir, json } => {
            match call(&resolve_data_dir(data_dir), RpcRequest::Status).await? {
                RpcResponse::Status(s) => {
                    if json {
                        println!("{}", serde_json::to_string_pretty(s.as_ref())?);
                    } else {
                        print_status(s.as_ref());
                    }
                    Ok(())
                }
                other => unexpected(other),
            }
        }
        Command::Peers { data_dir, json } => {
            match call(&resolve_data_dir(data_dir), RpcRequest::Peers).await? {
                RpcResponse::Peers(peers) => {
                    if json {
                        println!("{}", serde_json::to_string_pretty(&peers)?);
                    } else {
                        print_peers(&peers);
                    }
                    Ok(())
                }
                other => unexpected(other),
            }
        }
        Command::Routes { data_dir, json } => {
            match call(&resolve_data_dir(data_dir), RpcRequest::Routes).await? {
                RpcResponse::Routes(routes) => {
                    if json {
                        println!("{}", serde_json::to_string_pretty(&routes)?);
                    } else {
                        print_routes(&routes);
                    }
                    Ok(())
                }
                other => unexpected(other),
            }
        }
        Command::Paths { data_dir, json } => {
            match call(&resolve_data_dir(data_dir), RpcRequest::Paths).await? {
                RpcResponse::Paths(records) => {
                    if json {
                        println!("{}", serde_json::to_string_pretty(&records)?);
                    } else {
                        print_paths(&records);
                    }
                    Ok(())
                }
                other => unexpected(other),
            }
        }
        Command::RelayDeploy { action } => {
            // R8：中继部署走节点本地控制 API（`local_api_listen`），
            // 那里才有 Cloudflare 部署后端；CLI 只是它的一个客户端。
            relay_deploy::run(action).await
        }
        Command::Relaunch {
            config,
            delay_ms,
            service,
            parent_pid,
        } => {
            mobihop_node::system_control::run_relaunch(config, delay_ms, service, parent_pid).await
        }
        Command::ServiceHelper { action, delay_ms } => {
            mobihop_node::system_control::run_service_helper(action, delay_ms).await
        }
        Command::SpawnCompanion { program } => {
            // 继承 stdin/stdout/stderr，把 Companion 的 JSON-RPC 直接透传给宿主。
            // 本进程不退出，保持为 Companion 的父进程，使 macOS TCC 归因到
            // MobiHop.app，并让它留在当前用户 GUI 会话中。
            let status = std::process::Command::new(&program)
                .stdin(std::process::Stdio::inherit())
                .stdout(std::process::Stdio::inherit())
                .stderr(std::process::Stdio::inherit())
                .status()
                .with_context(|| format!("启动原生插件进程失败: {}", program.display()))?;
            if !status.success() {
                std::process::exit(status.code().unwrap_or(1));
            }
            Ok(())
        }
        #[cfg(target_os = "windows")]
        Command::FetchWintun { dir } => {
            let path = mobihop_dataplane::wintun::fetch(&dir)?;
            println!("wintun.dll 已就绪: {}", path.display());
            Ok(())
        }
        Command::ConfigEnsure { config, data_dir } => {
            // 升级安装会保留旧 node.toml：早期版本没有 local_api_listen，服务能起但
            // 19900 从不监听（表现为「connection refused」，与「服务坏了」难以区分）。
            // 这里做幂等行级迁移，保留用户的 psk / network_name 与注释。
            // 数据目录按**配置文件位置**推导（安装布局 <config 目录>\data），而不是
            // 用户主目录 —— 服务以 SYSTEM 运行时主目录毫无意义。
            let dir = data_dir.unwrap_or_else(|| {
                config
                    .parent()
                    .map(|p| p.join("data"))
                    .unwrap_or_else(mobihop_node::config::default_data_dir)
            });
            let report = mobihop_node::config_migrate::ensure_config(
                &config,
                &dir.display().to_string(),
                mobihop_node::config_migrate::LOCAL_API_LOOPBACK,
            )?;
            match report {
                None => println!("Config file missing, skipped: {}", config.display()),
                Some(r) if !r.changed => {
                    println!(
                        "Config already up to date (unchanged): {}",
                        config.display()
                    )
                }
                Some(r) => {
                    if r.added_local_api {
                        println!("Added missing local_api_listen (loopback)");
                    }
                    if let Some(dir) = &r.fixed_data_dir {
                        println!("Fixed empty data_dir -> {dir}");
                    }
                    if r.reset_placeholder {
                        // 旧模板的 CHANGE-ME 不是可用凭据：重置为未入网，由面板引导
                        // 创建/加入网络。PSK 不打印。
                        println!("Cleared placeholder network_name/psk; node is now unconfigured");
                    }
                    if r.migrated_official_edge {
                        println!("Migrated retired official edge entry in [edge] (archived to custom or removed)");
                    }
                    if r.migrated_official_ip_mode {
                        println!("Migrated retired connect_ip_mode=official_auto to auto_dns/custom in [edge]");
                    }
                    println!("Config updated: {}", config.display());
                }
            }
            Ok(())
        }
        Command::Service {
            action,
            config,
            dry_run,
            init,
        } => service_command(action, &config, dry_run, init),
        Command::Invite {
            config,
            blind_relay,
            seed,
            ttl_seconds,
            virtual_ipv4,
            alias,
            dry_run,
        } => join::run_invite(&join::InviteOpts {
            config,
            blind_relays: blind_relay,
            seeds: seed,
            ttl_seconds,
            virtual_ipv4,
            alias,
            dry_run,
        })
        .map(|_| ()),
        Command::Join {
            uri,
            data_dir,
            config,
            virtual_ipv4,
            node_alias,
            listen,
            dry_run,
            force,
        } => {
            let data_dir = resolve_data_dir(data_dir);
            let config = config.unwrap_or_else(|| data_dir.join("mobihop.toml"));
            let report = join::run_join(&join::JoinOpts {
                uri,
                data_dir,
                config,
                virtual_ipv4,
                node_alias,
                listen,
                dry_run,
                force,
            })?;
            join::print_join_summary(&report);
            Ok(())
        }
        Command::Plugin { data_dir, action } => {
            plugin_cmd::run(&resolve_data_dir(data_dir), action).await
        }
        #[cfg(feature = "agent")]
        Command::McpBridge {
            transport,
            node_alias,
            data_dir,
            allow_dir,
            config,
            listen,
        } => {
            mcp_bridge_command(
                transport,
                &node_alias,
                &resolve_data_dir(data_dir),
                &allow_dir,
                config,
                listen,
            )
            .await
        }
    }
}

/// MCP 桥接命令（H1）。
///
/// **安全默认**（ADR-0008 §5 / 可行性分析第六部分）：
/// - **未显式 `--allow-dir` 则拒绝一切文件访问**（`allowed_dirs` 为空 ⇒ `fs_*` 全被拒）；
/// - 命令策略**默认只读** + 高危黑名单（删除 / 提权 / 凭据提取 / 网络与防火墙变更）；
/// - 审计日志写入数据目录。
///
/// **两种模式**：
/// - 带 `--config` 且本机控制面在线 ⇒ stdio 附着转发；离线时同进程启动节点；
/// - 不带 ⇒ 仅桥接（无数据面，远端工具**明确不可用**）。
#[cfg(feature = "agent")]
async fn mcp_bridge_command(
    transport: McpTransport,
    node_alias: &str,
    data_dir: &Path,
    allow_dir: &[PathBuf],
    node_config: Option<PathBuf>,
    listen: String,
) -> Result<()> {
    use mobihop_agent::audit::AuditLog;
    use mobihop_agent::mcp::McpBridge;
    use mobihop_agent::sandbox::{AllowedDir, CommandFilter, DirMode, SandboxPolicy};

    // 目录授权：全部 ReadWrite（用户显式给出）。
    let allowed_dirs: Vec<AllowedDir> = allow_dir
        .iter()
        .map(|p| AllowedDir {
            path: p.clone(),
            mode: DirMode::ReadWrite,
        })
        .collect();
    let policy = SandboxPolicy {
        allowed_dirs,
        command_filter: CommandFilter::default(),
        allow_clipboard: false,
        ..Default::default()
    };

    let audit = Arc::new(AuditLog::new(data_dir.join("agent-audit.jsonl")));

    // **同进程模式**（真机验收路径）：给了 `--config` 就**同时**启动节点，
    // 桥接与数据面共享 `AgentContext` ⇒ 跨机智能体调用天然成立
    // （MCP 客户端以 stdio 子进程方式拉起本命令，数据面不能是另一个进程）。
    if let Some(config_path) = node_config {
        if matches!(transport, McpTransport::Stdio) {
            let config = Config::load(&config_path)?;
            if let Some(listen) = attached_control_url(&config) {
                return run_attached_stdio(&config, &listen).await;
            }
        }
        return mcp_bridge_with_node(config_path, node_alias, policy, transport, listen).await;
    }

    // **仅桥接模式**：没有数据面 ⇒ 远端工具不可用，**明确失败**而非假装成功。
    let transport_impl = Arc::new(LocalOnlyTransport);
    let mut bridge = McpBridge::new(
        local_node_id(data_dir),
        node_alias,
        policy,
        audit,
        transport_impl,
    );
    mobihop_agent::mcp::register_builtin_tools(&mut bridge);
    let bridge = Arc::new(bridge);
    // Phase 5：声明式服务 + External MCP/A2A + Native Companion。
    // Phase B-3：每 10s 与 registry 对账 —— 停用/卸载/升级/撤销后工具与服务立即回收，
    // 新启用的插件自动上线。对账任务持有运行时集合，退出时 `abort` 触发 Drop 停服务。
    let runtimes = mhop_plugin_runtime::PluginRuntimeSet::load(data_dir, &bridge).await?;
    let reconciler = mhop_plugin_runtime::spawn_reconciler(
        runtimes,
        bridge.clone(),
        std::time::Duration::from_secs(10),
    );

    let result = match transport {
        McpTransport::Stdio => mobihop_agent::mcp_stdio::run_stdio(&bridge)
            .map_err(|e| anyhow::anyhow!("MCP stdio 服务失败: {e}")),
        McpTransport::Http => {
            let token = mobihop_agent::load_or_create_http_token(data_dir)?;
            eprintln!(
                "MCP HTTP 使用 Bearer 鉴权，Token 文件：{}",
                mobihop_agent::mcp_http_token_path(data_dir).display()
            );
            mobihop_agent::run_mcp_http(bridge, &listen, &token)
                .await
                .map_err(|e| anyhow::anyhow!("MCP HTTP 服务失败 {listen}: {e}"))
        }
    };
    reconciler.abort();
    result
}

/// 仅接受本机回环控制面，避免把令牌发送到远端监听地址。
#[cfg(feature = "agent")]
fn attached_control_url(config: &Config) -> Option<String> {
    let listen = config.local_api_listen?;
    if !listen.ip().is_loopback() {
        return None;
    }
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::time::Duration;
    let mut stream = TcpStream::connect_timeout(&listen, Duration::from_secs(2)).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
    stream
        .write_all(b"GET /api/v1/health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .ok()?;
    // 状态行可能被 TCP 拆成多包：循环读到换行或 64 字节上限，避免只读到半行误判离线。
    let mut response = Vec::with_capacity(64);
    let mut chunk = [0u8; 64];
    while response.len() < 64 {
        let want = (64 - response.len()).min(chunk.len());
        let count = stream.read(&mut chunk[..want]).ok()?;
        if count == 0 {
            break;
        }
        response.extend_from_slice(&chunk[..count]);
        if response.contains(&b'\n') {
            break;
        }
    }
    let status = String::from_utf8_lossy(&response);
    (status.starts_with("HTTP/1.1 200")
        || status.starts_with("HTTP/1.0 200")
        || status.contains(" 401 "))
    .then(|| format!("http://{listen}/api/v1/agent/mcp"))
}

#[cfg(feature = "agent")]
fn attached_http_client() -> Result<reqwest::Client> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    reqwest::Client::builder()
        .no_proxy()
        .timeout(std::time::Duration::from_secs(120))
        .build()
        .context("创建本机 HTTP 客户端失败")
}

#[cfg(feature = "agent")]
struct AttachedHttpReply {
    status: reqwest::StatusCode,
    is_sse: bool,
    session_invalid_hdr: bool,
    session_id: Option<String>,
    body: String,
}

#[cfg(feature = "agent")]
async fn post_attached_once(
    client: &reqwest::Client,
    endpoint: &str,
    token: &str,
    body: &str,
    sid: Option<&str>,
) -> Result<AttachedHttpReply> {
    let mut request = client
        .post(endpoint)
        .bearer_auth(token)
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .body(body.to_string());
    if let Some(sid) = sid {
        request = request.header("mcp-session-id", sid);
    }
    let response = request
        .send()
        .await
        .context("连接本机智能体 MCP 控制面失败")?;
    let status = response.status();
    let session_invalid_hdr = response.headers().get("x-mcp-session-invalid").is_some();
    let new_sid = response
        .headers()
        .get("mcp-session-id")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|sid| !sid.is_empty())
        .map(str::to_string);
    let is_sse = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.to_ascii_lowercase().contains("text/event-stream"));
    let body = response.text().await.context("读取智能体 MCP 回包失败")?;
    Ok(AttachedHttpReply {
        status,
        is_sse,
        session_invalid_hdr,
        session_id: new_sid,
        body,
    })
}

#[cfg(feature = "agent")]
fn write_attached_rpc_error(
    writer: &mut impl std::io::Write,
    id: Option<&serde_json::Value>,
    message: &str,
) -> Result<()> {
    // 纯通知（无 id）按 JSON-RPC 规范不回错误响应。
    if let Some(id) = id {
        let line = serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32603, "message": message }
        })
        .to_string();
        writeln!(writer, "{line}")?;
        writer.flush()?;
    }
    Ok(())
}

#[cfg(feature = "agent")]
fn emit_attached_body(writer: &mut impl std::io::Write, body: &str, is_sse: bool) -> Result<()> {
    if is_sse || is_sse_response(body) {
        for data in sse_data_lines(body) {
            writeln!(writer, "{data}")?;
        }
    } else if !body.trim().is_empty() {
        writeln!(writer, "{}", body.trim())?;
    }
    writer.flush()?;
    Ok(())
}

/// stdio ↔ 本机控制面逐行转发；stdout 只写 JSON-RPC，诊断走 stderr。
#[cfg(feature = "agent")]
async fn run_attached_stdio(config: &Config, endpoint: &str) -> Result<()> {
    use std::io::BufRead;

    let token_path = mhop_rpc::TokenAuth::path(&config.data_dir);
    let token = std::fs::read_to_string(&token_path)
        .with_context(|| format!("读取本机控制面令牌失败：{}", token_path.display()))?;
    let token = token.trim();
    if token.is_empty() {
        bail!("本机控制面令牌为空");
    }
    let client = attached_http_client()?;
    let stdin = std::io::stdin();
    let mut reader = stdin.lock();
    let stdout = std::io::stdout();
    let mut writer = stdout.lock();
    let mut line = String::new();
    // P0-14②：透传服务端签发的 mcp-session-id（initialize 建立、后续请求复用），
    // 保证 clientInfo.name → caller_agent 在附着节点模式下全程保留，不产生幽灵会话。
    let mut session_id: Option<String> = None;
    // 缓存最近一次 initialize 原文：会话被服务端过期清理后自动重建，不退出桥进程。
    let mut initialize_body: Option<String> = None;
    loop {
        line.clear();
        if reader.read_line(&mut line)? == 0 {
            return Ok(());
        }
        if line.trim().is_empty() {
            continue;
        }
        let parsed: Option<serde_json::Value> = serde_json::from_str(line.trim()).ok();
        let req_id = parsed.as_ref().and_then(|v| v.get("id")).cloned();
        let is_initialize = parsed
            .as_ref()
            .and_then(|v| v.get("method"))
            .and_then(|m| m.as_str())
            == Some("initialize");
        if is_initialize {
            initialize_body = Some(line.clone());
            session_id = None;
        }

        // 链路瞬时失败（连接重置/超时/读取中断）回 JSON-RPC 错误给客户端，保持桥进程存活。
        let mut reply = match post_attached_once(
            &client,
            endpoint,
            token,
            &line,
            session_id.as_deref(),
        )
        .await
        {
            Ok(reply) => reply,
            Err(error) => {
                write_attached_rpc_error(&mut writer, req_id.as_ref(), &error.to_string())?;
                continue;
            }
        };
        if let Some(sid) = reply.session_id.clone() {
            session_id = Some(sid);
        }

        let session_invalid = !is_initialize
            && (reply.status == reqwest::StatusCode::BAD_REQUEST
                || reply.status == reqwest::StatusCode::NOT_FOUND)
            && (reply.session_invalid_hdr || !reply.body.contains("\"jsonrpc\""));
        if session_invalid {
            session_id = None;
            let mut recovered = false;
            if let Some(init_body) = initialize_body.clone() {
                if let Ok(init_reply) =
                    post_attached_once(&client, endpoint, token, &init_body, None).await
                {
                    if init_reply.status.is_success() {
                        // 重发 initialize 的回包体只用于取新会话，不写给 MCP 客户端。
                        session_id = init_reply.session_id;
                        recovered = true;
                    }
                }
            }
            if recovered {
                match post_attached_once(&client, endpoint, token, &line, session_id.as_deref())
                    .await
                {
                    Ok(next) => reply = next,
                    Err(error) => {
                        write_attached_rpc_error(&mut writer, req_id.as_ref(), &error.to_string())?;
                        continue;
                    }
                }
                if let Some(sid) = reply.session_id.clone() {
                    session_id = Some(sid);
                }
                if reply.status.is_success() || reply.body.contains("\"jsonrpc\"") {
                    emit_attached_body(&mut writer, &reply.body, reply.is_sse)?;
                } else {
                    write_attached_rpc_error(
                        &mut writer,
                        req_id.as_ref(),
                        &format!(
                            "本机智能体 MCP 会话重建后请求仍失败（HTTP {}）",
                            reply.status
                        ),
                    )?;
                }
            } else if reply.body.contains("\"jsonrpc\"") {
                emit_attached_body(&mut writer, &reply.body, reply.is_sse)?;
            } else {
                write_attached_rpc_error(
                    &mut writer,
                    req_id.as_ref(),
                    &format!(
                        "本机智能体 MCP 会话已失效且未能自动重建（HTTP {}）",
                        reply.status
                    ),
                )?;
            }
            continue;
        }

        if !reply.status.is_success() {
            // 400 等带 JSON-RPC 体的错误原样透传给 MCP 客户端；非 JSON-RPC 故障也回错误帧而不杀进程。
            if reply.body.contains("\"jsonrpc\"") {
                emit_attached_body(&mut writer, &reply.body, reply.is_sse)?;
            } else {
                let snippet: String = reply.body.chars().take(200).collect();
                write_attached_rpc_error(
                    &mut writer,
                    req_id.as_ref(),
                    &format!("本机智能体 MCP 返回 {}：{}", reply.status, snippet.trim()),
                )?;
            }
            continue;
        }
        emit_attached_body(&mut writer, &reply.body, reply.is_sse)?;
    }
}

#[cfg(feature = "agent")]
fn is_sse_response(body: &str) -> bool {
    // 只看行首的 SSE 字段（`event:` / `data:`）；不能做子串匹配，否则 JSON 文本里
    // 出现 "data:" 字样会被误判成 SSE 并把整条 JSON-RPC 回包吞掉。
    body.lines()
        .any(|line| line.starts_with("event:") || line.starts_with("data:"))
}

#[cfg(feature = "agent")]
fn sse_data_lines(body: &str) -> Vec<&str> {
    body.lines()
        .filter_map(|line| line.strip_prefix("data:"))
        .map(str::trim)
        .collect()
}

#[cfg(all(test, feature = "agent"))]
mod attached_stdio_tests {
    #[test]
    fn attached_http_client_builds_without_tls_provider_panic() {
        super::attached_http_client().expect("附着模式 HTTP 客户端必须可构建");
    }

    #[test]
    fn sse_payload_extraction_ignores_event_names() {
        assert_eq!(
            super::sse_data_lines("event: message\ndata: {\"jsonrpc\":\"2.0\"}\n\n"),
            vec!["{\"jsonrpc\":\"2.0\"}"]
        );
        assert!(!super::is_sse_response("{\"jsonrpc\":\"2.0\"}"));
    }

    #[test]
    fn json_body_containing_data_colon_is_not_treated_as_sse() {
        let body = r#"{"jsonrpc":"2.0","error":{"message":"missing data: foo"}}"#;
        assert!(!super::is_sse_response(body));
        assert!(super::is_sse_response("data: {\"x\":1}\n"));
        assert!(super::is_sse_response("event: message\ndata: {}\n"));
    }

    #[test]
    fn attached_rpc_error_and_body_helpers_keep_bridge_alive() {
        let mut buf = Vec::new();
        let id = serde_json::json!("req-\"7\"");
        super::write_attached_rpc_error(&mut buf, Some(&id), "连接失败\n请重试").unwrap();
        let text = String::from_utf8(buf.clone()).unwrap();
        let line = text.trim();
        let parsed: serde_json::Value = serde_json::from_str(line).unwrap();
        assert_eq!(parsed["id"], id);
        assert_eq!(parsed["error"]["code"], -32603);
        assert_eq!(parsed["error"]["message"], "连接失败\n请重试");

        // 纯通知不回错误帧。
        let mut notif = Vec::new();
        super::write_attached_rpc_error(&mut notif, None, "失败").unwrap();
        assert!(notif.is_empty());

        let mut sse = Vec::new();
        super::emit_attached_body(
            &mut sse,
            "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1}\n\n",
            true,
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(sse).unwrap(),
            "{\"jsonrpc\":\"2.0\",\"id\":1}\n"
        );
    }
}

/// **同进程**运行节点 + MCP 桥接（Harmony H1 真机验收路径）。
///
/// 架构（见 `mobihop-node::agent`）：
/// ```text
///   ┌────────────── 同一进程 ──────────────┐
///   │  数据面（TUN / 会话 / 0x07 收发）       │
///   │  MCP 桥接（stdio）                     │
///   │    ↑ AgentContext.sessions.agent_send() │
///   └────────────────────────────────────────┘
/// ```
/// 数据面**只有一个主人**（本进程）—— 不出现第二个 TUN、不冲突端口。
///
/// `policy` 参数保留是为了**无节点**分支的旧调用口径；同进程模式下桥接器改用
/// `ctx.sandbox`（与入站端点同一份句柄），因此这里不再使用它。
#[cfg(feature = "agent")]
async fn mcp_bridge_with_node(
    config_path: PathBuf,
    node_alias: &str,
    _policy: mobihop_agent::sandbox::SandboxPolicy,
    transport: McpTransport,
    listen: String,
) -> Result<()> {
    use mobihop_agent::mcp::McpBridge;
    use mobihop_node::agent::AgentHandle;

    let mut config = Config::load(&config_path)?;
    let plugin_data_dir = config.data_dir.clone();
    // 配置里未声明 agent_capabilities 时，用命令行别名（默认 local）兜底；已有配置优先。
    if config.agent_capabilities.is_none() {
        config.agent_capabilities = Some(mobihop_proto::AgentCapabilityDescriptor::new(
            node_alias,
            std::env::consts::OS,
        ));
    }
    // 声明本机暴露的内置工具（能力宣告）。
    if let Some(caps) = config.agent_capabilities.as_mut() {
        for (name, desc, perm) in [
            ("fs_read", "读取授权目录内的文件", "read"),
            ("fs_write", "写入授权目录内的文件", "write"),
            ("fs_search", "在授权目录内按文件名检索", "read"),
            ("shell_exec", "在授权目录内执行受限命令", "execute"),
        ] {
            let perm = match perm {
                "read" => mobihop_proto::ToolPermission::Read,
                "write" => mobihop_proto::ToolPermission::Write,
                "execute" => mobihop_proto::ToolPermission::Execute,
                _ => mobihop_proto::ToolPermission::Dangerous,
            };
            // 配置里已声明同名工具时不要重复追加：否则远端描述符会出现
            // `p34-win__fs_read` 两条，联邦列表 / MCP tools/list 都会重复。
            if !caps.exposed_tools.iter().any(|tool| tool.name == name) {
                caps.exposed_tools
                    .push(mobihop_proto::ExposedTool::new(name, desc, perm));
            }
        }
    }

    // 创建 Agent 句柄：
    // - 节点用**请求**通道（执行远端来的 `tools/call` 并回包）；
    // - 桥接用**响应**通道（收取自己发出的请求的答复）。
    let handle = AgentHandle::new();
    let rx = handle
        .take_responses()
        .ok_or_else(|| anyhow::anyhow!("AgentHandle 响应通道不可用"))?;
    let h = handle.clone();
    let node_task =
        tokio::spawn(async move { node::run_with_agent_config_path(config, config_path, h).await });

    // 等节点就绪（拿到 AgentContext）。
    let ctx = tokio::time::timeout(std::time::Duration::from_secs(30), async {
        loop {
            if let Some(ctx) = handle.context().await {
                return ctx;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    })
    .await
    .map_err(|_| anyhow::anyhow!("等待节点就绪超时（30s）"))?;

    // 真实跨网传输（走 `0x07 AgentRpcStream` 帧）。
    let transport_impl = Arc::new(mobihop_agent::transport::DataPlaneTransport::new(
        ctx.sessions.clone(),
        rx,
        ctx.self_id,
    ));
    // 与节点共享同一份审计日志：被调用方端点写日志，控制 API 读日志。
    //
    // 沙箱句柄也共享：控制台保存沙箱策略后，**入站调用与本桥的本地工具调用**
    // 同时按新策略裁决（旧实现本桥用启动时的固定策略，会出现「沙箱页加了目录、
    // 本地 fs_read 仍被拒」的口径不一致）。
    let mut bridge = McpBridge::with_sandbox(
        ctx.self_id.to_string(),
        node_alias,
        ctx.sandbox.clone(),
        ctx.audit.clone(),
        transport_impl,
    );
    mobihop_agent::mcp::register_builtin_tools(&mut bridge);
    // 出站保护与调度策略对齐（读不到策略文件时保留默认保护器）。
    if let Ok(text) = std::fs::read_to_string(
        plugin_data_dir.join(mobihop_node::agent_schedule::SCHEDULE_POLICY_FILE),
    ) {
        if let Ok(policy) = serde_json::from_str::<mhop_rpc::agent::AgentPolicy>(&text) {
            let guard = mobihop_agent::outbound_guard::OutboundGuard::with_limits(
                policy.max_concurrent,
                policy.rate_limit_per_min,
                5,
                std::time::Duration::from_secs(30),
            );
            guard.update_limits(
                policy.max_concurrent,
                policy.rate_limit_per_min,
                policy.daily_budget,
            );
            bridge.set_outbound_guard(guard);
        }
    }
    let bridge = Arc::new(bridge);
    // P6.1：把真实桥接器后置注入节点的控制 API（控制台不再显示空工具列表）。
    handle.set_bridge(bridge.clone());
    // Phase B-3：插件运行时热对账（与节点内的 Wasm 宿主对账各管一类运行时）。
    let runtimes = mhop_plugin_runtime::PluginRuntimeSet::load(&plugin_data_dir, &bridge).await?;
    let reconciler = mhop_plugin_runtime::spawn_reconciler(
        runtimes,
        bridge.clone(),
        std::time::Duration::from_secs(10),
    );

    // 远端节点能力：随拓扑变化刷新（简易轮询，H1 足够）。
    {
        let bg = bridge.clone();
        let router = ctx.router.clone();
        tokio::spawn(async move {
            loop {
                let caps = router.agent_capabilities().await;
                // B-1（D3 渐进）：优先能力宣告里的 node_alias，缺失 / 非法时回退
                // 签名描述符的设备名，避免「设备列表看得到、工具前缀却没有」。
                let descriptors = router.descriptors().await;
                let alias_by_id: std::collections::HashMap<mobihop_proto::NodeId, Option<String>> =
                    descriptors
                        .into_iter()
                        .map(|desc| (desc.node_id, desc.alias))
                        .collect();
                bg.refresh_remote_nodes(|| {
                    caps.into_iter()
                        .filter_map(|(node_id, mut cap)| {
                            let fallback =
                                alias_by_id.get(&node_id).and_then(|alias| alias.clone());
                            let alias = mobihop_agent::registry::resolve_remote_alias(
                                &cap.node_alias,
                                fallback.as_deref(),
                            )?;
                            cap.node_alias = alias.clone();
                            Some((node_id.to_string(), alias, cap))
                        })
                        .collect()
                });
                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            }
        });
        let bridge = bridge.clone();
        let result = match transport {
            McpTransport::Stdio => {
                // D-6：并发处理 + 按请求顺序输出（串行版会让取消通知排在慢调用后面）。
                let result = mobihop_agent::mcp_stdio::run_stdio_concurrent(bridge.clone())
                    .map_err(|e| anyhow::anyhow!("MCP stdio 服务失败: {e}"));
                // 收尾：停节点。
                node_task.abort();
                result
            }
            McpTransport::Http => {
                // HTTP 模式：桥接与节点同进程，HTTP 服务阻塞到 Ctrl-C。
                let token = mobihop_agent::load_or_create_http_token(&plugin_data_dir)?;
                eprintln!(
                    "MCP HTTP 使用 Bearer 鉴权，Token 文件：{}",
                    mobihop_agent::mcp_http_token_path(&plugin_data_dir).display()
                );
                let res = mobihop_agent::run_mcp_http(bridge.clone(), &listen, &token).await;
                node_task.abort();
                res.map_err(|e| anyhow::anyhow!("MCP HTTP 服务失败 {listen}: {e}"))
            }
        };
        reconciler.abort();
        result
    }
}

fn multi_state_label(state: mhop_rpc::MultiInstanceState) -> &'static str {
    match state {
        mhop_rpc::MultiInstanceState::Starting => "启动中",
        mhop_rpc::MultiInstanceState::Running => "运行中",
        mhop_rpc::MultiInstanceState::Stopping => "停止中",
        mhop_rpc::MultiInstanceState::Stopped => "已停止",
        mhop_rpc::MultiInstanceState::Failed => "失败",
        mhop_rpc::MultiInstanceState::Disabled => "已禁用",
    }
}

fn multi_manager_label(state: mhop_rpc::MultiManagerState) -> &'static str {
    match state {
        mhop_rpc::MultiManagerState::Running => "运行中",
        mhop_rpc::MultiManagerState::Stopped => "已停止",
        mhop_rpc::MultiManagerState::Failed => "失败",
    }
}

fn multi_status_age(updated_at_ms: u64) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0);
    let age = now.saturating_sub(updated_at_ms);
    if age < 2_000 {
        "刚刚".to_string()
    } else if age < 60_000 {
        format!("{} 秒前", age / 1_000)
    } else if age < 3_600_000 {
        format!("{} 分钟前", age / 60_000)
    } else if age < 86_400_000 {
        format!("{} 小时前", age / 3_600_000)
    } else {
        format!("{} 天前", age / 86_400_000)
    }
}

fn print_multi_status(status: &mhop_rpc::MultiStatus) {
    println!("清单:       {}", status.manifest);
    println!(
        "supervisor: {}（pid {}）",
        multi_manager_label(status.manager_state),
        status.manager_pid
    );
    println!(
        "更新时间:   {}（{} ms）",
        multi_status_age(status.updated_at_ms),
        status.updated_at_ms
    );
    for instance in &status.instances {
        println!(
            "- {:<12} [{}] 网络={} 虚拟地址={} pid={}",
            instance.id,
            multi_state_label(instance.state),
            if instance.network_name.is_empty() {
                "-"
            } else {
                &instance.network_name
            },
            instance.virtual_ipv4.as_deref().unwrap_or("-"),
            instance
                .pid
                .map(|pid| pid.to_string())
                .unwrap_or_else(|| "-".to_string())
        );
        if let Some(error) = &instance.error {
            println!("  错误: {error}");
        }
    }
}

#[cfg(all(test, feature = "agent"))]
mod mcp_bridge_tests {
    use super::*;

    #[test]
    fn sse_payloads_are_forwarded_without_event_envelopes() {
        let body = "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1}\n\n";
        assert!(is_sse_response(body));
        assert_eq!(sse_data_lines(body), vec![r#"{"jsonrpc":"2.0","id":1}"#]);
        assert!(!is_sse_response(r#"{"jsonrpc":"2.0","id":1}"#));
    }
}

/// 本机节点 ID（从数据目录的身份文件读取；读不到则用占位值）。
#[cfg(feature = "agent")]
fn local_node_id(data_dir: &Path) -> String {
    mobihop_node::keystore::load_or_generate(data_dir)
        .map(|(identity, _)| identity.node_id().to_string())
        .unwrap_or_else(|_| "0000000000000000".to_string())
}

/// 仅本机的传输实现（远端调用一律报「不可达」）。
///
/// 单独运行 `mcp-bridge`（不带 `--config`）时没有数据面 ⇒ 远端工具不可用 ——
/// **明确失败优于静默假装成功**。跨机调用请用 `--config` 同进程模式。
#[cfg(feature = "agent")]
struct LocalOnlyTransport;

#[cfg(feature = "agent")]
impl mobihop_agent::mcp::AgentTransport for LocalOnlyTransport {
    fn call_remote<'a>(
        &'a self,
        _target: &'a str,
        _caller: &'a str,
        tool: &'a str,
        _args: &'a serde_json::Value,
    ) -> mobihop_agent::mcp::BoxFuture<'a, Result<mobihop_agent::mcp::RpcResponse, String>> {
        Box::pin(async move {
            Err(format!(
                "跨网调用未接入节点运行时（工具 {tool}）：\
                 请用 `mobihop mcp-bridge --config <节点配置>` 同进程启动节点与桥接"
            ))
        })
    }
}

/// 服务化管理命令（M8）。
///
/// - **Windows**：把服务写入 SCM（`windows-service`），需要管理员权限；
/// - **Linux**：生成 systemd 单元文件到 `/etc/systemd/system/mobihop.service`
///   并 `systemctl enable`（需要 root）；
/// - `--dry-run`：只打印将要写入的内容，不落盘。
fn service_command(
    action: ServiceAction,
    config: &Path,
    dry_run: bool,
    init: InitSystem,
) -> Result<()> {
    use mobihop_node::service::ServiceCommand;
    // Windows 只有 SCM 一种形态：`--init` 仅 Linux 生效。
    let _ = init;

    let exe = std::env::current_exe().context("获取当前可执行文件路径")?;
    // Windows 服务必须指向 `service run`：SCM 要求进程在 30s 内调用服务派发器，
    // 直接 `up` 会被判 error 1053。Linux 由 systemd 直接跑 `up`。
    #[cfg(target_os = "windows")]
    let args = vec![
        "service".to_string(),
        "run".to_string(),
        "--config".to_string(),
        config.display().to_string(),
    ];
    #[cfg(not(target_os = "windows"))]
    let args = vec![
        "up".to_string(),
        "--config".to_string(),
        config.display().to_string(),
    ];
    let command = ServiceCommand::new(exe, args);

    #[cfg(target_os = "windows")]
    {
        use mobihop_node::service::{SERVICE_DESCRIPTION, SERVICE_DISPLAY_NAME, SERVICE_NAME};
        match action {
            ServiceAction::Install => {
                // 安装器（NSIS nsExec）在中文 Windows 按 GBK 解码子进程管道输出；
                // 这里必须只输出纯 ASCII，避免 UTF-8 中文在弹窗/详情页里变乱码。
                // SCM 里注册的显示名/描述仍走 Unicode Win32 API（见下方 spec）。
                let _ = (SERVICE_DISPLAY_NAME, SERVICE_DESCRIPTION);
                println!("Service name:    {SERVICE_NAME}");
                println!("Service mode:    AutoStart, LocalSystem (Windows SCM)");
                println!("ImagePath:  {}", command.image_path());
                if dry_run {
                    println!("(--dry-run: SCM not modified)");
                    return Ok(());
                }
                // 真正的 SCM 写入（P5.3）：创建服务 + 描述 + 崩溃自动重启策略。
                // 失败时把 `os error 1314` 翻译成“未提权”的明确提示，不再让人盲猜。
                // 先加载配置：配置缺失时不要留下一个半安装的服务。
                let node_config = Config::load(config)?;
                let spec = mobihop_node::service::WindowsServiceSpec::from_command(&command);
                match mobihop_node::service::windows_install(&spec, &command) {
                    Ok(()) => {
                        // 服务以 LocalSystem 运行：已存在的私钥必须补授 SYSTEM 读权限，
                        // 否则启动时报 `read key ... 拒绝访问 (os error 5)`（P5.2 收紧 ACL 的副作用）。
                        mobihop_node::keystore::grant_service_read(&node_config.data_dir)?;
                        println!("Registered in SCM. Start with:  sc start {SERVICE_NAME}");
                        println!(
                            "Runs as LocalSystem (TUN creation runs with service privileges)."
                        );
                        Ok(())
                    }
                    Err(e) => Err(e),
                }
            }
            ServiceAction::Uninstall => {
                if dry_run {
                    println!("将执行: 停止并删除服务 {SERVICE_NAME}");
                    return Ok(());
                }
                mobihop_node::service::windows_uninstall()?;
                println!("已删除服务 {SERVICE_NAME}");
                Ok(())
            }
            ServiceAction::Status => mobihop_node::service::windows_status(),
            ServiceAction::Start | ServiceAction::Stop | ServiceAction::Restart => {
                let action = match action {
                    ServiceAction::Start => "start",
                    ServiceAction::Stop => "stop",
                    ServiceAction::Restart => "restart",
                    _ => unreachable!(),
                };
                if dry_run {
                    println!("将执行: sc.exe {action} MobiHop");
                    return Ok(());
                }
                mobihop_node::service::control(action)
            }
            ServiceAction::Run => mobihop_node::service::windows_run_service(),
        }
    }

    #[cfg(target_os = "macos")]
    {
        service_command_launchd(action, config, dry_run, &command)
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        match resolve_init(init) {
            InitSystem::Rc => service_command_rc(action, config, dry_run, &command),
            _ => service_command_systemd(action, config, dry_run, &command),
        }
    }
}

/// macOS LaunchDaemon 形态：写 `/Library/LaunchDaemons/dev.mobihop.node.plist` 并
/// `launchctl bootstrap system`（需要 root；`--dry-run` 只打印 plist）。
#[cfg(target_os = "macos")]
fn service_command_launchd(
    action: ServiceAction,
    config: &Path,
    dry_run: bool,
    command: &mobihop_node::service::ServiceCommand,
) -> Result<()> {
    use mobihop_node::service::launchd_plist;
    let label = mhop_rpc::paths::MACOS_LAUNCHD_LABEL;
    let plist_path = Path::new(mhop_rpc::paths::MACOS_LAUNCHD_PLIST);
    let domain_target = format!("system/{label}");
    match action {
        ServiceAction::Install => {
            let node_config = Config::load(config)?;
            let data_dir = node_config.data_dir.display().to_string();
            let plist = launchd_plist(command, &data_dir, mhop_rpc::paths::MACOS_LOG_DIR);
            println!("{plist}");
            if dry_run {
                println!("(--dry-run: 未写入 {})", plist_path.display());
                return Ok(());
            }
            std::fs::create_dir_all(&node_config.data_dir)
                .with_context(|| format!("创建数据目录 {} 失败", node_config.data_dir.display()))?;
            std::fs::create_dir_all(mhop_rpc::paths::MACOS_LOG_DIR)
                .with_context(|| format!("创建日志目录 {} 失败", mhop_rpc::paths::MACOS_LOG_DIR))?;
            if let Some(parent) = plist_path.parent() {
                std::fs::create_dir_all(parent)
                    .with_context(|| format!("创建 {} 失败", parent.display()))?;
            }
            std::fs::write(plist_path, plist)
                .with_context(|| format!("写入 {} 失败（需要 root）", plist_path.display()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(plist_path, std::fs::Permissions::from_mode(0o644))
                    .with_context(|| format!("chmod 644 {}", plist_path.display()))?;
            }
            let _ = std::process::Command::new("launchctl")
                .args(["bootout", &domain_target])
                .status();
            std::thread::sleep(std::time::Duration::from_millis(300));
            let out = std::process::Command::new("launchctl")
                .args(["bootstrap", "system", &plist_path.display().to_string()])
                .output()
                .context("执行 launchctl bootstrap 失败")?;
            if !out.status.success() {
                let loaded = std::process::Command::new("launchctl")
                    .args(["print", &domain_target])
                    .status()
                    .map(|status| status.success())
                    .unwrap_or(false);
                if !loaded {
                    anyhow::bail!(
                        "launchctl bootstrap 失败: {}",
                        String::from_utf8_lossy(&out.stderr).trim()
                    );
                }
            }
            println!(
                "已安装并启动 LaunchDaemon: {} ({label})",
                plist_path.display()
            );
            Ok(())
        }
        ServiceAction::Uninstall => {
            if dry_run {
                println!(
                    "将执行: launchctl bootout {domain_target} && rm {}",
                    plist_path.display()
                );
                return Ok(());
            }
            let _ = std::process::Command::new("launchctl")
                .args(["bootout", &domain_target])
                .status();
            match std::fs::remove_file(plist_path) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(error).with_context(|| {
                        format!("删除 {} 失败（需要 root）", plist_path.display())
                    });
                }
            }
            println!("已卸载 LaunchDaemon {label}");
            Ok(())
        }
        ServiceAction::Status => {
            let status = std::process::Command::new("launchctl")
                .args(["print", &domain_target])
                .status();
            match status {
                Ok(status) if status.success() => Ok(()),
                Ok(_) => {
                    println!("{label} 未加载（尚未安装、已停止或已卸载）");
                    Ok(())
                }
                Err(error) => Err(error).context("执行 launchctl print 失败"),
            }
        }
        ServiceAction::Start | ServiceAction::Stop | ServiceAction::Restart => {
            let verb = match action {
                ServiceAction::Start => "start",
                ServiceAction::Stop => "stop",
                ServiceAction::Restart => "restart",
                _ => unreachable!(),
            };
            if dry_run {
                println!("将执行: launchctl {verb} {domain_target}");
                return Ok(());
            }
            mobihop_node::service::control(verb)
        }
        ServiceAction::Run => anyhow::bail!(
            "`service run` 只供 Windows SCM 调用；macOS 由 launchd 直接执行 `mobihop up`"
        ),
    }
}

/// `--init auto` 的判定：`/run/systemd/system` 存在才是 systemd 系统。
#[cfg(all(unix, not(target_os = "macos")))]
fn resolve_init(init: InitSystem) -> InitSystem {
    match init {
        InitSystem::Auto => {
            if Path::new("/run/systemd/system").is_dir() {
                InitSystem::Systemd
            } else {
                InitSystem::Rc
            }
        }
        other => other,
    }
}

/// 执行 systemctl 子命令并要求成功；失败时把 stderr 一并带回（避免“安装成功”的假象）。
#[cfg(all(unix, not(target_os = "macos")))]
fn systemctl_checked(args: &[&str]) -> Result<()> {
    let output = std::process::Command::new("systemctl")
        .args(args)
        .output()
        .with_context(|| format!("执行 systemctl {} 失败", args.join(" ")))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let detail = if stderr.is_empty() {
            format!("exit {}", output.status)
        } else {
            stderr
        };
        bail!("systemctl {} 失败：{detail}", args.join(" "));
    }
    Ok(())
}

/// systemd 形态（桌面/服务器 Linux）。
#[cfg(all(unix, not(target_os = "macos")))]
fn service_command_systemd(
    action: ServiceAction,
    config: &Path,
    dry_run: bool,
    command: &mobihop_node::service::ServiceCommand,
) -> Result<()> {
    use mobihop_node::service::systemd_unit;
    let unit_path = Path::new("/etc/systemd/system/mobihop.service");
    match action {
        ServiceAction::Install => {
            // 数据目录取自配置文件（密钥 / descriptor-seq / 审计都在那里，必须可写）。
            let node_config = Config::load(config)?;
            let unit = systemd_unit(
                command,
                &config.display().to_string(),
                &node_config.data_dir.display().to_string(),
            );
            println!("{unit}");
            if dry_run {
                println!("(--dry-run: 未写入 {})", unit_path.display());
                return Ok(());
            }
            // WorkingDirectory 指向数据目录：不存在时 systemd 会以 200/CHDIR 启动失败。
            std::fs::create_dir_all(&node_config.data_dir)
                .with_context(|| format!("创建数据目录 {} 失败", node_config.data_dir.display()))?;
            std::fs::write(unit_path, unit)
                .with_context(|| format!("写入 {}", unit_path.display()))?;
            systemctl_checked(&["daemon-reload"])?;
            systemctl_checked(&["enable", "mobihop.service"])?;
            println!("已安装 systemd 服务: {}", unit_path.display());
            Ok(())
        }
        ServiceAction::Uninstall => {
            if dry_run {
                println!(
                    "将执行: systemctl disable --now mobihop.service && rm {}",
                    unit_path.display()
                );
                return Ok(());
            }
            let _ = std::process::Command::new("systemctl")
                .args(["disable", "--now", "mobihop.service"])
                .status();
            // 包安装的 unit 在 /lib（merged-usr 下与 /usr/lib 同 inode），
            // CLI 安装在 /etc。只删 /etc 会让桌面端仍把服务判成“已安装”，
            // 切回前台节点时永远走 systemctl start。
            for path in mobihop_node::service::SYSTEMD_UNIT_PATHS {
                match std::fs::remove_file(path) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e).with_context(|| format!("删除 {path} 失败")),
                }
            }
            let _ = std::process::Command::new("systemctl")
                .args(["daemon-reload"])
                .status();
            println!("已卸载 systemd 服务");
            Ok(())
        }
        ServiceAction::Status => {
            let _ = std::process::Command::new("systemctl")
                .args(["status", "mobihop.service"])
                .status();
            Ok(())
        }
        ServiceAction::Start | ServiceAction::Stop | ServiceAction::Restart => {
            let action = match action {
                ServiceAction::Start => "start",
                ServiceAction::Stop => "stop",
                ServiceAction::Restart => "restart",
                _ => unreachable!(),
            };
            if dry_run {
                println!("将执行: systemctl {action} mobihop.service");
                return Ok(());
            }
            mobihop_node::service::control(action)
        }
        ServiceAction::Run => anyhow::bail!(
            "`service run` 只供 Windows SCM 调用；Linux 由 systemd 直接执行 `mobihop up`"
        ),
    }
}

/// rc.d 形态（群晖 DSM 等无 systemd 的系统）：写 `/usr/local/etc/rc.d/mobihop.sh`，
/// 由 DSM 开机调用 `start`，PID 文件与日志都落在数据目录里。
#[cfg(all(unix, not(target_os = "macos")))]
fn service_command_rc(
    action: ServiceAction,
    config: &Path,
    dry_run: bool,
    command: &mobihop_node::service::ServiceCommand,
) -> Result<()> {
    use mobihop_node::service::{rcd_script, RC_D_SCRIPT_PATH};
    let script_path = Path::new(RC_D_SCRIPT_PATH);
    // 数据目录必须可写：PID / 日志 / 密钥都放这里，也让 DSM 的权限模型可控。
    let node_config = Config::load(config)?;
    let data_dir = node_config.data_dir.display().to_string();
    let pid_file = node_config
        .data_dir
        .join("mobihop.pid")
        .display()
        .to_string();
    let log_file = node_config
        .data_dir
        .join("mobihop.log")
        .display()
        .to_string();
    match action {
        ServiceAction::Install => {
            let script = rcd_script(command, &data_dir, &pid_file, &log_file);
            println!("{script}");
            if dry_run {
                println!("(--dry-run: 未写入 {})", script_path.display());
                return Ok(());
            }
            if let Some(parent) = script_path.parent() {
                std::fs::create_dir_all(parent)
                    .with_context(|| format!("创建 {}", parent.display()))?;
            }
            std::fs::create_dir_all(&node_config.data_dir)
                .with_context(|| format!("创建数据目录 {} 失败", node_config.data_dir.display()))?;
            std::fs::write(script_path, script)
                .with_context(|| format!("写入 {}", script_path.display()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(script_path, std::fs::Permissions::from_mode(0o755))
                    .with_context(|| format!("chmod 755 {}", script_path.display()))?;
            }
            println!(
                "已安装 rc.d 启动脚本: {}（DSM 开机将自动 start）",
                script_path.display()
            );
            println!(
                "手动控制: {} {{start|stop|restart|status}}",
                script_path.display()
            );
            Ok(())
        }
        ServiceAction::Uninstall => {
            if dry_run {
                println!(
                    "将执行: {} stop && rm {}",
                    script_path.display(),
                    script_path.display()
                );
                return Ok(());
            }
            let _ = run_rcd(script_path, "stop");
            match std::fs::remove_file(script_path) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(error)
                        .with_context(|| format!("删除 {} 失败", script_path.display()));
                }
            }
            println!("已卸载 rc.d 启动脚本");
            Ok(())
        }
        ServiceAction::Status => {
            // 状态是查询：脚本以 3 表示未运行，这里原样透传不报错。
            let _ = run_rcd(script_path, "status");
            Ok(())
        }
        ServiceAction::Start | ServiceAction::Stop | ServiceAction::Restart => {
            let verb = match action {
                ServiceAction::Start => "start",
                ServiceAction::Stop => "stop",
                ServiceAction::Restart => "restart",
                _ => unreachable!(),
            };
            if dry_run {
                println!("将执行: {} {verb}", script_path.display());
                return Ok(());
            }
            run_rcd(script_path, verb)
        }
        ServiceAction::Run => {
            anyhow::bail!("`service run` 只供 Windows SCM 调用；rc.d 由脚本直接执行 `mobihop up`")
        }
    }
}

/// 调用 rc.d 脚本（/bin/sh 显式解释，避免依赖可执行位与 shebang 解析）。
#[cfg(all(unix, not(target_os = "macos")))]
fn run_rcd(script: &Path, action: &str) -> Result<()> {
    if !script.exists() {
        anyhow::bail!(
            "rc.d 脚本不存在: {}（先执行 service install --init rc）",
            script.display()
        );
    }
    let status = std::process::Command::new("/bin/sh")
        .arg(script)
        .arg(action)
        .status()
        .with_context(|| format!("执行 {} {action}", script.display()))?;
    if !status.success() {
        anyhow::bail!(
            "{} {action} 失败（退出码 {:?}）",
            script.display(),
            status.code()
        );
    }
    Ok(())
}

pub(crate) fn resolve_data_dir(dir: Option<PathBuf>) -> PathBuf {
    dir.unwrap_or_else(config::default_data_dir)
}

fn keygen(data_dir: &Path) -> Result<()> {
    let (identity, tunnel) = keystore::load_or_generate(data_dir)?;
    println!("数据目录:   {}", data_dir.display());
    println!("NodeId:     {}", identity.node_id());
    println!(
        "身份公钥:   {}  (seed.identity_pubkey 钉扎用)",
        hex_encode(&identity.public().to_bytes())
    );
    println!(
        "隧道公钥:   {}  (Noise 握手绑定用，无需写入配置)",
        hex_encode(&tunnel.public().to_bytes())
    );
    Ok(())
}

async fn call(data_dir: &Path, request: RpcRequest) -> Result<RpcResponse> {
    let endpoint = rpc::endpoint(data_dir);
    let response = rpc::request(&endpoint, request)
        .await
        .with_context(|| format!("RPC 端点 {endpoint}"))?;
    if let RpcResponse::Error(msg) = response {
        bail!("节点返回错误: {msg}");
    }
    Ok(response)
}

fn unexpected(response: RpcResponse) -> Result<()> {
    bail!("非预期响应: {response:?}");
}

/// P3.3：从 `StatusResponse` 的序列化视图里**安全地**读取可选字段。
///
/// 后端 `rpc.rs` 由并行同事添加 `path_tier` / `avg_rtt_ms` / `avg_loss_rate`，
/// 这些字段**可能尚未落盘**。直接 `s.xxx` 访问会因字段不存在而编译失败；改为把
/// 响应序列化成 `serde_json::Value` 再按键读取，既能兼容「字段已存在」，也能兼容
/// 「字段暂缺」（读不到 → 显示占位），且自动兼容 snake_case / camelCase 两种键名。
fn quality_field<'a>(
    v: &'a serde_json::Value,
    snake: &str,
    camel: &str,
) -> Option<&'a serde_json::Value> {
    v.get(snake).or_else(|| v.get(camel))
}

/// 路径档位的友好文案（缺字段 → 占位，不编造）。
fn path_tier_label(tier: Option<&str>) -> String {
    match tier {
        Some("direct") => "direct（直连）".into(),
        Some("peer-relay") => "peer-relay（对等中继）".into(),
        Some("relay") => "relay（专用中继）".into(),
        Some("unknown") => "unknown（未知）".into(),
        Some(x) => x.into(),
        None => "暂无实测数据".into(),
    }
}

/// 单个对端的路径档位（同样经 serde 兼容，字段未落盘时返回 `-`）。
fn peer_path_tier(p: &rpc::PeerInfo) -> String {
    let v = serde_json::to_value(p).unwrap_or(serde_json::Value::Null);
    let tier = quality_field(&v, "path_tier", "pathTier").and_then(|x| x.as_str());
    match tier {
        Some("direct") => "direct".into(),
        Some("peer-relay") => "peer-relay".into(),
        Some("relay") => "relay".into(),
        Some("unknown") => "unknown".into(),
        Some(x) => x.into(),
        None => "-".into(),
    }
}

fn print_status(s: &rpc::StatusResponse) {
    // 序列化视图：新增字段是否存在都不影响编译（P3.3 兼容层）。
    let quality = serde_json::to_value(s).unwrap_or(serde_json::Value::Null);
    let detected = quality_field(&quality, "nat_type_detected", "natTypeDetected")
        .and_then(|x| x.as_str())
        .filter(|x| !x.is_empty())
        .map(String::from);
    let declared = quality_field(&quality, "nat_type_declared", "natTypeDeclared")
        .and_then(|x| x.as_str())
        .filter(|x| !x.is_empty())
        .map(String::from);
    let path_tier = quality_field(&quality, "path_tier", "pathTier").and_then(|x| x.as_str());
    // U-26 方案 A：盲中继下发的房间容量（旧后端/令牌中继没有这个字段 ⇒ 不打印）。
    let relay_limit = quality_field(&quality, "relay_limit", "relayLimit");
    let avg_rtt = quality_field(&quality, "avg_rtt_ms", "avgRttMs").and_then(|x| x.as_f64());
    let avg_loss = quality_field(&quality, "avg_loss_rate", "avgLossRate").and_then(|x| x.as_f64());
    println!("节点:      {}", s.node_id);
    println!("别名:      {}", s.alias.as_deref().unwrap_or("-"));
    println!("网络:      {}", s.network_name);
    println!("接口:      {}", s.interface);
    println!("监听:      {}", s.listen);
    println!("虚拟 IPv4: {}", s.virtual_ipv4.as_deref().unwrap_or("-"));
    println!("虚拟 IPv6: {}", s.virtual_ipv6.as_deref().unwrap_or("-"));
    println!("网关模式:  {}", s.gateway_mode);
    println!("子网网关:  {}", if s.is_gateway { "是" } else { "否" });
    println!(
        "宣告子网:  {}",
        if s.advertised_subnets.is_empty() {
            "-".to_string()
        } else {
            s.advertised_subnets.join(", ")
        }
    );
    // NAT 类型：真实探测值优先，回退声明值；另起一行给声明值作对照（P3.3）。
    let nat_effective = detected
        .clone()
        .or_else(|| s.nat_type.clone())
        .or_else(|| declared.clone())
        .unwrap_or_else(|| "unknown（配置声明，未主动探测）".into());
    println!("NAT 类型:  {nat_effective}（真实探测优先）");
    println!(
        "NAT 声明:  {}（对照，仅配置声明值）",
        declared.as_deref().unwrap_or("-")
    );
    // K8（U-20）：入站地址自检。没有结论时也打印一行，避免「字段不存在」被当成通过。
    match s.inbound_selfcheck.as_ref() {
        Some(check) if check.warnings.is_empty() => println!(
            "入站自检:  {}（宣告 {}，出站源 {}）",
            check.state,
            check.advertised.join(", "),
            check.outbound_source.as_deref().unwrap_or("-")
        ),
        Some(check) => {
            println!(
                "入站自检:  {}（宣告 {}，出站源 {}）",
                check.state,
                if check.advertised.is_empty() {
                    "-".to_string()
                } else {
                    check.advertised.join(", ")
                },
                check.outbound_source.as_deref().unwrap_or("-")
            );
            for warning in &check.warnings {
                println!("           ! {warning}");
            }
        }
        None => println!("入站自检:  -（本节点未提供）"),
    }
    println!("已知节点:  {}", s.known_nodes);
    println!("链路数:    {}", s.link_count);
    println!("会话数:    {}", s.session_count);
    println!("路由条目:  {}", s.route_count);
    println!("直连/中继: {}/{}", s.direct_peers, s.relay_peers);
    println!("流量 TX:   {} B / {} 包", s.tx_bytes, s.tx_packets);
    println!("流量 RX:   {} B / {} 包", s.rx_bytes, s.rx_packets);
    // P5.1/P2.6b：出站丢弃原因 + 握手观测（「TX=0」时用它区分「没路由 / 握手未完成」）。
    // 全零时也打印一行，明确表示「没有发生这类丢包」，而不是让运维去猜字段是否存在。
    println!(
        "出站丢弃:  无IP目的 {} / 无路由 {} / 会话拒收 {}",
        s.drop_no_ip_dst, s.drop_no_route, s.drop_session_rejected
    );
    println!(
        "握手:      进行中 {} / 超时放弃 {} / 成功 {} / Init收到 {} / 解析失败 {} / Responder建 {} / 被拒 {}",
        s.pending_handshakes,
        s.handshake_timeouts,
        s.handshake_ok,
        s.handshake_init_received,
        s.handshake_parse_failed,
        s.handshake_responder_started,
        s.handshake_rejected
    );
    // H0-4：密钥生命周期。保帧等待 > 0 说明描述符没收敛（帧还在手里，没丢）；
    // 保帧丢弃 > 0 才是真正的丢包（每对端保帧队列上限所致）。
    println!(
        "密钥:      强制rekey {} / 保帧等待 {} / 保帧丢弃 {}",
        s.rekey_exhausted, s.rekey_deferred, s.rekey_deferred_dropped
    );
    // H2（ADR-0016）：槽位命中质量 + H2-2 密钥确认。
    // 解密尝试 ≈ RX 包数才健康；确认不匹配 > 0 说明两端会话密钥派生不一致。
    println!(
        "解密:      尝试 {} / 确认通过 {} / 确认不匹配 {}",
        s.decrypt_attempts, s.handshake_key_confirmed, s.handshake_key_mismatch
    );
    // D7：混合握手实际使用情况；回退 > 0 说明对端仍是旧节点。
    println!(
        "后量子:    混合成功 {} / 回退旧握手 {} / 失败拒绝 {}",
        s.handshake_pq_ok, s.handshake_pq_fallback, s.handshake_pq_failed
    );
    // D-P1-09：会话失效的可观测性与自愈。
    // 会话缺失 > 0 ⇒ 收到过对端加密帧但本端没有对应会话槽（典型：对端重启过）；
    // 解密失败 > 0 ⇒ 两端会话密钥不一致；会话重置 > 0 ⇒ 已自动作废旧会话并重新握手。
    println!(
        "会话:      会话缺失 {} / 解密失败 {} / 已自愈重握手 {}",
        s.session_missing, s.decrypt_failures, s.session_reset
    );
    // P2.6b 排查：Router 准入钩子累计丢弃帧数（RelayAdmission 未认证/超限丢弃）。
    // 与「出站丢弃」分列：前者是入站被准入拒绝，后者是本地出站无路由/会话拒收。
    println!("准入丢弃:  {}", s.ingress_dropped);
    // P2.9：路由抖动诊断 —— 握手帧是否因无路由没发出去、Router 发送失败分布。
    println!(
        "发送失败:  握手无路由 {} / 路由无下一跳 {} / 链路发送错误 {}",
        s.handshake_send_no_route, s.send_no_route, s.send_link_error
    );
    println!(
        "中继转发:  无下一跳丢弃 {} / 缓存兜底 {} / 实际转发 {}",
        s.relay_no_route, s.relay_used_cache, s.relay_forwarded
    );
    // H3-1：备用首跳与水平分割（主用发不出去时同一帧内改走备用）。
    println!(
        "备用选路:  主用失败改备用 {} / 水平分割改道 {} / 水平分割丢弃 {}",
        s.send_backup_used, s.relay_loop_switched, s.relay_loop_dropped
    );
    // P2.10：入站观测（区分「帧没到 Router」与「到了但上层没处理」）。
    println!(
        "入站帧:    解码成功 {} / Handshake {} / 交付失败 {}",
        s.rx_frames, s.rx_handshake, s.deliver_dropped
    );
    // P2.10b：括号内是**其中 Handshake 帧**的份数 —— 总计数含发往中继节点自身的
    // RelayMgmt 心跳（dst==中继，会被计为「直连」），不能用来回答「Init 走了哪条路」。
    println!(
        "发送通道:  直连 {} (握手 {}) / 经中继 {} (握手 {}) / 中继入口 {} / TTL丢弃 {}",
        s.sent_direct,
        s.sent_direct_handshake,
        s.sent_via_relay,
        s.sent_via_relay_handshake,
        s.relay_entry,
        s.relay_ttl_dropped
    );
    // P1.5b：帧的**实际出口**（双入口链路按直连新鲜度自愈）。
    println!(
        "出口:      直连 {} / 中继 {}",
        s.egress_direct, s.egress_relay
    );
    // P1.6b：直连探测帧（打破「双方都走中继」互锁的实际动作计数）。
    println!("直连探测:  {}", s.direct_probes);
    // P0：打洞全链路观测（请求/应答/探测/Ack/升级/失败/首次直连耗时）。
    println!(
        "打洞观测:  尝试 {} / 请求发 {} 收 {} / 应答发 {} 收 {} / 探测发 {} 收 {} / Ack发 {} 收 {}",
        s.punch_attempts,
        s.punch_requests_sent,
        s.punch_requests_received,
        s.punch_replies_sent,
        s.punch_replies_received,
        s.punch_probes_sent,
        s.punch_probes_received,
        s.punch_acks_sent,
        s.punch_acks_received
    );
    println!(
        "打洞结果:  升级 {} / 失败 {} / 首次直连耗时 {}",
        s.punch_upgrades,
        s.punch_failures,
        s.punch_time_to_direct_ms
            .map(|ms| format!("{ms} ms"))
            .unwrap_or_else(|| "-".to_string())
    );
    // P1.6c：直连方向取证（发 > 0 而收 == 0 ⇒ 回程被 NAT/防火墙丢弃）。
    println!(
        "直连收发:  发 {} (最近 → {}) / 收 {} (最近 ← {})",
        s.direct_tx,
        s.direct_tx_last.as_deref().unwrap_or("-"),
        s.direct_rx,
        s.direct_rx_last.as_deref().unwrap_or("-"),
    );
    // P1.6d / H0-1：「直连收」里两个细分来源（均已含在上面的「收」里，不重复计数）。
    // 与 `升级` 一起看才能区分「候选没登记」与「帧没到」，见 部署说明 §11.1。
    println!(
        "直连改判:  {} (来源 = 当前出口地址，被中继路由错命中)",
        s.direct_route_bypass
    );
    println!(
        "直连候选:  {} (已验证候选 ≠ 当前出口地址)",
        s.direct_candidate_hits
    );
    // H0-3：队列背压/丢弃（全 0 = 从未发生；非 0 说明对应通道曾经满过）。
    println!(
        "队列丢弃:  通道满 {} / 发现 {} / 探针 {} / 本地投递 {} / 会话阻塞 {} / 会话丢弃 {}",
        s.peer_channel_drops,
        s.discovery_drops,
        s.probe_drops,
        s.local_delivery_drops,
        s.session_queue_blocked,
        s.session_queue_dropped
    );
    println!(
        "未知来源:  {} (最近 → {})",
        s.unknown_src,
        s.unknown_src_last.as_deref().unwrap_or("-"),
    );
    // P1.6c：收帧对账（总 = 中继命中 + 直连收 + 普通入口 + 未知来源）。
    println!(
        "收帧对账:  总 {} / 普通入口 {}",
        s.rx_total, s.peers_hits_plain
    );
    // P1.6e：直连回帧探针（同一时间轴上看「发去哪 / 从哪回 / 归成哪一类」）。
    if !s.direct_trace.is_empty() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let tail: Vec<String> = s
            .direct_trace
            .iter()
            .rev()
            .take(8)
            .map(|t| {
                let age = now.saturating_sub(t.at_ms) as f64 / 1000.0;
                format!("{:>7.2}s {} {}", -age, t.kind, t.addr)
            })
            .collect();
        println!("探针轨迹:");
        for line in tail.iter().rev() {
            println!("  {line}");
        }
    }
    println!(
        "中继入口:  腿 {} / 路由 {} / 命中 {}",
        s.relay_legs, s.relay_routes, s.relay_hits
    );
    println!("专用中继:  {}", s.relay_count);
    println!("Exit Node: {}", s.exit_node.as_deref().unwrap_or("-"));
    println!(
        "路径/切换: {} 条激活 / {} 次切换（最近: {}）",
        s.active_paths,
        s.switch_count,
        s.last_switch_reason.as_deref().unwrap_or("-")
    );
    match &s.control {
        Some(c) => {
            println!(
                "控制面:    {}（ACL v{}，设备状态 {}）",
                if c.reachable { "可达" } else { "不可达" },
                c.acl_version
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "-".into()),
                c.device_status.as_deref().unwrap_or("-")
            );
            if c.revoked {
                println!("控制面:    本设备已被撤销");
            }
            if !c.last_error.is_empty() {
                println!("控制面错误: {}", c.last_error);
            }
        }
        None => println!("控制面:    未启用（M0-M6 去中心化模式）"),
    }
    if let Some(b) = &s.bootstrap {
        if !b.relays.is_empty() {
            println!("--- 到达点（域名 / 自动发现）---");
            for r in &b.relays {
                let source = match r.source.as_str() {
                    "discovered" => "自动发现",
                    "pinned" => "已钉扎",
                    _ => "配置",
                };
                match &r.error {
                    Some(error) => println!("{:<28} 不可用: {error}", r.addr),
                    None => println!(
                        "{:<28} → {}（{source}）NodeId {}",
                        r.addr,
                        r.resolved.as_deref().unwrap_or("-"),
                        r.node_id.as_deref().unwrap_or("-")
                    ),
                }
            }
        }
    }
    println!("运行时长:  {}s", s.uptime_secs);
    // ---- P3.3 连接质量（旧后端无以下字段时优雅降级为占位，绝不编造数值）----
    println!("--- 连接质量（P3.3）---");
    println!("路径档位:  {}", path_tier_label(path_tier));
    if let Some(limit) = relay_limit {
        let mbps = limit.get("maxBps").and_then(|x| x.as_u64()).unwrap_or(0) as f64 / 1e6;
        let pps = limit
            .get("maxPacketsPerWindow")
            .and_then(|x| x.as_u64())
            .unwrap_or(0);
        let window = limit.get("windowMs").and_then(|x| x.as_u64()).unwrap_or(0);
        let rejected = limit
            .get("rejectedPackets")
            .and_then(|x| x.as_u64())
            .unwrap_or(0);
        println!(
            "中继上限:  {mbps:.2} Mbps / {pps} pkt per {window} ms（房间级；本房间已丢弃 {rejected} 帧）"
        );
    }
    println!(
        "平均 RTT:  {}",
        avg_rtt
            .map(|x| format!("{x:.1} ms（实测平均）"))
            .unwrap_or_else(|| "无样本 / 暂无实测数据".into())
    );
    println!(
        "平均丢包:  {}",
        avg_loss
            .map(|x| format!("{:.1} %（实测平均）", x * 100.0))
            .unwrap_or_else(|| "无样本 / 暂无实测数据".into())
    );
}

fn print_paths(records: &[rpc::PathRecordInfo]) {
    if records.is_empty() {
        println!("（暂无路径切换记录）");
        return;
    }
    println!(
        "{:<14}  {:<16}  {:<22}  {:<22}  REASON",
        "AT(ms)", "DST", "FROM", "TO"
    );
    for r in records {
        println!(
            "{:<14}  {:<16}  {:<22}  {:<22}  {}",
            r.at_ms,
            r.dst,
            r.from.as_deref().unwrap_or("-"),
            r.to.as_deref().unwrap_or("-"),
            r.reason,
        );
    }
}

fn print_routes(routes: &[rpc::RouteInfo]) {
    if routes.is_empty() {
        println!("（暂无虚拟 IP / 子网路由）");
        return;
    }
    println!(
        "{:<22}  {:<8}  {:<16}  {:<16}  {:<6}",
        "PREFIX", "KIND", "NODE_ID", "NEXT_HOP", "LOCAL"
    );
    for r in routes {
        println!(
            "{:<22}  {:<8}  {:<16}  {:<16}  {:<6}",
            r.prefix,
            r.kind,
            r.node_id,
            r.next_hop.as_deref().unwrap_or("-"),
            if r.is_local { "yes" } else { "no" },
        );
    }
}

fn print_peers(peers: &[rpc::PeerInfo]) {
    if peers.is_empty() {
        println!("（暂无已知对端）");
        return;
    }
    // P3.2：新增 ALIAS 列；P3.3：PATH 档位列（字段缺失显示 `-`，绝不编造）。
    println!(
        "{:<16}  {:<12}  {:<18}  {:<28}  {:<16}  {:<10}  {:>7}  {:>6}  {:<6}  {:<4}  {:<12}  SUBNETS",
        "NODE_ID",
        "ALIAS",
        "VIRTUAL_IPV4",
        "VIRTUAL_IPV6",
        "NEXT_HOP",
        "EPOCH",
        "RTT(ms)",
        "LOSS",
        "DIRECT",
        "GW",
        "PATH"
    );
    for p in peers {
        println!(
            "{:<16}  {:<12}  {:<18}  {:<28}  {:<16}  {:<10}  {:>7}  {:>6}  {:<6}  {:<4}  {:<12}  {}",
            p.node_id,
            p.alias.as_deref().unwrap_or("-"),
            p.virtual_ipv4.as_deref().unwrap_or("-"),
            p.virtual_ipv6.as_deref().unwrap_or("-"),
            p.next_hop.as_deref().unwrap_or("-"),
            p.session_epoch
                .map(|e| e.to_string())
                .unwrap_or_else(|| "-".into()),
            p.rtt_ms
                .map(|r| r.to_string())
                .unwrap_or_else(|| "-".into()),
            p.loss_rate
                .map(|l| format!("{l:.2}"))
                .unwrap_or_else(|| "-".into()),
            if p.direct { "yes" } else { "no" },
            if p.is_gateway { "yes" } else { "no" },
            peer_path_tier(p),
            if p.subnet_cidrs.is_empty() {
                "-".to_string()
            } else {
                p.subnet_cidrs.join(",")
            },
        );
    }
}

#[cfg(test)]
mod cli_parse_tests {
    use super::*;

    #[test]
    fn relay_apply_blind_accepts_bare_flag_and_optional_value() {
        let cli = Cli::try_parse_from([
            "mobihop",
            "relay-deploy",
            "apply",
            "--kind",
            "selfHosted",
            "--addr",
            "203.0.113.10:52018",
            "--blind",
            "--yes",
        ])
        .unwrap();
        match cli.command {
            Command::RelayDeploy {
                action: RelayDeployAction::Apply { blind, yes, .. },
            } => {
                assert_eq!(blind, Some(true), "裸 --blind 应等价于 true");
                assert!(yes);
            }
            _ => panic!("应解析为 relay-deploy apply"),
        }

        let cli = Cli::try_parse_from([
            "mobihop",
            "relay-deploy",
            "apply",
            "--kind",
            "selfHosted",
            "--addr",
            "203.0.113.10:52018",
            "--blind",
            "false",
        ])
        .unwrap();
        match cli.command {
            Command::RelayDeploy {
                action: RelayDeployAction::Apply { blind, .. },
            } => assert_eq!(blind, Some(false)),
            _ => panic!("应解析为 relay-deploy apply"),
        }

        let cli = Cli::try_parse_from([
            "mobihop",
            "relay-deploy",
            "apply",
            "--kind",
            "selfHosted",
            "--addr",
            "203.0.113.10:52018",
        ])
        .unwrap();
        match cli.command {
            Command::RelayDeploy {
                action: RelayDeployAction::Apply { blind, .. },
            } => assert_eq!(blind, None),
            _ => panic!("应解析为 relay-deploy apply"),
        }
    }

    #[test]
    fn relay_self_hosted_blind_defaults_true_and_can_be_disabled() {
        let parse = |args: &[&str]| -> bool {
            let cli = Cli::try_parse_from(args).unwrap();
            match cli.command {
                Command::RelayDeploy {
                    action: RelayDeployAction::SelfHosted { blind, .. },
                } => blind,
                _ => panic!("应解析为 relay-deploy self-hosted"),
            }
        };
        assert!(
            parse(&[
                "mobihop",
                "relay-deploy",
                "self-hosted",
                "--public-addr",
                "203.0.113.10",
            ]),
            "缺省应为盲中继"
        );
        assert!(
            parse(&[
                "mobihop",
                "relay-deploy",
                "self-hosted",
                "--public-addr",
                "203.0.113.10",
                "--blind",
            ]),
            "裸 --blind 仍为 true"
        );
        assert!(
            !parse(&[
                "mobihop",
                "relay-deploy",
                "self-hosted",
                "--public-addr",
                "203.0.113.10",
                "--blind",
                "false",
            ]),
            "--blind false 应能关闭盲中继"
        );
    }

    #[test]
    fn command_uses_json_routes_tracing_to_stderr_when_json_enabled() {
        let json_cases = [
            vec!["mobihop", "status", "--json"],
            vec!["mobihop", "peers", "--json"],
            vec!["mobihop", "routes", "--json"],
            vec!["mobihop", "paths", "--json"],
            vec!["mobihop", "plugin", "list", "--json"],
            vec!["mobihop", "plugin", "inspect", "mhop-plugin.toml", "--json"],
            vec!["mobihop", "plugin", "hash", ".", "--json"],
            vec![
                "mobihop",
                "update",
                "verify",
                "--manifest",
                "m.json",
                "--pubkey",
                "0000000000000000000000000000000000000000000000000000000000000000",
                "--json",
            ],
        ];
        for args in json_cases {
            let cli = Cli::try_parse_from(args.clone()).unwrap();
            assert!(
                command_uses_json(&cli.command),
                "expected json=true for {args:?}"
            );
        }

        let plain_cases = [
            vec!["mobihop", "status"],
            vec!["mobihop", "peers"],
            vec!["mobihop", "routes"],
            vec!["mobihop", "paths"],
            vec!["mobihop", "plugin", "list"],
            vec!["mobihop", "plugin", "inspect", "mhop-plugin.toml"],
            vec!["mobihop", "plugin", "hash", "."],
        ];
        for args in plain_cases {
            let cli = Cli::try_parse_from(args.clone()).unwrap();
            assert!(
                !command_uses_json(&cli.command),
                "expected json=false for {args:?}"
            );
        }
    }
}
