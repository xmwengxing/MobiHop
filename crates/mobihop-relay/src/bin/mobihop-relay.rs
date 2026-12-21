//! MobiHop 专用中继服务器 CLI（M6 生产入口）。
//!
//! 解析参数后调用 [`mobihop_relay::run_relay`] **真实起服**：绑定 UDP socket、
//! 安装入站准入钩子、驱动 RelayMgmt 状态机、周期清理过期会话；`ctrl_c` 停机。
//! 令牌只在配置回显时以长度形式出现，绝不打印明文。
//!
//! 刻意不引入 clap：用 `std::env::args` 手工解析，依赖面最小。

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use mobihop_crypto::identity::IdentityKey;
use mobihop_relay::{
    load_keys, load_or_generate_keys, run_relay, RelayConfig, RelayMode, RelaySeed, RelayServer,
    RelayServerConfig, RelayWsListen, MIN_TOKEN_LEN, RELAY_PROFILE,
};

const USAGE: &str = "\
用法: mobihop-relay [选项]

  模式（二选一，默认令牌中继）:
  --relay-only                 零知识公共盲中继（ADR-0009）：按房间标签转发密文，
                               不需要也不接受 --token；不持有用户网络秘密 / 无 TUN / 无 Agent
  令牌中继额外要求:
  --token <TOKEN>              准入令牌（令牌模式必填，至少 8 字节；回显时脱敏）

  通用选项:
  --listen <ADDR>              UDP 监听地址，默认 0.0.0.0:52018
  --tcp-listen <ADDR>          可选 TCP 入站监听地址（与 UDP 同端口或独立端口；令牌/盲中继均支持）
  --data-dir <DIR>             密钥持久化目录，默认 ./mobihop-relay-data
  --seed <ADDR>=<NODE_ID>      静态邻居，可重复；NODE_ID 为 16 位十六进制
  --ws-listen <ADDR>           （P4.1）额外监听 WSS 入站，可重复；UDP 被阻断的节点用它拨号
  --ws-cert <PATH>             WSS 证书链（PEM，运维自备；与 --ws-key 成对出现）
  --ws-key <PATH>              WSS 私钥（PEM，运维自备）
  --window-ms <N>              配额滑动窗口长度，默认 1000
  --max-bytes <N>              每节点窗口内最大字节数，默认 1048576
  --max-packets <N>            每节点窗口内最大包数，默认 10000（盲中继默认 2000）
  --heartbeat-timeout-ms <N>   心跳超时（毫秒），默认 30000
  --max-sessions <N>           最大活跃会话数，默认 1024（盲中继默认 4096）
  盲中继专属:
  --room-max-bytes <N>         每房间窗口内最大字节数，默认 1048576
  --room-max-packets <N>       每房间窗口内最大包数，默认 2000
  --max-sessions-per-room <N>  单房间会话上限，默认 256
  --max-rooms <N>              房间数量上限，默认 256（扩容方式：多实例分片）
  --dedup-window-ms <N>        (src,counter,payload) 去重窗口，默认 2000
  -h, --help                   显示本帮助

  只初始化（不启动服务）:
  --init                       生成（或复用）身份密钥，打印 NodeId 与可粘贴的节点侧配置；
                                令牌模式下同时生成准入令牌并存到 data_dir/relay.token（0600）
  --print-node-id              只打印已有 data_dir 里的中继 NodeId，不改动任何文件
  --public-addr <HOST:PORT>    与 --init 搭配：把对外地址一并打印（云服务器公网 IP:端口）

示例:
  # 令牌中继（M6）
  mobihop-relay --listen 0.0.0.0:52018 --token my-secret-token \\
      --data-dir ./relay-data --seed 198.51.100.7:52018=0102030405060708
  # 公共盲中继（P2.2，双端无公网 IP 时首次组网）
  mobihop-relay --relay-only --listen 0.0.0.0:52018 --data-dir ./relay-data
  # UDP 被阻断环境：令牌中继同时开 WSS 入站（节点用 seed.ws + ws_only 拨号）
  mobihop-relay --listen 0.0.0.0:52018 --token my-secret-token \\
      --ws-listen 0.0.0.0:8443 --ws-cert ./cert.pem --ws-key ./key.pem
  # 云服务器首次初始化（令牌自动生成，打印 NodeId / 地址 / [[relays]] 片段）
  mobihop-relay --init --public-addr 203.0.113.10:52018 \\
      --data-dir /var/lib/mobihop-relay
  # 之后随时查 NodeId（只读，不生成新身份）
  mobihop-relay --print-node-id --data-dir /var/lib/mobihop-relay
";

enum ParseOutcome {
    Help,
    /// 装箱：`RelayServerConfig` 远大于 `Help`，不装箱会触发
    /// `clippy::large_enum_variant`（且有栈上大对象拷贝的额外开销）。
    Run(Box<RelayServerConfig>),
    /// `--init`：生成/复用身份与令牌并打印可粘贴配置，不启动服务。
    Init(InitOptions),
    /// `--print-node-id`：只读已有身份，打印 NodeId。
    PrintNodeId {
        data_dir: PathBuf,
    },
}

/// `--init` 的输入。只保留与初始化有关的三项：身份目录、监听地址、对外地址。
struct InitOptions {
    data_dir: PathBuf,
    listen: SocketAddr,
    /// `--relay-only`：零知识盲中继，不生成也不接受令牌。
    blind: bool,
    /// 显式传入的令牌；为空则复用 `data_dir/relay.token`，再为空则自动生成。
    token: Option<String>,
    /// 云服务器公网地址（`host:port`），仅用于打印节点侧配置。
    public_addr: Option<String>,
}

fn next_value<'a>(args: &'a [String], i: usize, flag: &str) -> Result<&'a str, String> {
    args.get(i + 1)
        .map(String::as_str)
        .ok_or_else(|| format!("{flag} 缺少取值"))
}

fn parse_u64(args: &[String], i: usize, flag: &str) -> Result<u64, String> {
    let value = next_value(args, i, flag)?;
    value
        .parse::<u64>()
        .map_err(|_| format!("{flag} 需要无符号整数，收到 {value}"))
}

fn parse_usize(args: &[String], i: usize, flag: &str) -> Result<usize, String> {
    let value = next_value(args, i, flag)?;
    value
        .parse::<usize>()
        .map_err(|_| format!("{flag} 需要无符号整数，收到 {value}"))
}

fn parse(args: &[String]) -> Result<ParseOutcome, String> {
    let mut listen = "0.0.0.0:52018".to_string();
    let mut token: Option<String> = None;
    let mut relay_only = false;
    let mut data_dir = PathBuf::from("./mobihop-relay-data");
    let mut seeds: Vec<RelaySeed> = Vec::new();
    let mut window_ms = 1_000u64;
    let mut max_bytes = 1u64 << 20;
    let mut max_packets: Option<u64> = None;
    let mut heartbeat_ms = 30_000u64;
    let mut max_sessions: Option<usize> = None;
    let mut room_max_bytes: Option<u64> = None;
    let mut room_max_packets: Option<u64> = None;
    let mut max_sessions_per_room = 256usize;
    let mut max_rooms = 256usize;
    let mut dedup_window_ms = 2_000u64;
    let mut tcp_listen: Option<SocketAddr> = None;
    let mut ws_listen_addrs: Vec<SocketAddr> = Vec::new();
    let mut ws_cert: Option<PathBuf> = None;
    let mut ws_key: Option<PathBuf> = None;
    let mut init = false;
    let mut print_node_id = false;
    let mut public_addr: Option<String> = None;

    let mut i = 0usize;
    while i < args.len() {
        let flag = args[i].as_str();
        match flag {
            "-h" | "--help" => return Ok(ParseOutcome::Help),
            "--relay-only" => {
                relay_only = true;
                i += 1;
                continue;
            }
            "--listen" => {
                let value = next_value(args, i, flag)?;
                value
                    .parse::<SocketAddr>()
                    .map_err(|_| format!("{flag} 不是合法 SocketAddr: {value}"))?;
                listen = value.to_string();
            }
            "--token" => token = Some(next_value(args, i, flag)?.to_string()),
            "--data-dir" => data_dir = PathBuf::from(next_value(args, i, flag)?),
            "--seed" => {
                let value = next_value(args, i, flag)?;
                seeds.push(RelaySeed::parse(value).map_err(|e| format!("{flag} 解析失败: {e}"))?);
            }
            "--window-ms" => window_ms = parse_u64(args, i, flag)?,
            "--max-bytes" => max_bytes = parse_u64(args, i, flag)?,
            "--max-packets" => max_packets = Some(parse_u64(args, i, flag)?),
            "--heartbeat-timeout-ms" => heartbeat_ms = parse_u64(args, i, flag)?,
            "--max-sessions" => max_sessions = Some(parse_usize(args, i, flag)?),
            "--room-max-bytes" => room_max_bytes = Some(parse_u64(args, i, flag)?),
            "--room-max-packets" => room_max_packets = Some(parse_u64(args, i, flag)?),
            "--max-sessions-per-room" => max_sessions_per_room = parse_usize(args, i, flag)?,
            "--max-rooms" => max_rooms = parse_usize(args, i, flag)?,
            "--dedup-window-ms" => dedup_window_ms = parse_u64(args, i, flag)?,
            "--tcp-listen" => {
                let value = next_value(args, i, flag)?;
                tcp_listen = Some(
                    value
                        .parse::<SocketAddr>()
                        .map_err(|_| format!("{flag} 不是合法 SocketAddr: {value}"))?,
                );
            }
            "--ws-listen" => {
                let value = next_value(args, i, flag)?;
                ws_listen_addrs.push(
                    value
                        .parse::<SocketAddr>()
                        .map_err(|_| format!("{flag} 不是合法 SocketAddr: {value}"))?,
                );
            }
            "--ws-cert" => ws_cert = Some(PathBuf::from(next_value(args, i, flag)?)),
            "--ws-key" => ws_key = Some(PathBuf::from(next_value(args, i, flag)?)),
            "--init" => {
                init = true;
                i += 1;
                continue;
            }
            "--print-node-id" => {
                print_node_id = true;
                i += 1;
                continue;
            }
            "--public-addr" => public_addr = Some(next_value(args, i, flag)?.to_string()),
            other => return Err(format!("未知参数: {other}")),
        }
        i += 2;
    }

    // 只读 / 初始化动作与「起服务」互斥：避免 `--init --listen` 这类误用真的把服务跑起来
    // 或把监听参数丢掉。
    if init && print_node_id {
        return Err("--init 与 --print-node-id 互斥：前者生成身份，后者只读取".into());
    }
    if print_node_id {
        if relay_only || token.is_some() || public_addr.is_some() {
            return Err("--print-node-id 只接受 --data-dir（不启动服务、不写文件）".into());
        }
        return Ok(ParseOutcome::PrintNodeId { data_dir });
    }
    if init {
        if !seeds.is_empty() {
            return Err("--init 不接受 --seed（静态邻居属于节点侧配置，不是中继身份）".into());
        }
        if !ws_listen_addrs.is_empty() || ws_cert.is_some() || ws_key.is_some() {
            return Err(
                "--init 不接受 --ws-*：WSS 入站请在 systemd 的 RELAY_ARGS 里配（证书由运维自备）"
                    .into(),
            );
        }
        let listen = listen
            .parse::<SocketAddr>()
            .map_err(|e| format!("listen 地址非法: {e}"))?;
        return Ok(ParseOutcome::Init(InitOptions {
            data_dir,
            listen,
            blind: relay_only,
            token,
            public_addr,
        }));
    }
    if public_addr.is_some() {
        return Err("--public-addr 仅与 --init 搭配使用".into());
    }

    // P4.1：WSS 入站要求「至少一个监听 + 证书 + 私钥」三者齐备，缺一即拒绝（fail-closed）。
    let ws_listen = match (ws_listen_addrs.is_empty(), ws_cert, ws_key) {
        (true, None, None) => Vec::new(),
        (false, Some(cert), Some(key)) => ws_listen_addrs
            .into_iter()
            .map(|addr| RelayWsListen::new(addr, cert.clone(), key.clone()))
            .collect(),
        (true, _, _) => {
            return Err("--ws-cert / --ws-key 需要配合至少一个 --ws-listen <ADDR>".into())
        }
        (false, _, _) => return Err("--ws-listen 需要同时提供 --ws-cert 与 --ws-key".into()),
    };

    let listen = listen
        .parse::<SocketAddr>()
        .map_err(|e| format!("listen 地址非法: {e}"))?;

    let admission = if relay_only {
        if token.is_some() {
            return Err("--relay-only 与 --token 互斥：盲中继不持有任何准入令牌".into());
        }
        let mut config = RelayConfig::blind()
            .with_window_ms(window_ms)
            .with_max_bytes(max_bytes)
            .with_heartbeat_timeout_ms(heartbeat_ms)
            .with_max_sessions(max_sessions.unwrap_or(4_096))
            .with_max_sessions_per_room(max_sessions_per_room)
            .with_max_rooms(max_rooms)
            .with_dedup_window_ms(dedup_window_ms);
        if let Some(n) = room_max_bytes {
            config = config.with_room_max_bytes(n);
        }
        if let Some(n) = room_max_packets {
            config = config.with_room_max_packets(n);
        }
        if let Some(n) = max_packets {
            config = config.with_max_packets(n);
        }
        config
    } else {
        let Some(token) = token else {
            return Err("令牌中继必须提供 --token <令牌>（公共盲中继请用 --relay-only）".into());
        };
        RelayConfig::new(token)
            .with_window_ms(window_ms)
            .with_max_bytes(max_bytes)
            .with_max_packets(max_packets.unwrap_or(10_000))
            .with_heartbeat_timeout_ms(heartbeat_ms)
            .with_max_sessions(max_sessions.unwrap_or(1_024))
    };
    let config = RelayServerConfig {
        listen,
        data_dir,
        seeds,
        admission,
        tcp_listen,
        ws_listen,
    };
    if let Err(e) = config.validate() {
        return Err(e.to_string());
    }
    Ok(ParseOutcome::Run(Box::new(config)))
}

fn print_options(config: &RelayServerConfig) {
    let c = &config.admission;
    match c.mode() {
        RelayMode::Blind => println!("MobiHop 零知识公共盲中继（ADR-0009 / --relay-only）"),
        RelayMode::Token => println!("MobiHop 专用中继服务器（M6）"),
    }
    println!("  profile              : {RELAY_PROFILE}");
    println!("  mode                 : {:?}", c.mode());
    println!("  listen               : {}", config.listen);
    println!(
        "  tcp_listen           : {}",
        config
            .tcp_listen
            .map(|addr| addr.to_string())
            .unwrap_or_else(|| "<none>".to_string())
    );
    println!("  data_dir             : {}", config.data_dir.display());
    if c.mode() == RelayMode::Token {
        println!(
            "  token                : <redacted>, {} bytes",
            c.token_len()
        );
    } else {
        println!("  token                : <none>（零知识：不持有任何网络口令 / 密钥）");
        println!("  max_rooms            : {}", c.max_rooms);
        println!("  max_sessions_per_room: {}", c.max_sessions_per_room);
        println!("  room_max_bytes       : {}", c.room_max_bytes_per_window);
        println!("  room_max_packets     : {}", c.room_max_packets_per_window);
        println!("  dedup_window_ms      : {}", c.dedup_window_ms);
    }
    println!("  seeds                : {}", config.seeds.len());
    println!(
        "  ws_listen            : {}",
        if config.ws_listen.is_empty() {
            "<none>".to_string()
        } else {
            config
                .ws_listen
                .iter()
                .map(|w| w.addr.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        }
    );
    println!("  window_ms            : {}", c.window_ms);
    println!("  max_bytes_per_window : {}", c.max_bytes_per_window);
    println!("  max_packets_per_win  : {}", c.max_packets_per_window);
    println!("  heartbeat_timeout_ms : {}", c.heartbeat_timeout_ms);
    println!("  max_sessions         : {}", c.max_sessions);
}

/// P2.10：**必须**初始化 tracing —— 此前专用中继没有任何 subscriber，
/// 全部 `tracing::info!`（心跳摘除、帧统计、准入告警）都被静默丢弃，
/// 排障时中继侧完全不可观测。级别由 `RUST_LOG` 控制，默认 info。
fn init_tracing() {
    use tracing_subscriber::{fmt, EnvFilter};
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = fmt().with_env_filter(filter).with_target(true).try_init();
}

#[tokio::main]
async fn main() -> ExitCode {
    init_tracing();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let config = match parse(&args) {
        Ok(ParseOutcome::Help) => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Ok(ParseOutcome::Run(config)) => *config,
        Ok(ParseOutcome::Init(opts)) => return run_init(&opts),
        Ok(ParseOutcome::PrintNodeId { data_dir }) => return run_print_node_id(&data_dir),
        Err(msg) => {
            eprintln!("参数错误: {msg}");
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    let blind = config.admission.is_blind();
    print_options(&config);
    println!("按 Ctrl-C 停止中继。");

    let shutdown = async {
        if let Err(e) = tokio::signal::ctrl_c().await {
            eprintln!("ctrl_c 监听失败: {e}");
        }
    };

    if blind {
        // 盲中继：每 10s 打印**按房间聚合**的统计（stdout，供运维观测；只出标签前 4 字节）。
        let server = match RelayServer::start(config).await {
            Ok(server) => server,
            Err(e) => {
                eprintln!("中继服务异常: {e}");
                return ExitCode::FAILURE;
            }
        };
        let stats = async {
            let mut tick = tokio::time::interval(Duration::from_secs(10));
            loop {
                tick.tick().await;
                print_room_stats(&server);
            }
        };
        tokio::select! {
            _ = shutdown => {}
            _ = stats => {}
        }
        server.shutdown().await;
    } else if let Err(e) = run_relay(config, shutdown).await {
        eprintln!("中继服务异常: {e}");
        return ExitCode::FAILURE;
    }
    println!("专用中继已停机。");
    ExitCode::SUCCESS
}

/// `--init` 自动生成的令牌存这里，供后续重跑 `--init` 复用。
///
/// 为什么要落盘：中继启动只认 `--token`，如果每次 `--init` 都重新随机生成，
/// 重跑一次就会把已经发出去的节点配置全部作废（“重启一下中继，所有客户端恒 AuthReject”）。
const TOKEN_FILE: &str = "relay.token";

/// 令牌文件权限收紧为 0600（Unix）。Windows 下为空实现，与 `keystore` 的边界一致。
fn harden_secret(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    let _ = path;
}

fn read_token_file(data_dir: &Path) -> Option<String> {
    std::fs::read_to_string(data_dir.join(TOKEN_FILE))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn write_token_file(data_dir: &Path, token: &str) -> Result<(), String> {
    use std::io::Write;
    let path = data_dir.join(TOKEN_FILE);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    // Unix 下创建时即 0600：不经过「按 umask 创建 → chmod」之间可能短暂可读的窗口。
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(&path)
        .map_err(|e| format!("写入 {} 失败: {e}", path.display()))?;
    file.write_all(format!("{token}\n").as_bytes())
        .map_err(|e| format!("写入 {} 失败: {e}", path.display()))?;
    file.sync_all()
        .map_err(|e| format!("写入 {} 失败: {e}", path.display()))?;
    harden_secret(&path);
    Ok(())
}

/// 生成准入令牌：32 字节 CSPRNG 种子的 BLAKE3 摘要取前 24 字节（48 hex）。
///
/// 本 crate 刻意不引入新的随机数依赖（见 `Cargo.toml` 的依赖纪律），
/// 因此借用 `mobihop-crypto` 的 `IdentityKey::generate()`（OsRng）作为熵源；
/// 种子本身既不打印也不落盘，输出只是它的哈希。
fn generate_token() -> String {
    let seed = IdentityKey::generate().to_bytes();
    blake3::hash(&seed).as_bytes()[..24]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// `--print-node-id`：只读已有身份。目录里没有密钥时报错，**不生成**新身份。
fn run_print_node_id(data_dir: &Path) -> ExitCode {
    match load_keys(data_dir) {
        Ok((identity, _tunnel)) => {
            println!("{}", identity.node_id());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("读取中继身份失败: {e}");
            ExitCode::FAILURE
        }
    }
}

/// 令牌来源：决定输出里到底说「你给的」「沿用的」还是「新生成的」。
#[derive(Clone, Copy, PartialEq, Eq)]
enum TokenSource {
    Explicit,
    Reused,
    Generated,
}

impl TokenSource {
    fn label(self) -> &'static str {
        match self {
            Self::Explicit => "使用 --token 指定的令牌",
            Self::Reused => "沿用已有令牌",
            Self::Generated => "本次自动生成",
        }
    }
}

/// 决定令牌：显式 `--token` > `data_dir/relay.token` > 新生成。
///
/// 成功后令牌一定已落盘（0600），保证「重跑 `--init` 不换令牌」。
fn resolve_init_token(opts: &InitOptions) -> Result<(String, TokenSource), String> {
    if let Some(token) = opts
        .token
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty())
    {
        if token.len() < MIN_TOKEN_LEN {
            return Err(format!("--token 至少 {MIN_TOKEN_LEN} 字节"));
        }
        write_token_file(&opts.data_dir, token)?;
        return Ok((token.to_string(), TokenSource::Explicit));
    }
    if let Some(existing) = read_token_file(&opts.data_dir) {
        if existing.len() >= MIN_TOKEN_LEN {
            return Ok((existing, TokenSource::Reused));
        }
    }
    let token = generate_token();
    write_token_file(&opts.data_dir, &token)?;
    Ok((token, TokenSource::Generated))
}

/// `--init`：生成/复用身份与令牌，打印 NodeId 与可直接粘贴的节点侧配置。
///
/// 输出格式是**契约**：`MOBIHOP_RELAY_NODE_ID=` / `MOBIHOP_RELAY_ADDR=` /
/// `MOBIHOP_RELAY_TOKEN=` 三行被 客户端面板的「粘贴部署输出回填」直接解析，
/// 改动前缀会让部署闭环断掉。
fn run_init(opts: &InitOptions) -> ExitCode {
    let (identity, _tunnel) = match load_or_generate_keys(&opts.data_dir) {
        Ok(keys) => keys,
        Err(e) => {
            eprintln!("初始化失败: {e}");
            return ExitCode::FAILURE;
        }
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&opts.data_dir, std::fs::Permissions::from_mode(0o700));
    }
    let node_id = identity.node_id().to_string();

    let mut token_source = None;
    let token = if opts.blind {
        None
    } else {
        match resolve_init_token(opts) {
            Ok((token, source)) => {
                token_source = Some(source);
                Some(token)
            }
            Err(e) => {
                eprintln!("初始化失败: {e}");
                return ExitCode::FAILURE;
            }
        }
    };

    let mode_label = if opts.blind {
        "零知识盲中继（--relay-only）"
    } else {
        "令牌中继"
    };
    let addr_display = opts
        .public_addr
        .clone()
        .unwrap_or_else(|| format!("<服务器公网 IP>:{}", opts.listen.port()));

    println!("MobiHop 中继初始化完成（--init）");
    println!();
    println!("  data_dir : {}", opts.data_dir.display());
    println!("  mode     : {mode_label}");
    println!("  listen   : {}", opts.listen);
    if opts.public_addr.is_some() {
        println!("  public   : {addr_display}");
    }
    if let (Some(_), Some(source)) = (&token, token_source) {
        let perm_note = if cfg!(unix) {
            "0600"
        } else {
            "Unix 0600；Windows 未收紧 ACL，请在部署层限制目录访问"
        };
        println!(
            "  token    : 已写入 {}/{}（{}，{}）",
            opts.data_dir.display(),
            TOKEN_FILE,
            perm_note,
            source.label()
        );
    }
    println!();
    println!("把下面几行带回客户端（「服务器中继 → 粘贴部署输出回填」直接解析）：");
    println!();
    println!("MOBIHOP_RELAY_NODE_ID={node_id}");
    if opts.public_addr.is_some() {
        println!("MOBIHOP_RELAY_ADDR={addr_display}");
    } else {
        println!(
            "# 未给 --public-addr：节点侧 addr 请填 <服务器公网 IP>:{}（云服务器需在安全组放行该 UDP 端口）",
            opts.listen.port()
        );
    }
    if let Some(token) = &token {
        println!("MOBIHOP_RELAY_TOKEN={token}");
    }
    println!();
    println!("节点侧配置（node.toml，每个要经它兜底的节点各一份）：");
    println!();
    println!("[[relays]]");
    println!("node_id = \"{node_id}\"");
    println!("addr    = \"{addr_display}\"");
    if let Some(token) = &token {
        println!("token   = \"{token}\"");
    } else {
        println!("blind   = true            # 盲中继：不写 token");
    }
    println!();
    println!("起服务（Linux + systemd；deploy/install-relay.sh 会把这些步骤一次做完）：");
    println!();
    println!("  sudo install -m 0755 mobihop-relay /usr/local/bin/mobihop-relay");
    println!("  sudo install -d -m 0700 {}", opts.data_dir.display());
    println!("  sudo cp deploy/mobihop-relay.service /etc/systemd/system/");
    println!("  sudo systemctl daemon-reload && sudo systemctl enable --now mobihop-relay");
    println!();
    println!("之后随时查 NodeId（只读，不会生成新身份）：");
    println!(
        "  mobihop-relay --print-node-id --data-dir {}",
        opts.data_dir.display()
    );
    if token_source == Some(TokenSource::Generated) {
        println!();
        println!("⚠️ 令牌只在本终端显示这一次，副本在 data_dir 的令牌文件里（0600）；");
        println!("   把它填进客户端后请勿粘贴到公开渠道。");
    }
    ExitCode::SUCCESS
}

/// 打印盲中继按房间聚合的统计（**不输出完整 room_tag / 任何载荷**）。
fn print_room_stats(server: &RelayServer) {
    for (
        tag,
        ingress_dropped,
        relay_entry,
        relay_ttl,
        relay_no_route,
        relay_forwarded,
        send_no_route,
        send_link_error,
    ) in server.room_router_stats()
    {
        println!(
            "[stats] room={tag}… router ingress_dropped={ingress_dropped} relay_entry={relay_entry} ttl_drop={relay_ttl} fwd={relay_forwarded} no_route={relay_no_route} send_no_route={send_no_route} link_err={send_link_error}"
        );
    }
    // K13：全局拒绝分类。盲模式下限速/去重/跨房间拒绝都落在房间计数里，
    // 只有总数时看不出「为什么掉」，这里把分类一次打全。
    let g = server.snapshot();
    println!(
        "[stats] reject parse={} not_authed={} heartbeat={} rate={} dedup={} route={}",
        g.reject_parse,
        g.reject_not_authed,
        g.reject_heartbeat,
        g.reject_rate,
        g.reject_dedup,
        g.reject_route
    );
    let rooms = server.room_snapshots();
    let members: usize = rooms.iter().map(|r| r.active_members).sum();
    let rejected: u64 = rooms.iter().map(|r| r.rejected_packets).sum();
    println!(
        "[stats] rooms={} members={} rejected_packets={}",
        rooms.len(),
        members,
        rejected
    );
    for room in rooms {
        println!(
            "[stats] room={}… members={} rx={}pkt tx={}pkt rejected={} local={} bcast={}",
            room.tag_prefix,
            room.active_members,
            room.rx_packets,
            room.tx_packets,
            room.rejected_packets,
            room.local_packets,
            room.broadcast_packets
        );
        let names = [
            "-", "hs", "gossip", "ping", "data", "punch", "mgmt", "agent", "uprobe", "cred",
            "revoke",
        ];
        let hist: Vec<String> = room
            .type_hist
            .iter()
            .enumerate()
            .filter(|(_, n)| **n > 0)
            .map(|(i, n)| format!("{}={}", names.get(i).copied().unwrap_or("?"), n))
            .collect();
        println!("[stats] room={}… types {}", room.tag_prefix, hist.join(" "));
    }
}
