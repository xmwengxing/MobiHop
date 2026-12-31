//! Android 节点运行时托管：迁移旧密钥、初始化 `node.toml`、拉起 `mobihop-node`
//! 与 `mhop-rpc`，以及安全管理 `SwappableTun` 与 TUN fd 生命周期。

use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use mobihop_dataplane::{SwappableTun, TunDevice};
use mobihop_node::config::Config;
use mobihop_node::{node, NodeLaunchOptions};
use serde_json::{json, Value};

use crate::facts::PlatformFacts;

const IDENTITY_FILE: &str = "node-identity.key";
const TUNNEL_FILE: &str = "node-tunnel.key";
const CONFIG_FILE: &str = "node.toml";
const SECRET_KEY_LEN: usize = 32;
const READY_TIMEOUT: Duration = Duration::from_secs(15);

static NEXT_HANDLE: AtomicU64 = AtomicU64::new(1);

fn registry() -> &'static Mutex<HashMap<u64, Arc<RunningNode>>> {
    static MAP: OnceLock<Mutex<HashMap<u64, Arc<RunningNode>>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

pub struct RunningNode {
    pub handle: u64,
    pub data_dir: PathBuf,
    pub node_id: String,
    pub api_addr: SocketAddr,
    pub udp_addr: SocketAddr,
    pub rt_handle: tokio::runtime::Handle,
    pub tun: Arc<SwappableTun>,
    pub facts: PlatformFacts,
    shutdown_tx: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    thread: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl RunningNode {
    pub fn token(&self) -> Result<String, String> {
        let _ = mhop_rpc::TokenAuth::load_or_generate(&self.data_dir)
            .map_err(|e| format!("读取控制 API 令牌失败: {e}"))?;
        let raw = std::fs::read_to_string(mhop_rpc::TokenAuth::path(&self.data_dir))
            .map_err(|e| format!("读取控制 API 令牌文件失败: {e}"))?;
        Ok(raw.trim().to_string())
    }

    pub fn endpoint_json(&self) -> Result<Value, String> {
        let token = self.token()?;
        Ok(json!({
            "ok": true,
            "handle": self.handle,
            "node_id": self.node_id,
            "api_addr": self.api_addr.to_string(),
            "udp_addr": self.udp_addr.to_string(),
            "token": token,
            "tun_attached": self.tun.is_attached(),
        }))
    }
}

/// 迁移旧版 Android 核心（`filesDir/core`）留下的 32 字节私钥，保证重构前后 NodeId 不变。
///
/// 只在目标文件尚不存在、且源文件严格为 32 字节时复制，绝不覆盖已有密钥，也不因损坏旧文件阻断启动。
pub fn migrate_legacy_keys(data_dir: &Path, legacy_dir: Option<&Path>) -> Result<(), String> {
    std::fs::create_dir_all(data_dir).map_err(|e| format!("创建节点数据目录失败: {e}"))?;
    let Some(src_dir) = legacy_dir else {
        return Ok(());
    };
    if src_dir == data_dir || !src_dir.exists() {
        return Ok(());
    }
    for file_name in [IDENTITY_FILE, TUNNEL_FILE] {
        let dst = data_dir.join(file_name);
        if dst.exists() {
            continue;
        }
        let src = src_dir.join(file_name);
        let Ok(bytes) = std::fs::read(&src) else {
            continue;
        };
        if bytes.len() != SECRET_KEY_LEN {
            tracing::warn!(
                path = %src.display(),
                len = bytes.len(),
                "跳过损坏的旧版密钥文件（长度非 32 字节）"
            );
            continue;
        }
        write_private(&dst, &bytes)?;
        tracing::info!(
            file = file_name,
            "已从旧版数据目录迁移密钥（NodeId 保持不变）"
        );
    }
    Ok(())
}

/// 确保 `data_dir/node.toml` 存在且可启动控制 API（未入网时以空闲状态启动）。
pub fn ensure_node_config(data_dir: &Path) -> Result<(Config, PathBuf), String> {
    std::fs::create_dir_all(data_dir).map_err(|e| format!("创建节点数据目录失败: {e}"))?;
    let config_path = data_dir.join(CONFIG_FILE);
    if !config_path.exists() {
        let default_toml = default_android_toml(data_dir);
        write_private(&config_path, default_toml.as_bytes())?;
    }
    let mut config = Config::load(&config_path).map_err(|e| format!("加载配置失败: {e}"))?;
    config.data_dir = data_dir.to_path_buf();
    // 手机控制 API 始终只绑回环地址并强制启用（未配置或被改成非回环时纠正回 127.0.0.1:0）。
    let needs_loopback = config
        .local_api_listen
        .is_none_or(|addr| !addr.ip().is_loopback());
    if needs_loopback {
        config.local_api_listen = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
    }
    // APK 内置的声明式插件目录由 Kotlin 在启动节点前从 assets 释放到
    // `<data_dir>/bundled-plugins`。仅在配置尚未显式指定时自动发现，
    // 目录中必须存在 catalog.json；不覆盖用户/测试显式配置的目录。
    if config.bundled_plugins_dir.is_none() {
        let bundled = data_dir.join("bundled-plugins");
        if bundled.join("catalog.json").is_file() {
            config.bundled_plugins_dir = Some(bundled);
        }
    }
    Ok((config, config_path))
}

fn default_android_toml(data_dir: &Path) -> String {
    let dir_escaped = toml_escape_string(&data_dir.display().to_string());
    format!(
        r#"network_name = ""
psk = ""
listen = "[::]:0"
listen_dual = true
virtual_ipv4 = "10.77.0.1/24"
virtual_ipv4_auto = true
interface_name = "tun0"
local_api_listen = "127.0.0.1:0"
data_dir = {dir_escaped}
"#
    )
}

/// 生成 TOML 基本字符串字面量（带引号）。
///
/// TOML 的**字面量字符串**（单引号）不支持 `''` 转义，路径里一旦出现 `'`
/// 就会写出损坏的 `node.toml`；这里统一改用基本字符串并转义反斜杠、引号与控制字符。
fn toml_escape_string(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('"');
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("创建父目录失败: {e}"))?;
    }
    let tmp = path.with_extension("tmp");
    let _ = std::fs::remove_file(&tmp);
    let write_res = (|| -> std::io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.create(true).write(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp)?;
        file.write_all(bytes)?;
        file.flush()?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp, path)
    })();
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("写入 {} 失败: {err}", path.display()));
    }
    Ok(())
}

/// 启动托管节点（无初始 TUN；通过 [`attach_tun`] 挂载或替换 `VpnService` fd）。
pub fn start_node(
    data_dir: &Path,
    legacy_dir: Option<&Path>,
    initial_facts_json: Option<&str>,
) -> Result<Arc<RunningNode>, String> {
    init_tracing();
    migrate_legacy_keys(data_dir, legacy_dir)?;
    let (config, config_path) = ensure_node_config(data_dir)?;

    let facts = PlatformFacts::new();
    if let Some(raw) = initial_facts_json.filter(|s| !s.trim().is_empty()) {
        facts.update_from_json(raw)?;
    }
    // 邀请链接定位本机可达 IPv4 等全局网络查询走注入快照；Android 无 `ip` 命令可执行。
    let provider_facts = facts.clone();
    let _ = mobihop_node::network::install_host_snapshot_provider(Arc::new(move || {
        provider_facts.snapshot()
    }));

    let swappable_tun = Arc::new(SwappableTun::new(None, "tun0"));
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();

    let host_subnets_facts = facts.clone();
    let host_snapshot_facts = facts.clone();
    let tun_for_node: Arc<dyn TunDevice> = swappable_tun.clone();

    let (err_tx, err_rx) = std::sync::mpsc::channel::<String>();
    let (handle_tx, handle_rx) = std::sync::mpsc::channel::<tokio::runtime::Handle>();
    let thread = std::thread::Builder::new()
        .name("mhop-android-node".into())
        .spawn(move || {
            let rt = match tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .worker_threads(2)
                .thread_name("mhop-tokio")
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    let _ = err_tx.send(format!("创建 Tokio 运行时失败: {e}"));
                    return;
                }
            };
            let _ = handle_tx.send(rt.handle().clone());
            let options = NodeLaunchOptions {
                external_tun: Some(tun_for_node),
                skip_platform_configure: true,
                ready_tx: Some(ready_tx),
                host_subnets: Some(Arc::new(move || host_subnets_facts.host_subnets())),
                host_snapshot: Some(Arc::new(move || host_snapshot_facts.snapshot())),
            };
            let result = rt.block_on(node::run_with_options(
                config,
                Some(config_path),
                async move {
                    let _ = shutdown_rx.await;
                },
                options,
            ));
            if let Err(e) = result {
                tracing::error!(error = %e, "Android 托管节点异常退出");
                let _ = err_tx.send(format!("节点启动失败: {e}"));
            }
            rt.shutdown_timeout(Duration::from_secs(2));
        })
        .map_err(|e| format!("创建节点线程失败: {e}"))?;

    let started = (|| -> Result<_, String> {
        let ready = wait_ready(ready_rx, err_rx)?;
        let rt_handle = handle_rx
            .recv_timeout(Duration::from_secs(2))
            .map_err(|_| "获取节点 Tokio 运行时句柄失败".to_string())?;
        let api_addr = ready
            .api_addr
            .ok_or_else(|| "节点未绑定本地控制 API 地址".to_string())?;
        Ok((ready, rt_handle, api_addr))
    })();
    let (ready, rt_handle, api_addr) = match started {
        Ok(started) => started,
        Err(err) => {
            // 节点线程可能仍在启动或已就绪但缺 API 地址：先告知停机并回收线程，
            // 确保数据目录锁与监听端口在返回错误前已释放，调用方可以立即重试。
            let _ = shutdown_tx.send(());
            let _ = thread.join();
            return Err(err);
        }
    };
    let handle = NEXT_HANDLE.fetch_add(1, Ordering::Relaxed);
    let running = Arc::new(RunningNode {
        handle,
        data_dir: data_dir.to_path_buf(),
        node_id: ready.node_id.to_string(),
        api_addr,
        udp_addr: ready.udp_addr,
        rt_handle,
        tun: swappable_tun,
        facts,
        shutdown_tx: Mutex::new(Some(shutdown_tx)),
        thread: Mutex::new(Some(thread)),
    });
    registry()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(handle, running.clone());
    Ok(running)
}

fn wait_ready(
    mut ready_rx: tokio::sync::oneshot::Receiver<mobihop_node::NodeReadyInfo>,
    err_rx: std::sync::mpsc::Receiver<String>,
) -> Result<mobihop_node::NodeReadyInfo, String> {
    let deadline = std::time::Instant::now() + READY_TIMEOUT;
    loop {
        match ready_rx.try_recv() {
            Ok(info) => return Ok(info),
            Err(tokio::sync::oneshot::error::TryRecvError::Closed) => {
                if let Ok(err) = err_rx.try_recv() {
                    return Err(err);
                }
                return Err("节点在就绪前退出".into());
            }
            Err(tokio::sync::oneshot::error::TryRecvError::Empty) => {}
        }
        if let Ok(err) = err_rx.try_recv() {
            return Err(err);
        }
        if std::time::Instant::now() >= deadline {
            return Err(format!("等待节点就绪超时（{}s）", READY_TIMEOUT.as_secs()));
        }
        std::thread::sleep(Duration::from_millis(15));
    }
}

pub fn get_node(handle: u64) -> Option<Arc<RunningNode>> {
    registry()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&handle)
        .cloned()
}

/// 当前是否仍有托管节点在运行（用于决定是否可以清空全局 `VpnService.protect` 回调）。
pub fn has_running_nodes() -> bool {
    !registry()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .is_empty()
}

/// 挂载或热替换 TUN fd（Unix/Android）。
///
/// # Safety
///
/// `fd` 必须是由 Java `ParcelFileDescriptor.detachFd()` 独占移交的有效 TUN 描述符；
/// 无论句柄不存在、fd 非法还是 `FdTun::new` 失败，本函数都保证关闭合法 fd，绝不泄漏。
#[cfg(unix)]
pub unsafe fn attach_tun(handle: u64, fd: i32, name: &str, mtu: u16) -> Result<(), String> {
    use mobihop_dataplane::FdTun;
    use std::os::unix::io::{FromRawFd, OwnedFd};

    if fd < 0 {
        return Err(format!("非法 TUN 描述符: {fd}"));
    }
    let Some(node) = get_node(handle) else {
        // SAFETY: fd 由调用方移交，句柄无效时必须由原生层立即关闭，防止泄漏。
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        drop(owned);
        return Err("节点未运行（无效句柄）".into());
    };
    let mtu = mtu.clamp(576, mobihop_dataplane::MAX_PLAINTEXT as u16);
    let iface_name = if name.trim().is_empty() {
        "tun0"
    } else {
        name.trim()
    };
    // FdTun::new 内部调用 tokio::io::unix::AsyncFd::register，必须在节点 Tokio reactor
    // 上下文内执行；JNI 线程本身没有 Tokio runtime。
    let _reactor = node.rt_handle.enter();
    // SAFETY: fd 所有权由上层独占移交；FdTun::new 失败路径也会释放 OwnedFd。
    let tun = unsafe { FdTun::new(fd, iface_name, mtu) }
        .map_err(|e| format!("接管 TUN 描述符失败: {e}"))?;
    node.tun.replace(Some(Arc::new(tun)));
    Ok(())
}

/// 暂存摘除当前 TUN（不停止节点与控制 API，供 `onRevoke` 或重建过渡使用）。
pub fn detach_tun(handle: u64) -> Result<(), String> {
    let node = get_node(handle).ok_or_else(|| "节点未运行（无效句柄）".to_string())?;
    node.tun.replace(None);
    Ok(())
}

/// 推送最新物理网卡/地址快照到运行中节点。
pub fn update_platform_facts(handle: u64, raw_json: &str) -> Result<(usize, usize), String> {
    let node = get_node(handle).ok_or_else(|| "节点未运行（无效句柄）".to_string())?;
    node.facts.update_from_json(raw_json)
}

/// 停止托管节点、释放 TUN 并回收线程。
pub fn stop_node(handle: u64) -> Result<(), String> {
    let node = registry()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&handle)
        .ok_or_else(|| "节点未运行（无效句柄）".to_string())?;

    node.tun.close();
    if let Some(tx) = node
        .shutdown_tx
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
    {
        let _ = tx.send(());
    }
    if let Some(thread) = node.thread.lock().unwrap_or_else(|e| e.into_inner()).take() {
        let _ = thread.join();
    }
    Ok(())
}

fn init_tracing() {
    static ONCE: OnceLock<()> = OnceLock::new();
    ONCE.get_or_init(|| {
        let filter = tracing_subscriber::EnvFilter::try_from_default_env()
            .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
        let _ = tracing_subscriber::fmt().with_env_filter(filter).try_init();
    });
}
