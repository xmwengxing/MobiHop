//! 本机 `relay-secrets/` 存储契约（Core 只读视图与插件 Companion 共用唯一实现）。
//!
//! 核心保证：
//! - **跨进程互斥**：锁在持久的 `*.json.lock` 哨兵文件句柄上用 OS 文件锁（单次 `try_lock` 快路径 + 内核阻塞队列 `lock` 防饥饿），
//!   进程退出或崩溃由内核自动释放；哨兵文件永不删除，杜绝“删旧锁时误删新锁”的竞态。
//! - **读改写原子串行**：所有修改都在锁内完成「读取现有值 → 修改 → 落盘」，绝不在锁外读完再整份覆盖。
//! - **防损坏静默清空**：文件存在但 JSON 损坏或 schema 版本不支持时返回 `Err`，绝不返回空数组后继续写入；
//!   每次写新内容前把上一份**合法 JSON** 备份到 `.bak`（损坏内容不会覆盖 `.bak`）。
//! - **权限收紧**：Unix 目录 `0700`、临时文件创建即 `0600`；Windows 目录一次性收紧 DACL 并用 `(OI)(CI)` 继承到新文件（创建即受限、无事后改权窗口，原子替换保留临时文件 DACL）。
//! - **版本格式**：列表文件写入 `{ "schemaVersion": 1, "items": [...] }`，同时兼容读取历史裸数组 `[...]`。

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
#[cfg(windows)]
use std::collections::HashSet;
use std::fs::{File, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(windows)]
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::{
    CloudflareAccountSummary, EdgePreferredIpEntry, EdgePreferredIpPolicy,
    EdgePreferredIpStoreSnapshot, SavedRelayRecord, MAX_EDGE_IP_MAX_ENTRIES,
    MIN_EDGE_IP_MAX_ENTRIES,
};

pub const STORE_SCHEMA_VERSION: u32 = 1;
pub const ACCOUNTS_FILE: &str = "relay-accounts.json";
pub const REGISTRY_FILE: &str = "relay-registry.json";
pub const MONITOR_SECRETS_FILE: &str = "monitor-secrets.json";
pub const EDGE_STORE_FILE: &str = "edge-preferred-ips.json";
const LOCK_TIMEOUT: Duration = Duration::from_secs(30);

static TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// 掩码秘密（只留首尾各 4 位，短串完全隐藏）。
pub fn mask_secret(value: &str) -> String {
    let chars: Vec<char> = value.chars().collect();
    if chars.len() <= 12 {
        return "（已隐藏）".to_string();
    }
    let head: String = chars[..4].iter().collect();
    let tail: String = chars[chars.len() - 4..].iter().collect();
    format!("{head}…{tail}（{len} 位）", len = chars.len())
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// 非可逆的令牌指纹（用于区分同账号不同 Token 与幂等键，不可还原令牌本身）。
pub fn token_fingerprint(token: &str) -> String {
    sha256_hex(token.as_bytes())[..16].to_string()
}

fn lock_path_for(path: &Path) -> PathBuf {
    let name = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "store".into());
    path.with_file_name(format!("{name}.lock"))
}

struct OsFileLock {
    file: File,
}

impl Drop for OsFileLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

fn acquire_os_lock(lock_path: &Path) -> Result<OsFileLock, String> {
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(lock_path)
        .map_err(|e| format!("打开台账锁文件失败（{}）：{e}", lock_path.display()))?;

    // 1) 无竞争快路径：单次非阻塞尝试，零额外线程开销。
    match file.try_lock() {
        Ok(()) => return Ok(OsFileLock { file }),
        Err(std::fs::TryLockError::Error(e)) => {
            return Err(format!(
                "获取台账文件锁失败（{}）：{e}",
                lock_path.display()
            ));
        }
        Err(std::fs::TryLockError::WouldBlock) => {}
    }

    // 2) 争用路径：排进 OS 内核阻塞锁队列（内核按排队顺序唤醒，避免 try_lock + sleep 轮询造成
    //    「刚释放锁的线程立刻重抢插队、睡眠线程被反复插队饿过总时限」的非公平饥饿）。
    //    超时兜底：若超时先返回，辅助线程之后拿到锁时 `send` 因接收端已丢弃而失败，错误值带回
    //    `OsFileLock` 并立即 Drop（显式 unlock + 关闭句柄），绝不遗留孤儿锁。
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name("mhop-store-lock-wait".into())
        .spawn(move || {
            let res = match file.lock() {
                Ok(()) => Ok(OsFileLock { file }),
                Err(e) => Err(format!("阻塞获取台账文件锁失败：{e}")),
            };
            let _ = tx.send(res);
        })
        .map_err(|e| format!("启动锁等待线程失败：{e}"))?;

    match rx.recv_timeout(LOCK_TIMEOUT) {
        Ok(Ok(guard)) => Ok(guard),
        Ok(Err(msg)) => Err(format!("{msg}（{}）", lock_path.display())),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Err(format!(
            "等待台账文件锁超时（{}）；请确认没有其它实例长时间占用",
            lock_path.display()
        )),
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            Err(format!("锁等待线程异常退出（{}）", lock_path.display()))
        }
    }
}
fn ensure_private_dir(dir: &Path) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("创建目录失败（{}）：{e}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("设置目录 0700 权限失败（{}）：{e}", dir.display()))?;
    }
    #[cfg(windows)]
    {
        ensure_windows_dir_acl(dir)?;
    }
    Ok(())
}

/// Windows 下当前用户 SID 在进程内只解析一次（避免每次写盘都启动 whoami 子进程）。
#[cfg(windows)]
fn current_user_sid() -> Result<&'static str, String> {
    static SID: OnceLock<Result<String, String>> = OnceLock::new();
    let cached = SID.get_or_init(|| {
        let out = std::process::Command::new("whoami")
            .arg("/user")
            .output()
            .map_err(|e| format!("运行 whoami 失败：{e}"))?;
        if !out.status.success() {
            return Err("whoami /user 返回非零退出码".to_string());
        }
        String::from_utf8_lossy(&out.stdout)
            .split_whitespace()
            .find(|t| t.starts_with("S-1-"))
            .map(str::to_string)
            .ok_or_else(|| "未能从 whoami 输出解析用户 SID".to_string())
    });
    match cached {
        Ok(sid) => Ok(sid.as_str()),
        Err(e) => Err(e.clone()),
    }
}

/// 每个目录在当前进程内只执行一次 `icacls`，并用 `(OI)(CI)` 让新建文件**在创建瞬间继承**受限 DACL。
/// 绝不在文件锁内逐文件 spawn `whoami`/`icacls`（那会让每次写盘创建 4 个子进程，并发下把锁拖超时）。
#[cfg(windows)]
fn ensure_windows_dir_acl(dir: &Path) -> Result<(), String> {
    static DONE: OnceLock<Mutex<HashSet<PathBuf>>> = OnceLock::new();
    let set = DONE.get_or_init(|| Mutex::new(HashSet::new()));
    {
        let guard = set.lock().unwrap_or_else(|e| e.into_inner());
        if guard.contains(dir) {
            return Ok(());
        }
    }
    let sid = current_user_sid()?;
    let out = std::process::Command::new("icacls")
        .arg(dir)
        .arg("/inheritance:r")
        .arg("/grant:r")
        .arg(format!("*{sid}:(OI)(CI)F"))
        .arg("*S-1-5-32-544:(OI)(CI)F")
        .arg("*S-1-5-18:(OI)(CI)F")
        .output()
        .map_err(|e| format!("启动 icacls 失败：{e}"))?;
    if !out.status.success() {
        return Err(format!(
            "收紧目录 ACL 失败（{}）：{}",
            dir.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let mut guard = set.lock().unwrap_or_else(|e| e.into_inner());
    guard.insert(dir.to_path_buf());
    Ok(())
}
fn write_temp_and_rename(path: &Path, bytes: &[u8], sync_data: bool) -> std::io::Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let base = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "store.json".into());
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = parent.join(format!(".{base}.{}.{seq}.{nanos}.tmp", std::process::id()));

    let result = (|| -> std::io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(bytes)?;
        if sync_data {
            f.sync_all()?;
        }
        drop(f);
        std::fs::rename(&tmp, path)
    })();

    if let Err(e) = result {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    // Windows：tmp 已在创建时继承受限目录 DACL；Unix：tmp 创建即 0600。rename 保留 tmp 权限。
    #[cfg(unix)]
    if sync_data {
        if let Ok(dir_file) = File::open(parent) {
            let _ = dir_file.sync_all();
        }
    }
    Ok(())
}

/// 写入受限秘密/台账 JSON 文件：先备份上一份合法 JSON 到 `.bak`，再原子替换。
/// 本函数**不加文件锁**（供已持有锁的内部函数调用；外部请走 `update_*` 接口）。
/// 内容完全未变化时直接跳过任何磁盘写入，缩短持锁时间。
fn atomic_write_json_unlocked(path: &Path, body: &[u8]) -> Result<(), String> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    ensure_private_dir(parent)?;

    if let Ok(existing) = std::fs::read(path) {
        if existing == body {
            return Ok(());
        }
        // 只把「合法的 JSON」备份到 .bak；若当前主文件已损坏则绝不覆盖好的备份。
        if serde_json::from_slice::<serde_json::Value>(&existing).is_ok() {
            let bak = path.with_file_name(format!(
                "{}.bak",
                path.file_name()
                    .map(|s| s.to_string_lossy())
                    .unwrap_or_default()
            ));
            write_temp_and_rename(&bak, &existing, false)
                .map_err(|e| format!("写入台账备份失败（{}）：{e}", bak.display()))?;
        }
    }
    write_temp_and_rename(path, body, true)
        .map_err(|e| format!("原子写入文件失败（{}）：{e}", path.display()))
}
#[derive(Serialize)]
struct EnvelopeRef<'a, T: Serialize> {
    #[serde(rename = "schemaVersion")]
    schema_version: u32,
    items: &'a [T],
}

fn decode_list_bytes<T: DeserializeOwned>(bytes: &[u8]) -> Result<Vec<T>, String> {
    let value: serde_json::Value = serde_json::from_slice(bytes)
        .map_err(|e| format!("台账 JSON 损坏（已停止写入以保护原文件）：{e}"))?;
    match value {
        serde_json::Value::Array(arr) => serde_json::from_value(serde_json::Value::Array(arr))
            .map_err(|e| format!("台账数组字段不兼容：{e}")),
        serde_json::Value::Object(map) => {
            let version = map
                .get("schemaVersion")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            if version != u64::from(STORE_SCHEMA_VERSION) {
                return Err(format!(
                    "台账 schemaVersion 不受支持（{}，当前支持 {}）",
                    version, STORE_SCHEMA_VERSION
                ));
            }
            let items = map
                .get("items")
                .cloned()
                .ok_or_else(|| "版本化台账缺少 items 字段".to_string())?;
            serde_json::from_value(items).map_err(|e| format!("台账 items 字段不兼容：{e}"))
        }
        _ => Err("台账 JSON 顶层既不是数组也不是版本化对象".into()),
    }
}

fn read_list_unlocked<T: DeserializeOwned>(path: &Path) -> Result<Vec<T>, String> {
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("读取台账失败（{}）：{e}", path.display())),
    };
    decode_list_bytes(&bytes).map_err(|msg| format!("{}（文件：{}）", msg, path.display()))
}

/// 加跨进程排他锁读取并修改列表：读取、闭包修改、落盘都在同一把锁内完成。
/// 闭包返回 `Err` 或原文件损坏时不写任何字节。
pub fn update_versioned_list<T, F>(path: &Path, mutate: F) -> Result<Vec<T>, String>
where
    T: Serialize + DeserializeOwned,
    F: FnOnce(&mut Vec<T>) -> Result<(), String>,
{
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    ensure_private_dir(parent)?;
    let _guard = acquire_os_lock(&lock_path_for(path))?;
    let mut items: Vec<T> = read_list_unlocked(path)?;
    mutate(&mut items)?;
    let body = serde_json::to_vec_pretty(&EnvelopeRef {
        schema_version: STORE_SCHEMA_VERSION,
        items: &items,
    })
    .map_err(|e| format!("序列化台账失败：{e}"))?;
    atomic_write_json_unlocked(path, &body)?;
    Ok(items)
}

/// 只读列表（不创建目录、不获取写锁；缺失文件返回空数组，损坏返回 `Err`）。
pub fn read_versioned_list<T: DeserializeOwned>(path: &Path) -> Result<Vec<T>, String> {
    read_list_unlocked(path)
}

// ---------------------------------------------------------------------------
// Cloudflare 账号记录
// ---------------------------------------------------------------------------

/// 本地保存的账号记录（snake_case 字段与历史落盘格式一致）。
/// `api_token` 只在受限本地文件与 Companion 内存中出现，Core 读取后应立即转 `to_summary`。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredCfAccount {
    pub id: String,
    pub label: String,
    pub account_id: String,
    pub api_token: String,
    #[serde(default)]
    pub token_fingerprint: String,
    #[serde(default)]
    pub zones: Vec<crate::CloudflareZoneSummary>,
    #[serde(default)]
    pub last_synced_at_ms: u64,
}

impl StoredCfAccount {
    pub fn to_summary(&self) -> CloudflareAccountSummary {
        CloudflareAccountSummary {
            id: self.id.clone(),
            label: self.label.clone(),
            account_id: self.account_id.clone(),
            account_masked: mask_secret(&self.account_id),
            token_masked: mask_secret(&self.api_token),
            zones: self.zones.clone(),
            last_synced_at_ms: self.last_synced_at_ms,
        }
    }
}

/// 新记录账号引用 ID：同账号不同 token 不会互相覆盖（保留 `cf-<前12位>` 前缀可读性）。
pub fn derive_account_store_id(account_id: &str, token: &str) -> String {
    let prefix: String = account_id.chars().take(12).collect();
    format!("cf-{}-{}", prefix, &token_fingerprint(token)[..8])
}

pub fn read_accounts(secret_dir: &Path) -> Result<Vec<StoredCfAccount>, String> {
    read_versioned_list(&secret_dir.join(ACCOUNTS_FILE))
}

pub fn update_accounts<F>(secret_dir: &Path, mutate: F) -> Result<Vec<StoredCfAccount>, String>
where
    F: FnOnce(&mut Vec<StoredCfAccount>) -> Result<(), String>,
{
    update_versioned_list(&secret_dir.join(ACCOUNTS_FILE), mutate)
}

// ---------------------------------------------------------------------------
// 监测秘密（结构化 JSON 存储，不保存 MONITOR_SETUP_TOKEN）
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct MonitorSecretRecord {
    pub domain: String,
    pub worker_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_ref: Option<String>,
    pub worker_url: String,
    pub monitor_token: String,
    #[serde(default)]
    pub monitor_password: String,
    #[serde(default)]
    pub updated_at_ms: u64,
}

pub fn upsert_monitor_secret(secret_dir: &Path, record: MonitorSecretRecord) -> Result<(), String> {
    let key = crate::validate::domain_key(&record.domain);
    update_versioned_list::<MonitorSecretRecord, _>(
        &secret_dir.join(MONITOR_SECRETS_FILE),
        move |items| {
            items.retain(|item| crate::validate::domain_key(&item.domain) != key);
            items.push(record);
            Ok(())
        },
    )?;
    Ok(())
}

pub fn remove_monitor_secrets_for_domain(secret_dir: &Path, domain: &str) -> Result<usize, String> {
    let key = crate::validate::domain_key(domain);
    let mut removed = 0usize;
    update_versioned_list::<MonitorSecretRecord, _>(
        &secret_dir.join(MONITOR_SECRETS_FILE),
        |items| {
            let before = items.len();
            items.retain(|item| crate::validate::domain_key(&item.domain) != key);
            removed = before.saturating_sub(items.len());
            Ok(())
        },
    )?;
    Ok(removed)
}

fn parse_legacy_dotenv(path: &Path) -> Option<(String, Option<String>, String, String)> {
    let content = std::fs::read_to_string(path).ok()?;
    let mut worker_name = None;
    let mut worker_url = None;
    let mut token = None;
    let mut password = None;
    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(v) = line.strip_prefix("WORKER_NAME=") {
            worker_name = Some(v.trim().to_string());
        } else if let Some(v) = line.strip_prefix("WORKER_URL=") {
            worker_url = Some(v.trim().to_string());
        } else if let Some(v) = line.strip_prefix("MONITOR_TOKEN=") {
            // 只取第一次出现的 KEY，防重复行覆盖攻击。
            if token.is_none() {
                token = Some(v.trim().to_string());
            }
        } else if let Some(v) = line.strip_prefix("MONITOR_PASSWORD=") {
            if password.is_none() {
                password = Some(v.trim().to_string());
            }
        }
    }
    let url = worker_url?;
    let tok = token?;
    if url.trim().is_empty() || tok.is_empty() {
        return None;
    }
    Some((url, worker_name, tok, password.unwrap_or_default()))
}

/// 查找完整监测秘密记录（含密码，仅内部使用；不返回给普通 RPC 列表）。
pub fn find_monitor_secret_record(
    secret_dir: &Path,
    domain: &str,
    worker_name: Option<&str>,
) -> Option<MonitorSecretRecord> {
    let host = crate::validate::domain_key(domain);
    if host.is_empty() {
        return None;
    }
    let wanted_worker = worker_name.map(str::trim).filter(|s| !s.is_empty());

    if let Ok(records) =
        read_versioned_list::<MonitorSecretRecord>(&secret_dir.join(MONITOR_SECRETS_FILE))
    {
        for rec in &records {
            if crate::validate::domain_key(&rec.domain) != host
                || rec.monitor_token.is_empty()
                || rec.worker_url.is_empty()
            {
                continue;
            }
            if let Some(wn) = wanted_worker {
                if !rec.worker_name.is_empty() && !rec.worker_name.eq_ignore_ascii_case(wn) {
                    continue;
                }
            }
            return Some(rec.clone());
        }
    }

    // 兼容历史 .env：排序保证确定性，只匹配精确域名；worker_name 与文件内 WORKER_NAME 均非空时必须一致。
    let entries = std::fs::read_dir(secret_dir).ok()?;
    let mut paths: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("env"))
        .collect();
    paths.sort();
    for path in paths {
        if let Some((url, w_name, tok, password)) = parse_legacy_dotenv(&path) {
            if crate::validate::domain_key(&url) != host {
                continue;
            }
            if let (Some(wanted), Some(actual)) =
                (wanted_worker, w_name.as_deref().filter(|s| !s.is_empty()))
            {
                if !actual.eq_ignore_ascii_case(wanted) {
                    continue;
                }
            }
            return Some(MonitorSecretRecord {
                domain: host.clone(),
                worker_name: w_name.unwrap_or_default(),
                account_ref: None,
                worker_url: url,
                monitor_token: tok,
                monitor_password: password,
                updated_at_ms: 0,
            });
        }
    }
    None
}

/// 只取 `(worker_url, monitor_token)` 的安全只读入口（绝不跨域回退）。
pub fn find_monitor_secret_in_dir(
    secret_dir: &Path,
    domain: &str,
    worker_name: Option<&str>,
) -> Option<(String, String)> {
    find_monitor_secret_record(secret_dir, domain, worker_name)
        .map(|r| (r.worker_url, r.monitor_token))
}

pub fn has_monitor_secret(secret_dir: &Path, domain: &str, worker_name: Option<&str>) -> bool {
    find_monitor_secret_in_dir(secret_dir, domain, worker_name).is_some()
}

// ---------------------------------------------------------------------------
// 中继实例注册表
// ---------------------------------------------------------------------------

/// 账号作用域内的确定性注册表 ID（不同 Cloudflare 账号下同名 Worker 绝不会撞键）。
pub fn cf_registry_record_id(account_id: &str, worker_name: &str) -> String {
    let raw = format!(
        "{}:{}",
        account_id.trim().to_ascii_lowercase(),
        worker_name.trim().to_ascii_lowercase()
    );
    format!("cf-{}", &sha256_hex(raw.as_bytes())[..16])
}

pub fn load_registry(secret_dir: &Path) -> Result<Vec<SavedRelayRecord>, String> {
    let mut records: Vec<SavedRelayRecord> = read_versioned_list(&secret_dir.join(REGISTRY_FILE))?;
    for rec in &mut records {
        if rec.kind == "cloudflareEdgeRoom" {
            rec.monitor_secret_available =
                has_monitor_secret(secret_dir, &rec.addr, rec.worker_name.as_deref());
        }
    }
    Ok(records)
}

pub fn update_registry<F>(secret_dir: &Path, mutate: F) -> Result<Vec<SavedRelayRecord>, String>
where
    F: FnOnce(&mut Vec<SavedRelayRecord>) -> Result<(), String>,
{
    update_versioned_list(&secret_dir.join(REGISTRY_FILE), mutate)
}

/// 判断一条注册表记录是否属于指定 Cloudflare 账号（显式 `account_id` 优先，旧 `account_ref` 经账号库解析）。
pub fn record_belongs_to_account(
    rec: &SavedRelayRecord,
    account_id: &str,
    accounts: &[StoredCfAccount],
) -> bool {
    let target = account_id.trim();
    if target.is_empty() {
        return false;
    }
    if let Some(aid) = rec
        .account_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return aid.eq_ignore_ascii_case(target);
    }
    if let Some(aref) = rec
        .account_ref
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Some(acc) = accounts.iter().find(|a| a.id == aref) {
            return acc.account_id.eq_ignore_ascii_case(target);
        }
    }
    false
}

// ---------------------------------------------------------------------------
// 边缘优选 IP 清单（持久化格式保持真实落盘键名：`updated_at_ms` 外层 + camelCase policy/entry）
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PersistedEdgeIpStore {
    #[serde(default = "default_edge_store_version")]
    pub version: u32,
    #[serde(default)]
    pub updated_at_ms: u64,
    #[serde(default)]
    pub policy: EdgePreferredIpPolicy,
    #[serde(default)]
    pub entries: Vec<EdgePreferredIpEntry>,
}

fn default_edge_store_version() -> u32 {
    STORE_SCHEMA_VERSION
}

impl Default for PersistedEdgeIpStore {
    fn default() -> Self {
        Self {
            version: STORE_SCHEMA_VERSION,
            updated_at_ms: 0,
            policy: EdgePreferredIpPolicy::default(),
            entries: Vec::new(),
        }
    }
}

impl PersistedEdgeIpStore {
    pub fn to_snapshot(&self) -> EdgePreferredIpStoreSnapshot {
        EdgePreferredIpStoreSnapshot {
            updated_at_ms: self.updated_at_ms,
            policy: self.policy.clone(),
            entries: self.entries.clone(),
        }
    }

    pub fn from_snapshot(snap: &EdgePreferredIpStoreSnapshot) -> Self {
        Self {
            version: STORE_SCHEMA_VERSION,
            updated_at_ms: snap.updated_at_ms,
            policy: snap.policy.clone(),
            entries: snap.entries.clone(),
        }
    }
}

fn normalize_edge_store(store: &mut PersistedEdgeIpStore) -> Result<(), String> {
    if store.version != STORE_SCHEMA_VERSION {
        return Err(format!(
            "优选 IP 清单版本不受支持（{}，当前支持 {}）",
            store.version, STORE_SCHEMA_VERSION
        ));
    }
    store.policy.max_entries = store
        .policy
        .max_entries
        .clamp(MIN_EDGE_IP_MAX_ENTRIES, MAX_EDGE_IP_MAX_ENTRIES);

    // 旧数据迁移与规范化（不改 schema version；下次写入时原子落盘并由 atomic_write 保留原有效文件 .bak）：
    // - 保留运营商字段与旧的 `steady_mbps`/`peak_mbps`（由 serde alias 读入后规范化输出）；
    // - targetDomain 统一小写去尾点；未标注域名的旧条目保留 `None`（独立分区，绝不并入其它域）；
    // - 以 `(targetDomain, port, ip)` 联合键去重（优先置顶与更低 HTTP 延迟），并按每个分区独立裁剪到 max_entries，
    //   绝不让 A 域探测结果覆盖或挤掉 B 域的优选 IP。
    for entry in &mut store.entries {
        if entry.port == 0 {
            entry.port = 443;
        }
        entry.target_domain = entry
            .target_domain
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| {
                s.trim_start_matches("https://")
                    .trim_start_matches("wss://")
                    .trim_start_matches("http://")
                    .trim_start_matches("ws://")
                    .split(['/', ':'])
                    .next()
                    .unwrap_or("")
                    .trim_end_matches('.')
                    .to_ascii_lowercase()
            })
            .filter(|s| !s.is_empty());
        if let Some(op) = entry.operator.as_deref().map(str::trim) {
            entry.operator = if op.is_empty() {
                None
            } else {
                Some(op.chars().take(24).collect())
            };
        }
        if entry.service_identity.is_none() && entry.http_ms.is_some() {
            // 旧清单已有 HTTP /health 延迟但无身份字段 -> 诚实标 unknown，不冒充已验证身份。
            entry.service_identity = Some("unknown".into());
        }
    }

    let mut groups: std::collections::BTreeMap<(String, u16), Vec<EdgePreferredIpEntry>> =
        std::collections::BTreeMap::new();
    for entry in std::mem::take(&mut store.entries) {
        let key = (entry.target_domain.clone().unwrap_or_default(), entry.port);
        groups.entry(key).or_default().push(entry);
    }
    let mut merged: Vec<EdgePreferredIpEntry> = Vec::new();
    for (_key, group) in groups {
        let mut by_ip: std::collections::HashMap<String, EdgePreferredIpEntry> =
            std::collections::HashMap::new();
        for e in group {
            match by_ip.get_mut(&e.ip) {
                Some(prev) => {
                    let better = e.pinned && !prev.pinned
                        || (e.pinned == prev.pinned
                            && e.http_ms.unwrap_or(u64::MAX) < prev.http_ms.unwrap_or(u64::MAX));
                    if better {
                        let pinned = prev.pinned || e.pinned;
                        *prev = e;
                        prev.pinned = pinned;
                    } else if prev.operator.is_none() {
                        prev.operator = e.operator;
                    }
                }
                None => {
                    by_ip.insert(e.ip.clone(), e);
                }
            }
        }
        let mut list: Vec<EdgePreferredIpEntry> = by_ip.into_values().collect();
        list.sort_by(|a, b| {
            b.pinned
                .cmp(&a.pinned)
                .then_with(|| {
                    a.http_ms
                        .unwrap_or(u64::MAX)
                        .cmp(&b.http_ms.unwrap_or(u64::MAX))
                })
                .then_with(|| {
                    a.tcp_ms
                        .unwrap_or(u64::MAX)
                        .cmp(&b.tcp_ms.unwrap_or(u64::MAX))
                })
                .then_with(|| a.ip.cmp(&b.ip))
        });
        list.truncate(store.policy.max_entries);
        merged.extend(list);
    }
    store.entries = merged;
    Ok(())
}

pub fn read_edge_store(path: &Path) -> Result<PersistedEdgeIpStore, String> {
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(PersistedEdgeIpStore::default())
        }
        Err(e) => return Err(format!("读取优选 IP 清单失败（{}）：{e}", path.display())),
    };
    if bytes.iter().all(|b| b.is_ascii_whitespace()) {
        return Err(format!(
            "优选 IP 清单文件为空（{}），已拒绝按空配置处理",
            path.display()
        ));
    }
    let mut store: PersistedEdgeIpStore = serde_json::from_slice(&bytes).map_err(|e| {
        format!(
            "优选 IP 清单 JSON 损坏（{}），已停止写入保护原文件：{e}",
            path.display()
        )
    })?;
    normalize_edge_store(&mut store)?;
    Ok(store)
}

pub fn update_edge_store<F>(path: &Path, mutate: F) -> Result<PersistedEdgeIpStore, String>
where
    F: FnOnce(&mut PersistedEdgeIpStore) -> Result<(), String>,
{
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    ensure_private_dir(parent)?;
    let _guard = acquire_os_lock(&lock_path_for(path))?;
    let mut store = read_edge_store(path)?;
    mutate(&mut store)?;
    normalize_edge_store(&mut store)?;
    let body =
        serde_json::to_vec_pretty(&store).map_err(|e| format!("序列化优选 IP 清单失败：{e}"))?;
    atomic_write_json_unlocked(path, &body)?;
    Ok(store)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::{Arc, Barrier};

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "mh-contract-store-{tag}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
    struct Item {
        id: String,
    }

    #[test]
    fn versioned_envelope_and_legacy_array_both_read() {
        let dir = temp_dir("formats");
        let path = dir.join("items.json");
        std::fs::write(&path, r#"[{"id":"a"}]"#).unwrap();
        assert_eq!(
            read_versioned_list::<Item>(&path).unwrap(),
            vec![Item { id: "a".into() }]
        );

        let updated = update_versioned_list(&path, |items: &mut Vec<Item>| {
            items.push(Item { id: "b".into() });
            Ok(())
        })
        .unwrap();
        assert_eq!(updated.len(), 2);
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(raw.contains("\"schemaVersion\": 1"), "{raw}");
        assert!(
            path.with_file_name("items.json.bak").exists(),
            "应生成备份文件"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_json_aborts_update_and_preserves_file_and_backup() {
        let dir = temp_dir("corrupt");
        let path = dir.join("relay-accounts.json");
        std::fs::write(&path, r#"[{"id":"keep"}]"#).unwrap();
        update_versioned_list::<Item, _>(&path, |items| {
            items.push(Item { id: "b".into() });
            Ok(())
        })
        .unwrap();
        let good_bak =
            std::fs::read_to_string(path.with_file_name("relay-accounts.json.bak")).unwrap();

        // 模拟半写损坏文件：任何 update 必须报错且不改变损坏文件，也不覆盖备份。
        std::fs::write(&path, b"{not valid json").unwrap();
        let err = update_versioned_list::<Item, _>(&path, |items| {
            items.clear();
            items.push(Item { id: "wipe".into() });
            Ok(())
        })
        .unwrap_err();
        assert!(err.contains("损坏"), "{err}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{not valid json");
        assert_eq!(
            std::fs::read_to_string(path.with_file_name("relay-accounts.json.bak")).unwrap(),
            good_bak
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn concurrent_independent_handles_never_lose_updates() {
        let dir = Arc::new(temp_dir("concurrency"));
        let path = dir.join("relay-accounts.json");
        std::fs::write(&path, "[]").unwrap();
        let threads = 8;
        let per_thread = 20;
        let barrier = Arc::new(Barrier::new(threads));
        let mut handles = Vec::new();
        for t in 0..threads {
            let path = path.clone();
            let barrier = barrier.clone();
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                for i in 0..per_thread {
                    let id = format!("t{t}-i{i}");
                    update_versioned_list(&path, move |items: &mut Vec<Item>| {
                        items.push(Item { id: id.clone() });
                        Ok(())
                    })
                    .unwrap();
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        let all = read_versioned_list::<Item>(&path).unwrap();
        assert_eq!(all.len(), threads * per_thread, "并发读改写不得丢更新");
        // 目录中不得残留任何 .tmp 文件。
        let leftovers: Vec<_> = std::fs::read_dir(&*dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "不应残留临时文件：{leftovers:?}");
        let _ = std::fs::remove_dir_all(&*dir);
    }

    /// Windows 回归：历史遗留的宽权限文件（Everyone 全权）被原子替换后，新文件保持受限 DACL。
    #[cfg(windows)]
    #[test]
    fn windows_atomic_replace_keeps_restricted_dacl_over_legacy_wide_acl() {
        let dir = temp_dir("win-dacl");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(ACCOUNTS_FILE);
        std::fs::write(&path, "[]").unwrap();
        let widen = std::process::Command::new("icacls")
            .arg(&path)
            .arg("/inheritance:r")
            .arg("/grant:r")
            .arg("*S-1-1-0:F")
            .output()
            .unwrap();
        assert!(widen.status.success());

        update_accounts(&dir, |items: &mut Vec<StoredCfAccount>| {
            items.push(StoredCfAccount {
                id: "cf-win".into(),
                label: "w".into(),
                account_id: "b".repeat(32),
                api_token: "secret-token-value-abcdef".into(),
                token_fingerprint: "fp".into(),
                zones: vec![],
                last_synced_at_ms: 1,
            });
            Ok(())
        })
        .unwrap();

        let out = std::process::Command::new("icacls")
            .arg(&path)
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout).to_string();
        let full_aces = text
            .lines()
            .filter(|l| l.contains(":(I)(F)") || l.contains(":(F)"))
            .count();
        assert_eq!(
            full_aces, 3,
            "原子替换后应只有当前用户/Administrators/SYSTEM 三个 Full 权限主体，实际 ACL：{text}"
        );
        assert!(
            !text
                .lines()
                .any(|l| l.contains(":(F)") && !l.contains(":(I)(F)") && !l.contains("(OI)")),
            "不应残留旧文件的显式非继承 ACE：{text}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn unix_files_created_private_from_start() {
        let dir = temp_dir("perms");
        update_accounts(&dir, |items: &mut Vec<StoredCfAccount>| {
            items.push(StoredCfAccount {
                id: "cf-1".into(),
                label: "t".into(),
                account_id: "a".repeat(32),
                api_token: "secret-token-value-123456".into(),
                token_fingerprint: "fp".into(),
                zones: vec![],
                last_synced_at_ms: 1,
            });
            Ok(())
        })
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join(ACCOUNTS_FILE))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
            let dir_mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700);
        }
        let summary = read_accounts(&dir).unwrap()[0].to_summary();
        let json = serde_json::to_string(&summary).unwrap();
        assert!(!json.contains("secret-token-value"), "{json}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cross_account_ids_and_monitor_secret_domain_matching() {
        assert_ne!(
            cf_registry_record_id("account-a", "same"),
            cf_registry_record_id("account-b", "same")
        );

        let dir = temp_dir("secrets");
        // 同 worker 名在不同域名有两份 .env：按域名 A 查绝不能拿到域名 B 的 token；乱序创建也不影响。
        std::fs::write(
            dir.join("zz-b.env"),
            "WORKER_NAME=same-worker\nWORKER_URL=https://b.example.com\nMONITOR_TOKEN=token-b-domain\nMONITOR_SETUP_TOKEN=should-not-read\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("aa-a.env"),
            "WORKER_NAME=same-worker\nWORKER_URL=https://a.example.com\nMONITOR_TOKEN=token-a-domain\n",
        )
        .unwrap();

        let found = find_monitor_secret_in_dir(
            &dir,
            "wss://a.example.com/mesh/x",
            Some("other-worker-name"),
        );
        // 域名 a 匹配但 worker 名不匹配时宁可 None，也不能拿 a 或 b 中错误的组合。
        assert!(
            found.is_none(),
            "域名对但 worker 不匹配时不应错配 token：{found:?}"
        );

        let exact =
            find_monitor_secret_in_dir(&dir, "https://a.example.com", Some("same-worker")).unwrap();
        assert_eq!(exact.1, "token-a-domain");

        // 结构化秘密库优先且跨域隔离。
        upsert_monitor_secret(
            &dir,
            MonitorSecretRecord {
                domain: "b.example.com".into(),
                worker_name: "same-worker".into(),
                account_ref: None,
                worker_url: "https://b.example.com".into(),
                monitor_token: "json-token-b".into(),
                monitor_password: String::new(),
                updated_at_ms: 10,
            },
        )
        .unwrap();
        assert_eq!(
            find_monitor_secret_in_dir(&dir, "https://b.example.com/", Some("same-worker"))
                .unwrap()
                .1,
            "json-token-b"
        );
        assert_eq!(
            find_monitor_secret_in_dir(&dir, "https://a.example.com", Some("same-worker"))
                .unwrap()
                .1,
            "token-a-domain"
        );
        assert!(find_monitor_secret_in_dir(
            &dir,
            "https://unknown.example.com",
            Some("same-worker")
        )
        .is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn edge_store_rejects_version_mismatch_and_corrupt_without_wiping() {
        let dir = temp_dir("edge-store");
        let path = dir.join(EDGE_STORE_FILE);
        assert!(read_edge_store(&path).unwrap().entries.is_empty());

        std::fs::write(&path, json!({"version": 99, "entries": []}).to_string()).unwrap();
        assert!(read_edge_store(&path).is_err());
        let update_err = update_edge_store(&path, |s| {
            s.entries.clear();
            Ok(())
        })
        .unwrap_err();
        assert!(update_err.contains("版本"), "{update_err}");
        assert!(std::fs::read_to_string(&path).unwrap().contains("99"));

        // 历史 snake_case 兼容读取（Core 旧夹具）与正常 camelCase 都能读到字段。
        std::fs::write(
            &path,
            r#"{"version":1,"updated_at_ms":5,"policy":{"max_entries":7,"overwrite_rule":"mergeFastest"},"entries":[{"ip":"104.16.1.1","port":443,"tcp_ms":12,"source":"manual","tested_at_ms":3}]}"#,
        )
        .unwrap();
        let loaded = read_edge_store(&path).unwrap();
        assert_eq!(loaded.policy.max_entries, 7);
        assert_eq!(loaded.updated_at_ms, 5);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
