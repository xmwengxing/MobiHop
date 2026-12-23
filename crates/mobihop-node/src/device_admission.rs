//! ADR-0022：节点侧设备准入（签发者密钥 + 吊销账本 + 凭据签发/验收）。
//!
//! 三件事：
//! 1. **签发者密钥**（`issuer.key`）：创建网络的设备生成并持有；私钥落盘纪律与
//!    `identity.key` / `tunnel.key` 完全一致（`keystore` 的 0600 / icacls）。
//! 2. **吊销账本**（`revocations.json`）：本网络当前生效的签名吊销列表 + 版本号，
//!    重启后仍然生效（否则重启即等于「吊销被撤销」）。
//! 3. **强制执行**：把吊销名单同步给 `Router`（`block_peer` + `evict`），
//!    建链期与收帧期都会拒绝（判据是链路身份 `from`，不是载荷里可伪造的 `src`）。
//!
//! **PSK 仍是第一道准入**：本模块是叠加的第二道。旧节点完全感知不到它
//! （独立消息类型，旧节点 `TryFrom<u8>` 解不出即忽略）。

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use mobihop_crypto::identity::{IdentityKey, IdentityPublicKey};
use mobihop_crypto::{
    accept_device_credential, accept_revocation_list, sign_device_credential, sign_revocation_list,
};
use mobihop_proto::{DeviceCredential, NodeId, RevocationList};
use serde::{Deserialize, Serialize};

/// 签发者私钥文件名。
const ISSUER_FILE: &str = "issuer.key";
/// 吊销账本文件名。
const REVOCATION_FILE: &str = "revocations.json";
/// 审批账本文件名（待批准 / 已批准设备名单）。
const APPROVAL_FILE: &str = "approvals.json";
/// 账本文件版本。
const LEDGER_VERSION: u32 = 1;
/// 单份吊销列表的条目上限（防止被塞爆；真实场景是「被踢掉的设备数」量级）。
pub const MAX_REVOKED: usize = 4096;
/// 待批准 + 已批准设备总数上限（防止被塞爆；真实场景是「网络成员数」量级）。
pub const MAX_APPROVAL_ENTRIES: usize = 4096;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// 加载或生成网络签发者密钥（缺失则生成并安全落盘）。
///
/// 与 [`crate::keystore::load_or_generate`] 同一纪律：Unix `0600`、Windows `icacls`。
pub fn load_or_generate_issuer(data_dir: &Path) -> Result<IdentityKey> {
    fs::create_dir_all(data_dir)
        .with_context(|| format!("create data_dir {}", data_dir.display()))?;
    let path = data_dir.join(ISSUER_FILE);
    if path.exists() {
        let bytes = fs::read(&path).with_context(|| format!("read {}", path.display()))?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| anyhow::anyhow!("{} 长度非法（须 32 字节）", path.display()))?;
        return Ok(IdentityKey::from_bytes(&arr));
    }
    let key = IdentityKey::generate();
    write_issuer_secret(&path, &key.to_bytes())?;
    Ok(key)
}

/// 只读本机签发者密钥（**不生成、不落盘**）。
///
/// 邀请链接生成等**只读路径**必须用这个：原先用 `load_or_generate_issuer` 会在
/// 「只该读」的动作里顺手生成密钥，而测试常用相对 `data_dir` ⇒ 密钥被写进源码树
/// （实测产生 `crates/mobihop-node/issuer.key` 与 `crates/mobihop-cli/data/`）。
/// 真正的密钥生成只发生在节点启动装配时。
pub fn load_issuer(data_dir: &Path) -> Option<IdentityKey> {
    let path = data_dir.join(ISSUER_FILE);
    let bytes = fs::read(path).ok()?;
    let arr: [u8; 32] = bytes.try_into().ok()?;
    Some(IdentityKey::from_bytes(&arr))
}

fn write_issuer_secret(path: &Path, bytes: &[u8; 32]) -> Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .with_context(|| format!("create {}", path.display()))?;
        file.write_all(bytes)?;
    }
    #[cfg(windows)]
    {
        fs::write(path, bytes)?;
        // 复用 keystore 的 ACL 收紧（当前用户完全控制 + SYSTEM 只读）。
        crate::keystore::restrict_secret_acl(path)?;
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (path, bytes);
        anyhow::bail!("unsupported platform for key storage");
    }
    Ok(())
}

/// 落盘的吊销账本。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct LedgerFile {
    #[serde(default = "default_version")]
    version: u32,
    /// 当前生效的签名吊销列表（`None` = 本网络还没有任何吊销）。
    #[serde(default)]
    list: Option<RevocationList>,
}

fn default_version() -> u32 {
    LEDGER_VERSION
}

/// 入网审批策略。
///
/// **默认 `Auto`**：不破坏「两台设备 3 分钟互通」硬验收路径 —— 用户没做任何配置时
/// 行为与今天逐字节一致。改成 `Manual` 后，新设备必须先在签发者侧点「批准」。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ApprovalPolicy {
    /// 自动批准：拿到邀请链接即入网（现状）。
    #[default]
    Auto,
    /// 人工批准：新设备停在「待批准」，签发者在 WebUI 批准后才放行。
    Manual,
}

impl ApprovalPolicy {
    /// 是否需要人工批准。
    pub fn requires_approval(self) -> bool {
        matches!(self, ApprovalPolicy::Manual)
    }

    /// 界面/接口用的稳定字符串。
    pub fn as_str(self) -> &'static str {
        match self {
            ApprovalPolicy::Auto => "auto",
            ApprovalPolicy::Manual => "manual",
        }
    }
}

/// 一台设备的审批状态。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ApprovalState {
    /// 待批准（已发现、尚未放行）。
    Pending,
    /// 已批准（签发者已放行）。
    Approved,
}

/// 审批账本里的一条记录。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApprovalEntry {
    pub node_id: String,
    /// 设备身份公钥（十六进制）；签发凭据时必须用它，不能用设备自称的。
    pub identity_pubkey: String,
    pub state: ApprovalState,
    /// 首次发现时刻（毫秒）。
    pub first_seen_ms: u64,
    /// 最近一次状态变更时刻（毫秒）。
    pub updated_ms: u64,
    /// 可选备注（设备名等，便于界面识别）。
    #[serde(default)]
    pub note: Option<String>,
}

/// 落盘的审批账本。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct ApprovalFile {
    #[serde(default = "default_version")]
    version: u32,
    /// 所属网络标识（十六进制；旧账本缺省为 None，首次写回时补齐，防止跨网络串用审批）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    network_id: Option<String>,
    /// 审批策略（缺省 = `auto`，保持既有行为）。
    #[serde(default)]
    policy: ApprovalPolicy,
    #[serde(default)]
    entries: Vec<ApprovalEntry>,
}

/// 按网络绑定的准入上下文（热切换网络 / 锚点时整体原子替换）。
struct AdmissionNet {
    /// 本网络签发者私钥（仅自签网络用于签发；`IdentityKey` 不实现 `Clone`）。
    issuer: IdentityKey,
    /// 绑定网络（`kdf::network_id(network_name)`）。
    network_id: [u8; 32],
    /// 本网络签发者公钥（信任锚）。
    trusted_issuer: [u8; 32],
    /// 吊销账本路径。
    path: PathBuf,
    /// 审批账本路径。
    approval_path: PathBuf,
}

/// 多网络共享 `data_dir` 时避免不同网络互相覆盖 `revocations.json` / `approvals.json`：
/// 默认仍沿用单网络固定文件名（完全兼容旧账本）；若固定文件名里的吊销账本已属于
/// 另一个网络，则当前网络改用带 `network_id` 的独立文件名，互不串网。
fn ledger_paths(data_dir: &Path, network_id: &[u8; 32]) -> (PathBuf, PathBuf) {
    let default_rev = data_dir.join(REVOCATION_FILE);
    let default_app = data_dir.join(APPROVAL_FILE);
    let hex: String = network_id.iter().map(|b| format!("{b:02x}")).collect();
    let scoped_rev = data_dir.join(format!("revocations-{hex}.json"));
    let scoped_app = data_dir.join(format!("approvals-{hex}.json"));
    if scoped_rev.exists() || scoped_app.exists() {
        return (scoped_rev, scoped_app);
    }
    if let Ok(text) = fs::read_to_string(&default_rev) {
        if let Ok(file) = serde_json::from_str::<LedgerFile>(&text) {
            if let Some(list) = file.list {
                if list.network_id != *network_id {
                    return (scoped_rev, scoped_app);
                }
            }
        }
    }
    if let Ok(text) = fs::read_to_string(&default_app) {
        if let Ok(file) = serde_json::from_str::<ApprovalFile>(&text) {
            if let Some(nid) = file.network_id.as_deref() {
                if !nid.eq_ignore_ascii_case(&hex) {
                    return (scoped_rev, scoped_app);
                }
            }
        }
    }
    (default_rev, default_app)
}

/// 设备准入状态机：签发者密钥 + 吊销名单 + 信任锚。
pub struct DeviceAdmission {
    net: RwLock<AdmissionNet>,
    /// 当前生效的吊销列表。
    list: Mutex<Option<RevocationList>>,
    /// 被吊销的 `node_id` 集合（`list` 的索引，供准入热路径 O(log n) 查询）。
    revoked: Mutex<BTreeSet<NodeId>>,
    /// 审批策略（`auto` = 现状；`manual` = 新设备需批准）。
    policy: Mutex<ApprovalPolicy>,
    /// 审批账本（按 `node_id` 索引）。
    approvals: Mutex<BTreeMap<String, ApprovalEntry>>,
    /// 串行化「内存变更 + 落盘」，保证并发吊销/采纳写盘顺序与版本号递增一致。
    /// 锁序固定：`persist_lock` → `net`/`list`/`revoked`/`approvals`（后者不再回调 `persist_lock`）。
    persist_lock: Mutex<()>,
}

impl DeviceAdmission {
    /// 以本机签发者密钥构造（创建网络的设备 / 自签网络）。
    pub fn new_self_issued(data_dir: &Path, network_id: [u8; 32]) -> Result<Self> {
        Self::build(data_dir, network_id, None)
    }

    /// 以**外部**签发者公钥构造（被邀请方：只认签发者，不自己签发）。
    pub fn new_trusting(
        data_dir: &Path,
        network_id: [u8; 32],
        trusted_issuer: [u8; 32],
    ) -> Result<Self> {
        Self::build(data_dir, network_id, Some(trusted_issuer))
    }

    fn build(
        data_dir: &Path,
        network_id: [u8; 32],
        trusted_issuer: Option<[u8; 32]>,
    ) -> Result<Self> {
        // 仍生成/加载本机 issuer 密钥：保持文件存在可让「升级为签发者」无需特殊路径。
        let issuer = load_or_generate_issuer(data_dir)?;
        let trusted = trusted_issuer.unwrap_or_else(|| issuer.public().to_bytes());
        let (path, approval_path) = ledger_paths(data_dir, &network_id);
        let list = read_revocations(&path, &trusted, &network_id)?;
        let revoked = list
            .as_ref()
            .map(|l| l.revoked.iter().copied().collect())
            .unwrap_or_default();
        let (policy, approvals) = read_approvals(&approval_path, &network_id)?;
        Ok(Self {
            net: RwLock::new(AdmissionNet {
                issuer,
                network_id,
                trusted_issuer: trusted,
                path,
                approval_path,
            }),
            list: Mutex::new(list),
            revoked: Mutex::new(revoked),
            policy: Mutex::new(policy),
            approvals: Mutex::new(approvals),
            persist_lock: Mutex::new(()),
        })
    }

    /// 账本损坏触发 fail-closed 时的兜底实例：**不读取**吊销/审批账本，
    /// 仅保证控制 API（含重新切网触发 `reload_for_network`）能继续提供服务。
    pub(crate) fn new_unloaded(
        data_dir: &Path,
        network_id: [u8; 32],
        trusted_issuer: Option<[u8; 32]>,
    ) -> Result<Self> {
        let issuer = load_or_generate_issuer(data_dir)?;
        let trusted = trusted_issuer.unwrap_or_else(|| issuer.public().to_bytes());
        let (path, approval_path) = ledger_paths(data_dir, &network_id);
        Ok(Self {
            net: RwLock::new(AdmissionNet {
                issuer,
                network_id,
                trusted_issuer: trusted,
                path,
                approval_path,
            }),
            list: Mutex::new(None),
            revoked: Mutex::new(BTreeSet::new()),
            policy: Mutex::new(ApprovalPolicy::default()),
            approvals: Mutex::new(BTreeMap::new()),
            persist_lock: Mutex::new(()),
        })
    }

    /// 运行中切换网络 / 信任锚时热重载准入状态（保持 `Arc<DeviceAdmission>` 指针不变）。
    ///
    /// 先在临时实例中完整加载并验签目标网络的账本；**全部成功后才一次性替换**
    /// 当前内存状态，任何失败都不污染现有状态（由上层进入 fail-closed 暂停数据面）。
    pub fn reload_for_network(
        &self,
        data_dir: &Path,
        network_id: [u8; 32],
        trusted_issuer: Option<[u8; 32]>,
    ) -> Result<()> {
        let _pl = self.persist_lock.lock().unwrap_or_else(|e| e.into_inner());
        let fresh = Self::build(data_dir, network_id, trusted_issuer)?;
        let new_net = fresh.net.into_inner().unwrap_or_else(|e| e.into_inner());
        let new_list = fresh.list.into_inner().unwrap_or_else(|e| e.into_inner());
        let new_revoked = fresh
            .revoked
            .into_inner()
            .unwrap_or_else(|e| e.into_inner());
        let new_policy = fresh.policy.into_inner().unwrap_or_else(|e| e.into_inner());
        let new_approvals = fresh
            .approvals
            .into_inner()
            .unwrap_or_else(|e| e.into_inner());
        *self.net.write().unwrap_or_else(|e| e.into_inner()) = new_net;
        *self.list.lock().unwrap_or_else(|e| e.into_inner()) = new_list;
        *self.revoked.lock().unwrap_or_else(|e| e.into_inner()) = new_revoked;
        *self.policy.lock().unwrap_or_else(|e| e.into_inner()) = new_policy;
        *self.approvals.lock().unwrap_or_else(|e| e.into_inner()) = new_approvals;
        Ok(())
    }

    /// 本网络签发者公钥（信任锚）。
    pub fn trusted_issuer(&self) -> [u8; 32] {
        self.net
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .trusted_issuer
    }

    /// 本机是否就是本网络的签发者（只有签发者能新增吊销 / 签发凭据）。
    pub fn is_issuer(&self) -> bool {
        let net = self.net.read().unwrap_or_else(|e| e.into_inner());
        net.issuer.public().to_bytes() == net.trusted_issuer
    }

    /// 绑定网络标识。
    pub fn network_id(&self) -> [u8; 32] {
        self.net
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .network_id
    }

    /// 某设备是否已被吊销（准入热路径）。
    pub fn is_revoked(&self, id: NodeId) -> bool {
        self.revoked
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&id)
    }

    /// 当前生效的吊销列表快照。
    pub fn revocation_list(&self) -> Option<RevocationList> {
        self.list.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// 当前吊销版本（`0` = 还没有任何吊销）。
    pub fn revocation_version(&self) -> u64 {
        self.list
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|l| l.version)
            .unwrap_or(0)
    }

    /// 当前被吊销的设备（升序）。
    pub fn revoked_peers(&self) -> Vec<NodeId> {
        self.revoked
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .copied()
            .collect()
    }

    // ---------------- P1-2：入网审批（本机闸门） ----------------

    /// 当前审批策略。
    pub fn approval_policy(&self) -> ApprovalPolicy {
        *self.policy.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// 切换审批策略并落盘。
    ///
    /// `Manual` 只影响**此后新发现**的设备：已在账本里 `Approved` 的设备不受影响
    /// （否则切一次策略就把整个网络断开）。
    pub fn set_approval_policy(&self, policy: ApprovalPolicy) -> Result<()> {
        let _pl = self.persist_lock.lock().unwrap_or_else(|e| e.into_inner());
        *self.policy.lock().unwrap_or_else(|e| e.into_inner()) = policy;
        self.persist_approvals_unlocked()
    }

    /// 审批账本快照（按 `node_id` 升序）。
    pub fn approval_entries(&self) -> Vec<ApprovalEntry> {
        self.approvals
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect()
    }

    /// 某设备是否已获批准。
    ///
    /// 策略为 `Auto` 时**一律视为已批准**（不改变既有行为）。
    pub fn is_approved(&self, id: NodeId) -> bool {
        if !self.approval_policy().requires_approval() {
            return true;
        }
        let key = id.to_string();
        self.approvals
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key)
            .is_some_and(|e| e.state == ApprovalState::Approved)
    }

    /// 记录一台新发现的设备（幂等）。
    ///
    /// 返回该设备当前是否应被放行。策略为 `Auto` 时不写账本、直接放行 ——
    /// 这条路径必须与今天逐字节一致，否则「3 分钟互通」会被账本写入拖慢。
    pub fn observe(&self, id: NodeId, identity_pubkey: &[u8; 32], note: Option<String>) -> bool {
        if !self.approval_policy().requires_approval() {
            return true;
        }
        if self.is_revoked(id) {
            return false;
        }
        let key = id.to_string();
        let now = now_ms();
        {
            let mut guard = self.approvals.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = guard.get_mut(&key) {
                // 已存在：只在身份公钥变化时更新（正常不会变，变了说明描述符被重签）。
                let pk = hex_encode(identity_pubkey);
                if entry.identity_pubkey != pk {
                    entry.identity_pubkey = pk;
                    entry.updated_ms = now;
                }
                return entry.state == ApprovalState::Approved;
            }
            if guard.len() >= MAX_APPROVAL_ENTRIES {
                // 账本满了：拒绝新设备而不是静默放行（fail-closed）。
                tracing::warn!(
                    count = guard.len(),
                    "审批账本已达上限，拒绝记录新设备（请清理或改回自动批准）"
                );
                return false;
            }
            guard.insert(
                key,
                ApprovalEntry {
                    node_id: id.to_string(),
                    identity_pubkey: hex_encode(identity_pubkey),
                    state: ApprovalState::Pending,
                    first_seen_ms: now,
                    updated_ms: now,
                    note,
                },
            );
        }
        {
            let _pl = self.persist_lock.lock().unwrap_or_else(|e| e.into_inner());
            if let Err(e) = self.persist_approvals_unlocked() {
                tracing::warn!(error = %e, "审批账本落盘失败");
            }
        }
        false
    }

    /// 批准一台设备（幂等）。返回是否确实发生了状态变化。
    pub fn approve(&self, id: NodeId, identity_pubkey: &[u8; 32]) -> Result<bool> {
        if self.is_revoked(id) {
            anyhow::bail!("设备 {id} 已被吊销，不能批准；如需恢复请先解除吊销");
        }
        let _pl = self.persist_lock.lock().unwrap_or_else(|e| e.into_inner());
        let key = id.to_string();
        let now = now_ms();
        let changed = {
            let mut guard = self.approvals.lock().unwrap_or_else(|e| e.into_inner());
            match guard.get_mut(&key) {
                Some(entry) => {
                    let changed = entry.state != ApprovalState::Approved;
                    entry.state = ApprovalState::Approved;
                    entry.identity_pubkey = hex_encode(identity_pubkey);
                    entry.updated_ms = now;
                    changed
                }
                None => {
                    if guard.len() >= MAX_APPROVAL_ENTRIES {
                        anyhow::bail!("审批账本已达上限 {MAX_APPROVAL_ENTRIES}");
                    }
                    guard.insert(
                        key,
                        ApprovalEntry {
                            node_id: id.to_string(),
                            identity_pubkey: hex_encode(identity_pubkey),
                            state: ApprovalState::Approved,
                            first_seen_ms: now,
                            updated_ms: now,
                            note: None,
                        },
                    );
                    true
                }
            }
        };
        self.persist_approvals_unlocked()?;
        Ok(changed)
    }

    /// 拒绝一台待批准设备：从账本移除并返回是否确实存在。
    ///
    /// 拒绝后该设备会被本机闸门挡住；它若再次出现会重新进「待批准」。
    pub fn reject(&self, id: NodeId) -> Result<bool> {
        let _pl = self.persist_lock.lock().unwrap_or_else(|e| e.into_inner());
        let key = id.to_string();
        let removed = self
            .approvals
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&key)
            .is_some();
        if removed {
            self.persist_approvals_unlocked()?;
        }
        Ok(removed)
    }

    /// 待批准设备数（界面角标用）。
    pub fn pending_count(&self) -> usize {
        self.approvals
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|e| e.state == ApprovalState::Pending)
            .count()
    }

    /// 签发一份设备凭据（本机是签发者时）。
    ///
    /// `expires_at_ms = 0` 表示不过期。**被吊销的设备直接拒绝签发** ——
    /// 这是「持同一邀请链接重新入网被拒」的关键一环。
    pub fn issue(
        &self,
        device: &IdentityPublicKey,
        expires_at_ms: u64,
    ) -> Result<DeviceCredential> {
        let net = self.net.read().unwrap_or_else(|e| e.into_inner());
        let node_id = device.node_id();
        if self.is_revoked(node_id) {
            anyhow::bail!("设备 {node_id} 已被吊销，拒绝签发入网凭据");
        }
        let mut cred = DeviceCredential {
            network_id: net.network_id,
            node_id,
            identity_pubkey: device.to_bytes(),
            issued_at_ms: now_ms(),
            expires_at_ms,
            issuer_pubkey: [0; 32],
            signature: Vec::new(),
        };
        sign_device_credential(&net.issuer, &mut cred)?;
        Ok(cred)
    }

    /// 验收一份对端出示的设备凭据（完整校验：验签 + 信任锚 + 网络 + 有效期 + 身份）。
    pub fn accept(&self, cred: &DeviceCredential, expected: NodeId) -> Result<()> {
        let net = self.net.read().unwrap_or_else(|e| e.into_inner());
        accept_device_credential(
            cred,
            &net.trusted_issuer,
            &net.network_id,
            expected,
            now_ms(),
        )
        .map_err(|e| anyhow::anyhow!("设备凭据验收失败：{e}"))
    }

    /// 采纳一份从网络收到的设备凭据（C 方案：凭据链路真正上线）。
    ///
    /// 与吊销列表不同，凭据**不需要**版本号与落盘：它只证明「签发者认可该设备」，
    /// 真正的强制执行点在签发者侧闸门与吊销名单。验收失败即丢弃该帧（fail-closed）。
    ///
    /// 返回验收通过的凭据（调用方据此决定是否继续转发）。
    pub fn adopt_credential(&self, cred: &DeviceCredential) -> Result<()> {
        // `expected` 用凭据自带的 node_id：签名已覆盖该字段，且
        // `verify_device_credential` 会校验 node_id 与 identity_pubkey 的派生关系，
        // 因此「设备自称」在这里不成立。
        self.accept(cred, cred.node_id)
    }

    /// 吊销一台设备（**本机是签发者时**）：签发新版本列表并落盘。
    ///
    /// 返回新列表。调用方随后必须 [`Self::enforce_on`] 把名单同步给 Router。
    pub fn revoke(&self, id: NodeId) -> Result<RevocationList> {
        let _pl = self.persist_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut guard = self.list.lock().unwrap_or_else(|e| e.into_inner());
        let mut revoked: BTreeSet<NodeId> = guard
            .as_ref()
            .map(|l| l.revoked.iter().copied().collect())
            .unwrap_or_default();
        revoked.insert(id);
        if revoked.len() > MAX_REVOKED {
            anyhow::bail!("吊销名单已达上限 {MAX_REVOKED}，请改用轮换网络密钥");
        }
        let version = guard.as_ref().map(|l| l.version).unwrap_or(0) + 1;
        let list = {
            let net = self.net.read().unwrap_or_else(|e| e.into_inner());
            let mut list = RevocationList {
                version,
                network_id: net.network_id,
                issued_at_ms: now_ms(),
                revoked: revoked.iter().copied().collect(),
                issuer_pubkey: [0; 32],
                signature: Vec::new(),
            };
            sign_revocation_list(&net.issuer, &mut list)?;
            list
        };
        *guard = Some(list.clone());
        *self.revoked.lock().unwrap_or_else(|e| e.into_inner()) = revoked;
        drop(guard);
        // 即使落盘失败，内存吊销也已生效（fail-closed）；返回 Err 仅提示持久化未成功。
        self.persist_unlocked().map(|()| list)
    }

    /// 采纳一份从 Gossip 收到的签名吊销列表。
    ///
    /// **只接受更高 `version`**（防回滚）+ 完整验签 + 信任锚 + 网络绑定。
    /// 返回是否真的采纳了新列表。
    pub fn adopt(&self, list: &RevocationList) -> Result<bool> {
        let (trusted, network_id) = {
            let net = self.net.read().unwrap_or_else(|e| e.into_inner());
            (net.trusted_issuer, net.network_id)
        };
        accept_revocation_list(list, &trusted, &network_id)
            .map_err(|e| anyhow::anyhow!("吊销列表验收失败：{e}"))?;
        if list.revoked.len() > MAX_REVOKED {
            anyhow::bail!("吊销名单超过上限 {MAX_REVOKED}，拒绝采纳");
        }
        let _pl = self.persist_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut guard = self.list.lock().unwrap_or_else(|e| e.into_inner());
        let current = guard.as_ref().map(|l| l.version).unwrap_or(0);
        if list.version <= current {
            return Ok(false);
        }
        let set: BTreeSet<NodeId> = list.revoked.iter().copied().collect();
        *guard = Some(list.clone());
        *self.revoked.lock().unwrap_or_else(|e| e.into_inner()) = set;
        drop(guard);
        // 落盘失败不撤回内存采纳：调用方收到 Err 后同样必须执行封禁。
        self.persist_unlocked()?;
        Ok(true)
    }

    /// 把当前吊销名单同步到 Router：拒绝 + 摘除（幂等）。
    ///
    /// 建链期（`stage_link_with`）与收帧期（`process_frame`）都会据此拒绝，
    /// 判据是**链路身份 `from`** 而不是载荷里可伪造的 `src`。
    pub async fn enforce_on(&self, router: &mobihop_routing::Router) {
        for id in self.revoked_peers() {
            router.block_peer(id);
            router.evict(id).await;
        }
    }

    /// 调用方必须已持有 `persist_lock`。
    fn persist_unlocked(&self) -> Result<()> {
        let path = self
            .net
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .path
            .clone();
        let file = LedgerFile {
            version: LEDGER_VERSION,
            list: self.list.lock().unwrap_or_else(|e| e.into_inner()).clone(),
        };
        let text = serde_json::to_vec_pretty(&file)?;
        crate::config_store::atomic_write(&path, &text)
            .with_context(|| format!("atomic write {}", path.display()))?;
        Ok(())
    }

    /// 调用方必须已持有 `persist_lock`（`observe` 单独调用时自行加锁）。
    fn persist_approvals_unlocked(&self) -> Result<()> {
        let path = self
            .net
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .approval_path
            .clone();
        let network_id_hex = {
            let net = self.net.read().unwrap_or_else(|e| e.into_inner());
            hex_encode(&net.network_id)
        };
        let file = ApprovalFile {
            version: LEDGER_VERSION,
            network_id: Some(network_id_hex),
            policy: self.approval_policy(),
            entries: self
                .approvals
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .values()
                .cloned()
                .collect(),
        };
        let text = serde_json::to_vec_pretty(&file)?;
        crate::config_store::atomic_write(&path, &text)
            .with_context(|| format!("atomic write {}", path.display()))?;
        Ok(())
    }
}

fn read_revocations(
    path: &Path,
    trusted_issuer: &[u8; 32],
    network_id: &[u8; 32],
) -> Result<Option<RevocationList>> {
    if !path.exists() {
        return Ok(None);
    }
    let text = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let file: LedgerFile = serde_json::from_str(&text).map_err(|e| {
        anyhow::anyhow!(
            "吊销账本 {} 解析失败，拒绝启动（fail-closed，避免篡改后静默解除吊销）: {e}",
            path.display()
        )
    })?;
    let Some(list) = file.list else {
        return Ok(None);
    };
    // 落盘内容也要重新验签：文件被篡改不能换来「解除吊销」。
    if let Err(e) = accept_revocation_list(&list, trusted_issuer, network_id) {
        anyhow::bail!(
            "吊销账本 {} 验签失败（文件被篡改或签发者已变更），拒绝启动（fail-closed）: {e}",
            path.display()
        );
    }
    Ok(Some(list))
}

fn read_approvals(
    path: &Path,
    network_id: &[u8; 32],
) -> Result<(ApprovalPolicy, BTreeMap<String, ApprovalEntry>)> {
    let mut map = BTreeMap::new();
    if !path.exists() {
        return Ok((ApprovalPolicy::default(), map));
    }
    let text = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let file: ApprovalFile =
        serde_json::from_str(&text).with_context(|| format!("parse {}", path.display()))?;
    let expected_hex = hex_encode(network_id);
    if let Some(nid) = file.network_id.as_deref() {
        if !nid.eq_ignore_ascii_case(&expected_hex) {
            anyhow::bail!(
                "审批账本 {} 属于其它网络（network_id={}），拒绝跨网络加载",
                path.display(),
                nid
            );
        }
    }
    for entry in file.entries {
        map.insert(entry.node_id.clone(), entry);
    }
    Ok((file.policy, map))
}

/// 节点侧 [`mhop_rpc::NodeDeviceAdmission`] 实现（WebUI 唯一写入口）。
pub struct LocalDeviceAdmission {
    admission: std::sync::Arc<DeviceAdmission>,
    router: mobihop_routing::Router,
    /// Phase 2：吊销后同时清掉该设备的端到端数据面会话。
    sessions: Option<mobihop_dataplane::SessionManager>,
}

impl LocalDeviceAdmission {
    pub fn new(
        admission: std::sync::Arc<DeviceAdmission>,
        router: mobihop_routing::Router,
    ) -> Self {
        Self {
            admission,
            router,
            sessions: None,
        }
    }

    /// Phase 2：接入数据面会话管理器，吊销时 `drop_session`。
    pub fn with_sessions(mut self, sessions: mobihop_dataplane::SessionManager) -> Self {
        self.sessions = Some(sessions);
        self
    }
}

#[async_trait::async_trait]
impl mhop_rpc::NodeDeviceAdmission for LocalDeviceAdmission {
    async fn revocations(&self) -> Result<mhop_rpc::RevocationInfo, mhop_rpc::ConfigStoreError> {
        Ok(mhop_rpc::RevocationInfo {
            version: self.admission.revocation_version(),
            issuer_pubkey: hex_encode(&self.admission.trusted_issuer()),
            revoked: self
                .admission
                .revoked_peers()
                .iter()
                .map(|id| id.to_string())
                .collect(),
            is_issuer: self.admission.is_issuer(),
        })
    }

    async fn revoke_device(
        &self,
        node_id: &str,
    ) -> Result<mhop_rpc::DeviceRevokeResult, mhop_rpc::ConfigStoreError> {
        if !self.admission.is_issuer() {
            return Err(mhop_rpc::ConfigStoreError::Invalid(
                "本机不是本网络的签发者，无法新增吊销；请在创建网络的设备上操作".into(),
            ));
        }
        let id = crate::config::parse_node_id(node_id.trim())
            .map_err(|e| mhop_rpc::ConfigStoreError::Invalid(format!("设备 id 不合法：{e}")))?;
        let revoked = self.admission.revoke(id);
        // 本机立即生效：无论落盘成功与否，内存/路由/会话都已封禁（落盘失败则向调用方如实报错）。
        self.admission.enforce_on(&self.router).await;
        if let Some(sessions) = &self.sessions {
            sessions.drop_session(id).await;
        }
        let list = revoked.map_err(|e| mhop_rpc::ConfigStoreError::Internal(e.to_string()))?;
        // **必须广播**：否则只有本机知道，别的节点仍会接受它 ——
        // 「定点止血」会退化成「只断本机」。
        self.broadcast(&list).await;
        Ok(mhop_rpc::DeviceRevokeResult {
            node_id: id.to_string(),
            version: list.version,
            enforced: true,
            message: format!(
                "已吊销 {id}：本机立即拒绝，其余节点在下一个同步周期内生效（无需轮换网络密钥）"
            ),
        })
    }

    async fn approvals(&self) -> Result<mhop_rpc::ApprovalInfo, mhop_rpc::ConfigStoreError> {
        let entries = self
            .admission
            .approval_entries()
            .into_iter()
            .map(|e| mhop_rpc::ApprovalEntryView {
                node_id: e.node_id,
                identity_pubkey: e.identity_pubkey,
                state: match e.state {
                    ApprovalState::Pending => "pending".to_string(),
                    ApprovalState::Approved => "approved".to_string(),
                },
                first_seen_ms: e.first_seen_ms,
                updated_ms: e.updated_ms,
                note: e.note,
            })
            .collect();
        Ok(mhop_rpc::ApprovalInfo {
            policy: self.admission.approval_policy().as_str().to_string(),
            entries,
            pending: self.admission.pending_count(),
            is_issuer: self.admission.is_issuer(),
        })
    }

    async fn approve_device(
        &self,
        node_id: &str,
        identity_pubkey: &str,
    ) -> Result<mhop_rpc::DeviceApproveResult, mhop_rpc::ConfigStoreError> {
        if !self.admission.is_issuer() {
            return Err(mhop_rpc::ConfigStoreError::Invalid(
                "本机不是本网络的签发者，无法批准设备；请在创建网络的设备上操作".into(),
            ));
        }
        let id = crate::config::parse_node_id(node_id.trim())
            .map_err(|e| mhop_rpc::ConfigStoreError::Invalid(format!("设备 id 不合法：{e}")))?;
        let pk = parse_pubkey(identity_pubkey.trim())
            .map_err(|e| mhop_rpc::ConfigStoreError::Invalid(format!("身份公钥不合法：{e}")))?;
        // 身份公钥必须与 node_id 绑定（设备不能自称）—— 否则签出的凭据会被接收方拒绝。
        if mobihop_crypto::identity::IdentityPublicKey::from_bytes(&pk)
            .map_err(|e| mhop_rpc::ConfigStoreError::Invalid(format!("身份公钥不合法：{e}")))?
            .node_id()
            != id
        {
            return Err(mhop_rpc::ConfigStoreError::Invalid(
                "身份公钥与设备 id 不匹配（node_id 必须是 BLAKE3(identity_pubkey)[0..8]）".into(),
            ));
        }
        let changed = self
            .admission
            .approve(id, &pk)
            .map_err(|e| mhop_rpc::ConfigStoreError::Internal(e.to_string()))?;
        // 本机闸门放行：解除拒绝（幂等；从未被挡时返回 false）。
        self.router.unblock_peer(id);

        // C 方案：凭据链路真正上线 —— 为该设备签发凭据并经 0x09 帧下发。
        let credential_sent = match self.admission.issue(
            &mobihop_crypto::identity::IdentityPublicKey::from_bytes(&pk)
                .map_err(|e| mhop_rpc::ConfigStoreError::Internal(e.to_string()))?,
            0,
        ) {
            Ok(cred) => {
                let payload = rmp_serde::to_vec_named(&cred).unwrap_or_default();
                send_admission_frame(
                    &self.router,
                    id,
                    self.router.self_id(),
                    mobihop_proto::MessageType::DeviceCredential,
                    &payload,
                )
                .await
            }
            Err(e) => {
                tracing::warn!(peer = %id, error = %e, "签发设备凭据失败");
                false
            }
        };

        Ok(mhop_rpc::DeviceApproveResult {
            node_id: id.to_string(),
            changed,
            enforced: true,
            credential_sent,
            message: if credential_sent {
                format!("已批准 {id}：本机已放行，并已下发入网凭据")
            } else {
                format!(
                    "已批准 {id}：本机已放行；凭据下发失败（设备当前不在线，握手成功后会重新下发）"
                )
            },
        })
    }

    async fn reject_device(&self, node_id: &str) -> Result<bool, mhop_rpc::ConfigStoreError> {
        if !self.admission.is_issuer() {
            return Err(mhop_rpc::ConfigStoreError::Invalid(
                "本机不是本网络的签发者，无法拒绝设备".into(),
            ));
        }
        let id = crate::config::parse_node_id(node_id.trim())
            .map_err(|e| mhop_rpc::ConfigStoreError::Invalid(format!("设备 id 不合法：{e}")))?;
        let removed = self
            .admission
            .reject(id)
            .map_err(|e| mhop_rpc::ConfigStoreError::Internal(e.to_string()))?;
        // 拒绝 = 本机继续挡住（不入吊销账本、不广播；它换一个入口仍能连别的节点）。
        self.router.block_peer(id);
        self.router.evict(id).await;
        if let Some(sessions) = &self.sessions {
            sessions.drop_session(id).await;
        }
        Ok(removed)
    }

    async fn set_approval_policy(
        &self,
        policy: &str,
    ) -> Result<mhop_rpc::ApprovalPolicyResult, mhop_rpc::ConfigStoreError> {
        if !self.admission.is_issuer() {
            return Err(mhop_rpc::ConfigStoreError::Invalid(
                "本机不是本网络的签发者，无法切换审批策略".into(),
            ));
        }
        let parsed = match policy.trim().to_ascii_lowercase().as_str() {
            "auto" => ApprovalPolicy::Auto,
            "manual" => ApprovalPolicy::Manual,
            other => {
                return Err(mhop_rpc::ConfigStoreError::Invalid(format!(
                    "未知审批策略 {other}（只接受 auto / manual）"
                )))
            }
        };
        self.admission
            .set_approval_policy(parsed)
            .map_err(|e| mhop_rpc::ConfigStoreError::Internal(e.to_string()))?;
        Ok(mhop_rpc::ApprovalPolicyResult {
            policy: parsed.as_str().to_string(),
            message: match parsed {
                ApprovalPolicy::Auto => {
                    "已切换为自动批准：新设备拿到邀请链接即可入网（与既有行为一致）".to_string()
                }
                ApprovalPolicy::Manual => {
                    "已切换为人工批准：此后新发现的设备停在「待批准」，需在本页批准后才放行"
                        .to_string()
                }
            },
        })
    }
}

impl LocalDeviceAdmission {
    /// 把签名吊销列表广播给所有在线邻居（多跳扩散由接收方继续转发）。
    async fn broadcast(&self, list: &RevocationList) {
        let Ok(payload) = rmp_serde::to_vec_named(list) else {
            return;
        };
        let self_id = self.router.self_id();
        for peer in self.router.descriptors().await {
            if peer.node_id == self_id {
                continue;
            }
            let header = mobihop_proto::Header::new(
                mobihop_proto::MessageType::Revocation,
                self_id,
                peer.node_id,
                0,
                payload.len() as u16,
            )
            .with_version(self.router.wire_version(peer.node_id));
            let mut buf = Vec::new();
            if mobihop_proto::encode_frame(&header, &payload, &mut buf).is_err() {
                continue;
            }
            if let Err(e) = self.router.send_frame(bytes::Bytes::from(buf)).await {
                tracing::warn!(peer = %peer.node_id, error = %e, "吊销列表广播失败");
            }
        }
    }
}

fn hex_encode(bytes: &[u8; 32]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// 解析十六进制身份公钥（64 字符）。
fn parse_pubkey(text: &str) -> Result<[u8; 32]> {
    if text.len() != 64 {
        anyhow::bail!("长度须为 64 个十六进制字符，实际 {}", text.len());
    }
    let mut out = [0u8; 32];
    for (i, chunk) in text.as_bytes().chunks(2).enumerate() {
        let s = std::str::from_utf8(chunk).context("公钥含非 ASCII 字符")?;
        out[i] =
            u8::from_str_radix(s, 16).with_context(|| format!("第 {i} 字节不是合法十六进制"))?;
    }
    Ok(out)
}

/// 发送一条准入控制帧（凭据 / 吊销列表）。
///
/// 与 `node.rs::send_admission_message` 同一纪律；这里独立一份是因为
/// `LocalDeviceAdmission` 不持有 `node_id` 以外的上下文，且不能反向依赖 `node.rs`。
async fn send_admission_frame(
    router: &mobihop_routing::Router,
    dst: NodeId,
    self_id: NodeId,
    msg_type: mobihop_proto::MessageType,
    payload: &[u8],
) -> bool {
    use mobihop_proto::{encode_frame, Header};
    if payload.is_empty() || payload.len() > mobihop_proto::MAX_FRAME {
        return false;
    }
    let header = Header::new(msg_type, self_id, dst, 0, payload.len() as u16)
        .with_version(router.wire_version(dst));
    let mut buf = Vec::new();
    encode_frame(&header, payload, &mut buf).is_ok()
        && router.send_frame(bytes::Bytes::from(buf)).await.is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use mobihop_crypto::kdf;

    const NET: &str = "admission-net";

    fn tmp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "mh-admission-{tag}-{}-{}",
            std::process::id(),
            now_ms()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn admission(dir: &Path) -> DeviceAdmission {
        DeviceAdmission::new_self_issued(dir, kdf::network_id(NET)).unwrap()
    }

    #[test]
    fn issuer_key_is_stable_across_restarts() {
        let dir = tmp_dir("stable");
        let a = admission(&dir);
        let b = admission(&dir);
        assert_eq!(
            a.trusted_issuer(),
            b.trusted_issuer(),
            "重启后签发者公钥必须不变"
        );
    }

    #[test]
    fn issued_credential_is_accepted_by_peer_trusting_the_issuer() {
        let issuer_dir = tmp_dir("issue");
        let peer_dir = tmp_dir("peer");
        let issuer = admission(&issuer_dir);
        let peer =
            DeviceAdmission::new_trusting(&peer_dir, kdf::network_id(NET), issuer.trusted_issuer())
                .unwrap();

        let device = IdentityKey::generate();
        let cred = issuer.issue(&device.public(), 0).unwrap();
        peer.accept(&cred, device.node_id()).unwrap();
    }

    #[test]
    fn revoked_device_cannot_get_a_new_credential() {
        let dir = tmp_dir("revoke-issue");
        let adm = admission(&dir);
        let device = IdentityKey::generate();
        adm.issue(&device.public(), 0).unwrap();
        adm.revoke(device.node_id()).unwrap();
        assert!(adm.is_revoked(device.node_id()));
        assert!(
            adm.issue(&device.public(), 0).is_err(),
            "被吊销设备持同一邀请链接重新入网必须被拒"
        );
    }

    #[test]
    fn revocation_survives_restart() {
        let dir = tmp_dir("restart");
        let device = IdentityKey::generate();
        {
            let adm = admission(&dir);
            adm.revoke(device.node_id()).unwrap();
        }
        let reloaded = admission(&dir);
        assert!(
            reloaded.is_revoked(device.node_id()),
            "重启后吊销必须仍然生效（否则重启等于撤销吊销）"
        );
        assert_eq!(reloaded.revocation_version(), 1);
    }

    #[test]
    fn adopt_rejects_stale_version_and_foreign_issuer() {
        let dir = tmp_dir("adopt");
        let adm = admission(&dir);
        let device = IdentityKey::generate();
        let v1 = adm.revoke(device.node_id()).unwrap();
        // 同一版本重放 ⇒ 不采纳（防回滚）。
        assert!(!adm.adopt(&v1).unwrap());
        // 别的签发者签的列表 ⇒ 拒绝。
        let other_dir = tmp_dir("other");
        let other = admission(&other_dir);
        let foreign = other.revoke(device.node_id()).unwrap();
        assert!(adm.adopt(&foreign).is_err());
    }

    #[test]
    fn adopt_accepts_higher_version_from_same_issuer() {
        let dir = tmp_dir("adopt-up");
        let issuer = admission(&dir);
        let a = IdentityKey::generate();
        let b = IdentityKey::generate();
        let v1 = issuer.revoke(a.node_id()).unwrap();
        let v2 = issuer.revoke(b.node_id()).unwrap();
        assert!(v2.version > v1.version);

        let peer_dir = tmp_dir("adopt-peer");
        let peer =
            DeviceAdmission::new_trusting(&peer_dir, kdf::network_id(NET), issuer.trusted_issuer())
                .unwrap();
        assert!(peer.adopt(&v2).unwrap(), "更高版本必须采纳");
        assert!(peer.is_revoked(a.node_id()) && peer.is_revoked(b.node_id()));
        // 旧版本不得回滚。
        assert!(!peer.adopt(&v1).unwrap());
        assert!(peer.is_revoked(b.node_id()), "旧列表不得解除已吊销设备");
    }

    #[test]
    fn tampered_ledger_file_does_not_unrevoke() {
        let dir = tmp_dir("tamper");
        let device = IdentityKey::generate();
        let adm = admission(&dir);
        adm.revoke(device.node_id()).unwrap();
        // 把落盘文件里的名单清空（签名因此失效）。
        let path = dir.join(REVOCATION_FILE);
        let text = fs::read_to_string(&path).unwrap();
        let mut file: LedgerFile = serde_json::from_str(&text).unwrap();
        file.list.as_mut().unwrap().revoked.clear();
        fs::write(&path, serde_json::to_string(&file).unwrap()).unwrap();

        // Phase 2：fail-closed —— 篡改后的账本验签失败必须拒绝启动，而不是静默解除吊销。
        let reloaded = DeviceAdmission::new_self_issued(&dir, kdf::network_id(NET));
        assert!(
            reloaded.is_err(),
            "篡改后的账本验签失败 ⇒ 必须 fail-closed 拒绝启动，不得按未吊销处理"
        );
    }

    // ---------------- P1-2：审批闸门 ----------------

    /// **最重要的一条回归锁**：默认策略必须是 `auto`，且 `auto` 下
    /// `observe` 不写账本、直接放行 —— 否则「两台设备 3 分钟互通」硬验收路径
    /// 会被一个默认开启的闸门打断。
    #[test]
    fn default_policy_is_auto_and_never_gates() {
        let dir = tmp_dir("auto-default");
        let adm = admission(&dir);
        assert_eq!(
            adm.approval_policy(),
            ApprovalPolicy::Auto,
            "默认策略必须是 auto（保持既有极简入网体验）"
        );
        let device = IdentityKey::generate();
        for _ in 0..3 {
            assert!(
                adm.observe(device.node_id(), &device.public().to_bytes(), None),
                "auto 策略下任何设备都必须直接放行"
            );
        }
        assert!(
            adm.approval_entries().is_empty(),
            "auto 策略不得写审批账本（否则会拖慢入网并堆积垃圾条目）"
        );
        assert!(adm.is_approved(device.node_id()), "auto 下一律视为已批准");
        assert_eq!(adm.pending_count(), 0);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn manual_policy_gates_new_devices_until_approved() {
        let dir = tmp_dir("manual-gate");
        let adm = admission(&dir);
        adm.set_approval_policy(ApprovalPolicy::Manual).unwrap();
        let device = IdentityKey::generate();
        let pk = device.public().to_bytes();

        // 首次发现：挡住并进待批准。
        assert!(!adm.observe(device.node_id(), &pk, Some("win11".into())));
        assert_eq!(adm.pending_count(), 1, "新设备必须进待批准");
        assert!(!adm.is_approved(device.node_id()));

        // 重复 observe 不得重复入账，也不得因「已见过」而放行。
        assert!(!adm.observe(device.node_id(), &pk, None));
        assert_eq!(adm.approval_entries().len(), 1, "同一设备只记一条");

        // 批准后放行。
        assert!(adm.approve(device.node_id(), &pk).unwrap());
        assert!(adm.is_approved(device.node_id()));
        assert!(adm.observe(device.node_id(), &pk, None), "批准后必须放行");
        assert_eq!(adm.pending_count(), 0);

        // 重复批准幂等（返回 false 表示无状态变化）。
        assert!(!adm.approve(device.node_id(), &pk).unwrap());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn approval_ledger_survives_restart() {
        let dir = tmp_dir("approval-restart");
        let device = IdentityKey::generate();
        let pk = device.public().to_bytes();
        {
            let adm = admission(&dir);
            adm.set_approval_policy(ApprovalPolicy::Manual).unwrap();
            adm.observe(device.node_id(), &pk, None);
            adm.approve(device.node_id(), &pk).unwrap();
        }
        // 重启后策略与账本都必须还在（否则重启即等于「审批被撤销」）。
        let reloaded = admission(&dir);
        assert_eq!(reloaded.approval_policy(), ApprovalPolicy::Manual);
        assert!(reloaded.is_approved(device.node_id()));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pending_device_is_not_gated_after_switching_back_to_auto() {
        let dir = tmp_dir("policy-switch");
        let adm = admission(&dir);
        adm.set_approval_policy(ApprovalPolicy::Manual).unwrap();
        let device = IdentityKey::generate();
        let pk = device.public().to_bytes();
        assert!(!adm.observe(device.node_id(), &pk, None));

        // 切回 auto：待批准设备必须立即视为放行（不需重启）。
        adm.set_approval_policy(ApprovalPolicy::Auto).unwrap();
        assert!(
            adm.is_approved(device.node_id()),
            "切回 auto 后待批准设备必须放行"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn revoked_device_cannot_be_approved_or_observed() {
        let dir = tmp_dir("revoked-approve");
        let adm = admission(&dir);
        adm.set_approval_policy(ApprovalPolicy::Manual).unwrap();
        let device = IdentityKey::generate();
        let pk = device.public().to_bytes();
        adm.revoke(device.node_id()).unwrap();

        assert!(
            !adm.observe(device.node_id(), &pk, None),
            "已吊销设备不得进待批准"
        );
        assert!(
            adm.approve(device.node_id(), &pk).is_err(),
            "已吊销设备不得被批准（否则吊销可被审批绕过）"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reject_removes_entry_and_lets_device_reenter_pending() {
        let dir = tmp_dir("reject");
        let adm = admission(&dir);
        adm.set_approval_policy(ApprovalPolicy::Manual).unwrap();
        let device = IdentityKey::generate();
        let pk = device.public().to_bytes();
        adm.observe(device.node_id(), &pk, None);

        assert!(adm.reject(device.node_id()).unwrap(), "首次拒绝应移除条目");
        assert!(!adm.reject(device.node_id()).unwrap(), "重复拒绝返回 false");
        assert!(adm.approval_entries().is_empty());

        // 拒绝后再出现：重新进待批准（不会因「曾被拒」而永久拉黑——那是吊销的职责）。
        assert!(!adm.observe(device.node_id(), &pk, None));
        assert_eq!(adm.pending_count(), 1);
        let _ = fs::remove_dir_all(&dir);
    }

    /// C 方案：凭据必须能经 `adopt_credential` 真正验收上线。
    #[test]
    fn issued_credential_is_accepted_over_the_wire_path() {
        let dir = tmp_dir("cred-wire");
        let issuer = admission(&dir);
        let device = IdentityKey::generate();
        let cred = issuer.issue(&device.public(), 0).unwrap();
        // 同一网络、同一信任锚的另一台设备验收它（走线上帧的解码结果）。
        let peer_dir = tmp_dir("cred-wire-peer");
        let peer =
            DeviceAdmission::new_trusting(&peer_dir, kdf::network_id(NET), issuer.trusted_issuer())
                .unwrap();
        assert!(
            peer.adopt_credential(&cred).is_ok(),
            "签发的凭据必须能被同网络节点验收（此前该链路在生产代码里从未接通）"
        );
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&peer_dir);
    }

    #[test]
    fn forged_credential_is_rejected_by_adopt() {
        let dir = tmp_dir("cred-forged");
        let issuer = admission(&dir);
        let device = IdentityKey::generate();
        let mut cred = issuer.issue(&device.public(), 0).unwrap();
        // 篡改 node_id（设备自称另一个身份）。
        cred.node_id = NodeId([9; 8]);
        assert!(
            issuer.adopt_credential(&cred).is_err(),
            "篡改 node_id 的凭据必须被拒（签名覆盖该字段）"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_pubkey_rejects_malformed_input() {
        assert!(parse_pubkey("").is_err());
        assert!(parse_pubkey("zz").is_err());
        assert!(parse_pubkey(&"a".repeat(63)).is_err());
        assert!(parse_pubkey(&"a".repeat(65)).is_err());
        assert!(parse_pubkey(&"ab".repeat(32)).is_ok());
    }

    #[test]
    fn reload_for_network_isolates_ledgers_per_network() {
        let dir = tmp_dir("reload-net");
        let net_a = kdf::network_id("net-a");
        let net_b = kdf::network_id("net-b");
        let victim_a = IdentityKey::generate();
        let victim_b = IdentityKey::generate();

        let adm = DeviceAdmission::new_self_issued(&dir, net_a).unwrap();
        adm.revoke(victim_a.node_id()).unwrap();
        assert!(dir.join(REVOCATION_FILE).exists());

        // 切到网络 B：共享同一 data_dir 但使用独立的按 network_id 隔离账本。
        adm.reload_for_network(&dir, net_b, None).unwrap();
        assert_eq!(adm.network_id(), net_b);
        assert!(!adm.is_revoked(victim_a.node_id()));
        adm.revoke(victim_b.node_id()).unwrap();
        assert!(adm.is_revoked(victim_b.node_id()));

        // 切回网络 A：原网络的吊销名单仍在，未被 B 覆盖或误验签。
        adm.reload_for_network(&dir, net_a, None).unwrap();
        assert!(adm.is_revoked(victim_a.node_id()));
        assert!(!adm.is_revoked(victim_b.node_id()));

        // 外部构造新实例验证持久化隔离同样成立。
        let b_again = DeviceAdmission::new_self_issued(&dir, net_b).unwrap();
        assert!(b_again.is_revoked(victim_b.node_id()));
        assert!(!b_again.is_revoked(victim_a.node_id()));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn persist_failure_keeps_in_memory_revocation_enforced() {
        let dir = tmp_dir("persist-fail");
        let adm = admission(&dir);
        // 预先把吊销账本路径占成目录：原子替换文件到已存在目录必然失败。
        fs::create_dir_all(dir.join(REVOCATION_FILE)).unwrap();
        let victim = IdentityKey::generate();
        let res = adm.revoke(victim.node_id());
        assert!(res.is_err(), "落盘失败必须如实返回 Err");
        assert!(
            adm.is_revoked(victim.node_id()),
            "落盘失败时内存吊销仍必须保持生效（fail-closed）"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
