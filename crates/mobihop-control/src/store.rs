//! M7 控制面存储抽象：`ControlStore` trait + 内存实现 + 文件持久化实现。
//!
//! **为什么不用 sqlx/PostgreSQL（明确裁决，如实记录）**：
//! 实测 `sqlx 0.8.6` 会引入 189 个 crate，且其依赖链中的 `webpki-roots`
//! （0.26.11 / 1.0.12）携带 **CDLA-Permissive-2.0** 许可证，**不在本项目严格
//! 许可证白名单内**，导致 `cargo deny check licenses` 检查失败。
//! 规定「默认禁止 GPL/AGPL/LGPL/WTFPL/自定义许可证进入交付程序；例外须许可证
//! 影响评估 + 项目负责人书面批准」。因此本阶段**不引入 sqlx**：
//! - `ControlStore` 作为 SQL 后端的接缝（trait 边界清晰，未来可加 `PgStore`）；
//! - 默认实现 `FileStore`（原子落盘、重启恢复、损坏拒绝）；
//! - `deploy/docker-compose.yml` 仍提供 PostgreSQL 服务定义作为后续预案，
//!   并明确标注「SQL 后端未接线」。
//!
//! 洁净室：存储与业务逻辑全新设计，不复制任何第三方实现。

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use mobihop_proto::{AuditAction, AuditEvent, DeviceStatus, NodeId, SignedAcl};
use serde::{Deserialize, Serialize};

/// 存储错误。
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("device not found: {0}")]
    DeviceNotFound(NodeId),
    #[error("device already registered: {0}")]
    DeviceExists(NodeId),
    #[error("device not approved: {0}")]
    NotApproved(NodeId),
    #[error("ip already allocated: {0}")]
    IpConflict(Ipv4Addr),
    #[error("ip pool exhausted")]
    PoolExhausted,
    #[error("invalid ip request: {0}")]
    InvalidIp(String),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("state corrupt: {0}")]
    Corrupt(String),
    #[error("acl signing failed: {0}")]
    AclSign(String),
}

/// 设备记录。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRecord {
    pub node_id: NodeId,
    pub identity_pubkey: [u8; 32],
    pub hostname: String,
    pub os_arch: String,
    pub status: DeviceStatus,
    pub virtual_ipv4: Option<Ipv4Addr>,
    pub virtual_ipv6: Option<Ipv6Addr>,
    pub registered_at_ms: u64,
    pub approved_at_ms: Option<u64>,
    pub revoked_at_ms: Option<u64>,
}

/// 控制台账号记录（迭代 5：云控制台登录）。
///
/// **不含明文口令**：`password_hash` 是 Argon2id PHC 字符串（自带 salt + 参数）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserRecord {
    pub id: String,
    pub username: String,
    /// `viewer` / `operator` / `admin`。
    pub role: String,
    pub password_hash: String,
    pub created_at_ms: u64,
    pub disabled: bool,
    /// 首启生成的一次性口令：登录后**必须**改密（成功改密前不允许做写操作）。
    pub must_change: bool,
}

/// 审计动作 → 存储字符串（SQLite 用文本保存，便于查询与导出）。
pub(crate) fn audit_action_str(action: AuditAction) -> &'static str {
    match action {
        AuditAction::Register => "register",
        AuditAction::Approve => "approve",
        AuditAction::Revoke => "revoke",
        AuditAction::AclPublish => "acl_publish",
        AuditAction::Heartbeat => "heartbeat",
        AuditAction::Rejected => "rejected",
    }
}

/// 存储字符串 → 审计动作（未知值按 `Rejected` 处理，不 panic）。
pub(crate) fn audit_action_from_str(s: &str) -> AuditAction {
    match s {
        "register" => AuditAction::Register,
        "approve" => AuditAction::Approve,
        "revoke" => AuditAction::Revoke,
        "acl_publish" => AuditAction::AclPublish,
        "heartbeat" => AuditAction::Heartbeat,
        _ => AuditAction::Rejected,
    }
}

/// 控制面状态（可整体序列化，用于文件持久化）。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlState {
    pub devices: BTreeMap<String, DeviceRecord>,
    pub acl: Option<SignedAcl>,
    pub acl_version: u64,
    pub audit: Vec<AuditEvent>,
    /// 已分配的 IPv4（字符串键便于 JSON 稳定序列化）。
    pub ipv4_allocations: BTreeMap<String, String>,
    pub ipv6_allocations: BTreeMap<String, String>,
    /// P0-5：管理员分配的设备标签（`node_id` hex → tags），用于 ACL 背书。
    /// `default` 兼容旧 `state.json`（无该字段时为空表）。
    #[serde(default)]
    pub device_tags: BTreeMap<String, Vec<String>>,
}

/// 规范化标签表快照：trim、去空项、跳过空标签设备（与 SQLite `device_tags` 口径一致）。
pub(crate) fn cleaned_device_tags(
    map: &BTreeMap<String, Vec<String>>,
) -> Vec<(String, Vec<String>)> {
    let mut out = Vec::new();
    for (node_id, tags) in map {
        let tags: Vec<String> = tags
            .iter()
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .collect();
        if !tags.is_empty() {
            out.push((node_id.clone(), tags));
        }
    }
    out
}

/// 控制面存储接口（SQL 后端的接缝）。
///
/// **对象安全**：`with_state` 只传闭包、不带泛型返回值（否则 trait 非 dyn 兼容，
/// axum 共享状态无法用 `Arc<dyn ControlStore>`）；调用方需要返回值时在闭包外
/// 从 `state()` 重新读取，或在闭包内写入自己的 `Cell`/`RefCell` 收集。
pub trait ControlStore: Send + Sync {
    /// 读取全量状态。
    fn state(&self) -> ControlState;
    /// 以闭包原子地修改状态；闭包返回 `Err` 则不提交（不产生半写状态）。
    fn with_state(
        &self,
        f: &mut dyn FnMut(&mut ControlState) -> Result<(), StoreError>,
    ) -> Result<(), StoreError>;
    /// 列出设备。
    fn devices(&self) -> Vec<DeviceRecord> {
        self.state().devices.values().cloned().collect()
    }
    /// 审计事件。
    fn audit(&self) -> Vec<AuditEvent> {
        self.state().audit
    }
    /// 定向读取单设备记录（热路径：心跳 / 结果回报 / 重复注册检查）。
    ///
    /// 默认实现走全量快照（内存/文件存储状态本来就在内存）；
    /// `SqliteStore` 覆盖为单行查询，避免每个心跳都加载全部设备与审计。
    fn device_record(&self, node_id: &str) -> Option<DeviceRecord> {
        self.state().devices.get(node_id).cloned()
    }
    /// 当前 ACL 与版本号（热路径：心跳增量下发判据）。
    fn acl_current(&self) -> (Option<SignedAcl>, u64) {
        let state = self.state();
        (state.acl, state.acl_version)
    }
    /// P0-5：控制台管理员为设备分配的分组标签（`node_id → tags`），
    /// 用于签发 ACL 时写入 `SignedAcl::peer_tags` 背书（`src_tags` 规则的信任根）。
    fn device_tags(&self) -> Vec<(String, Vec<String>)> {
        Vec::new()
    }
}

/// 纯内存实现（单测与无持久化部署）。
#[derive(Default)]
pub struct MemoryStore {
    state: RwLock<ControlState>,
}

impl MemoryStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl ControlStore for MemoryStore {
    fn state(&self) -> ControlState {
        self.state.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn with_state(
        &self,
        f: &mut dyn FnMut(&mut ControlState) -> Result<(), StoreError>,
    ) -> Result<(), StoreError> {
        let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
        let snapshot = guard.clone();
        match f(&mut guard) {
            Ok(()) => Ok(()),
            Err(e) => {
                // 失败回滚：不留下半写状态。
                *guard = snapshot;
                Err(e)
            }
        }
    }

    fn device_tags(&self) -> Vec<(String, Vec<String>)> {
        let state = self.state.read().unwrap_or_else(|e| e.into_inner());
        cleaned_device_tags(&state.device_tags)
    }
}

/// 文件持久化实现（原子落盘：tmp + rename；损坏拒绝不静默重置）。
pub struct FileStore {
    path: PathBuf,
    state: RwLock<ControlState>,
}

impl FileStore {
    /// 打开（首次创建空状态；已存在则读取，损坏返回 Err）。
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let state = if path.exists() {
            let text = std::fs::read_to_string(path)?;
            serde_json::from_str(&text)
                .map_err(|e| StoreError::Corrupt(format!("{}: {e}", path.display())))?
        } else {
            ControlState::default()
        };
        Ok(Self {
            path: path.to_path_buf(),
            state: RwLock::new(state),
        })
    }

    fn persist(&self, state: &ControlState) -> Result<(), StoreError> {
        let tmp = self.path.with_extension("json.tmp");
        let text = serde_json::to_string(state).map_err(|e| StoreError::Corrupt(e.to_string()))?;
        std::fs::write(&tmp, text)?;
        std::fs::rename(&tmp, &self.path)?;
        Ok(())
    }
}

impl ControlStore for FileStore {
    fn state(&self) -> ControlState {
        self.state.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn with_state(
        &self,
        f: &mut dyn FnMut(&mut ControlState) -> Result<(), StoreError>,
    ) -> Result<(), StoreError> {
        let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
        let snapshot = guard.clone();
        match f(&mut guard) {
            Ok(()) => {
                // 先落盘再提交内存：落盘失败则回滚，避免「内存成功但磁盘丢失」。
                if let Err(e) = self.persist(&guard) {
                    *guard = snapshot;
                    return Err(e);
                }
                Ok(())
            }
            Err(e) => {
                *guard = snapshot;
                Err(e)
            }
        }
    }

    fn device_tags(&self) -> Vec<(String, Vec<String>)> {
        let state = self.state.read().unwrap_or_else(|e| e.into_inner());
        cleaned_device_tags(&state.device_tags)
    }
}

/// 便捷别名：共享存储句柄。
pub type SharedStore = Arc<dyn ControlStore>;

/// 构造一个共享内存存储。
pub fn memory_store() -> SharedStore {
    Arc::new(MemoryStore::new())
}

/// 构造一个共享文件存储。
pub fn file_store(path: &Path) -> Result<SharedStore, StoreError> {
    Ok(Arc::new(FileStore::open(path)?))
}

/// 便于测试的辅助：查某 IPv4 的占用者。
pub(crate) fn owner_of(state: &ControlState, ip: Ipv4Addr) -> Option<NodeId> {
    state
        .ipv4_allocations
        .iter()
        .find(|(_, v)| v.as_str() == ip.to_string())
        .and_then(|(k, _)| parse_node_id_str(k))
}

/// 解析 NodeId 字符串（16 位十六进制）。
pub(crate) fn parse_node_id_str(hex: &str) -> Option<NodeId> {
    // 必须先校验全 ASCII hex digit：仅查 `len() == 16` 时多字节 UTF-8 字符会落在切片边界中间导致 panic，
    // `from_str_radix` 还会接受 `+1` 之类非 hex 写法。
    if hex.len() != 16 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 8];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(NodeId(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_node_id_str_rejects_non_ascii_and_non_hex_without_panic() {
        // 5 个「中」（15B）+ 1 个 ASCII（1B）= 16 字节，但第 2 字节落在 UTF-8 字符内部。
        let s1 = format!("{}a", "中".repeat(5));
        assert_eq!(s1.len(), 16);
        assert!(parse_node_id_str(&s1).is_none());

        // 8 个「é」（16B）：按 2 字节切片恰好落在字符边界，但也不是 ASCII hex。
        let s2 = "é".repeat(8);
        assert_eq!(s2.len(), 16);
        assert!(parse_node_id_str(&s2).is_none());

        // `from_str_radix` 接受前导 `+`，这里必须拒绝。
        assert!(parse_node_id_str("+122334455667788").is_none());
        assert!(parse_node_id_str("001122334455667").is_none());
        assert!(parse_node_id_str("001122334455667788").is_none());
    }

    #[test]
    fn parse_node_id_str_accepts_valid_hex_case_insensitively() {
        let lower = parse_node_id_str("00112233445566aa").unwrap();
        let upper = parse_node_id_str("00112233445566AA").unwrap();
        assert_eq!(lower, upper);
        assert_eq!(
            parse_node_id_str("AABBCCDDEEFF0011").unwrap(),
            parse_node_id_str("aabbccddeeff0011").unwrap()
        );
    }

    #[test]
    fn memory_and_file_stores_persist_device_tags() {
        let mem = MemoryStore::new();
        mem.with_state(&mut |s| {
            s.device_tags
                .insert("0011223344556677".into(), vec![" admin ".into(), "".into()]);
            s.device_tags.insert("aabbccddeeff0011".into(), Vec::new());
            Ok(())
        })
        .unwrap();
        assert_eq!(
            mem.device_tags(),
            vec![("0011223344556677".into(), vec!["admin".into()])]
        );

        let dir = std::env::temp_dir().join(format!(
            "mh-store-tags-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("state.json");
        {
            let fs = FileStore::open(&path).unwrap();
            fs.with_state(&mut |s| {
                s.device_tags
                    .insert("0011223344556677".into(), vec!["prod".into()]);
                Ok(())
            })
            .unwrap();
        }
        let reopened = FileStore::open(&path).unwrap();
        assert_eq!(
            reopened.device_tags(),
            vec![("0011223344556677".into(), vec!["prod".into()])]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
