//! 迭代 5：控制面 SQLite 持久化（`rusqlite` + `bundled`）。
//!
//! **为什么不是 sqlx / PostgreSQL（延续 M7 的许可证裁决）**
//!
//! `sqlx 0.8.6` 会引入 189 个 crate，其依赖链中的 `webpki-roots` 携带
//! **CDLA-Permissive-2.0**，不在 `deny.toml` 白名单内 → `cargo deny check licenses`
//! 失败。迭代 5 改用 `rusqlite`（MIT）+ 内嵌 SQLite（SQLite 本身是 Public Domain），
//! 同时满足「SQLite（v1）」的部署形态要求，且**不新增许可证例外**。
//!
//! **并发模型**：单连接（`Mutex<Connection>`）。控制面是管理面，写频率极低
//! （心跳 5s × 设备数），单连接 + WAL 足够；换来的是「无需连接池语义」的简单性。
//! 长事务只出现在显式的 `transaction()` 中（注册 / 授权 / 撤销 / ACL 发布）。
//!
//! **失败即回滚**：`with_state` 的闭包在事务内执行，闭包返回 `Err` 时**不提交**，
//! 保证不会出现「内存成功、磁盘半写」的中间态（与 `MemoryStore` 语义一致）。

use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};

use mobihop_proto::{AuditEvent, DeviceStatus, NodeId, SignedAcl};
use rusqlite::{params, Connection, OptionalExtension, Transaction};

use crate::store::{
    parse_node_id_str, ControlState, ControlStore, DeviceRecord, StoreError, UserRecord,
};

/// 数据库错误统一映射为 `StoreError::Corrupt`（携带上下文，便于定位）。
fn db_err(e: rusqlite::Error) -> StoreError {
    StoreError::Corrupt(format!("sqlite: {e}"))
}

/// 解析 `device_meta.tags` JSON：trim、去空字符串、非法 JSON 降级为空表。
fn parse_meta_tags(raw: &str) -> Vec<String> {
    let tags: Vec<String> = serde_json::from_str(raw).unwrap_or_default();
    tags.into_iter()
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
        .collect()
}

/// 取得互斥锁（中毒后继续使用：数据在 SQLite 里，进程内 panic 不该让服务永久不可用）。
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// SQLite 存储。
pub struct SqliteStore {
    conn: Mutex<Connection>,
    path: std::path::PathBuf,
}

mod schema;
pub use schema::SCHEMA_VERSION;

impl SqliteStore {
    /// 打开（或创建）数据库并完成迁移。目录不存在时自动创建。
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(path).map_err(db_err)?;
        // WAL：读写不互相阻塞；NORMAL 同步在「崩溃丢最后几条心跳」与「每次 fsync」之间取平衡
        // （审计/授权等关键写操作仍在事务内，且用户操作即时可见）。
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(db_err)?;
        conn.pragma_update(None, "synchronous", "NORMAL")
            .map_err(db_err)?;
        conn.pragma_update(None, "foreign_keys", "ON")
            .map_err(db_err)?;
        conn.pragma_update(None, "busy_timeout", 5000)
            .map_err(db_err)?;
        schema::migrate(&conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
            path: path.to_path_buf(),
        })
    }

    /// 纯内存数据库（测试 / 无持久化部署）。
    pub fn open_in_memory() -> Result<Self, StoreError> {
        let conn = Connection::open_in_memory().map_err(db_err)?;
        conn.pragma_update(None, "foreign_keys", "ON")
            .map_err(db_err)?;
        schema::migrate(&conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
            path: std::path::PathBuf::from(":memory:"),
        })
    }

    /// 数据库文件路径（`--data-dir` 下的 `control.db`）。
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// 在线备份：把整个数据库快照写到 `target`（`VACUUM INTO`）。
    ///
    /// 备份期间不阻塞读写（SQLite 保证一致性）；目标文件已存在时先删除，
    /// 避免 `VACUUM INTO` 报错掩盖真实问题。
    pub fn backup_to(&self, target: &Path) -> Result<u64, StoreError> {
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)?;
        }
        if target.exists() {
            std::fs::remove_file(target)?;
        }
        let conn = lock(&self.conn);
        let mut stmt = conn.prepare("VACUUM INTO ?1").map_err(db_err)?;
        stmt.execute(params![target.to_string_lossy()])
            .map_err(db_err)?;
        drop(stmt);
        drop(conn);
        Ok(std::fs::metadata(target)?.len())
    }

    /// 迁移版本（用于 `/api/v1/health` 与备份恢复校验）。
    pub fn schema_version(&self) -> u64 {
        let conn = lock(&self.conn);
        conn.query_row("SELECT MAX(version) FROM schema_migrations", [], |r| {
            r.get::<_, Option<i64>>(0)
        })
        .ok()
        .flatten()
        .unwrap_or(0) as u64
    }

    /// 定向单设备查询（心跳 / 结果回报热路径，不加载全量状态与审计）。
    fn device_record_direct(&self, node_id: &str) -> Option<DeviceRecord> {
        let conn = lock(&self.conn);
        conn.query_row(
            &format!("SELECT {DEVICE_COLUMNS} FROM devices WHERE node_id = ?1"),
            params![node_id],
            read_device,
        )
        .optional()
        .ok()
        .flatten()
    }

    /// 定向读取当前 ACL 与版本号。
    fn acl_current_direct(&self) -> (Option<SignedAcl>, u64) {
        let conn = lock(&self.conn);
        let acl_json: Option<String> = conn
            .query_row(
                "SELECT acl_json FROM acl_versions ORDER BY version DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional()
            .ok()
            .flatten();
        let acl = acl_json.and_then(|j| serde_json::from_str(&j).ok());
        let version = conn
            .query_row(
                "SELECT COALESCE(MAX(version), 0) FROM acl_versions",
                [],
                |r| r.get::<_, i64>(0),
            )
            .map(|v| v.max(0) as u64)
            .unwrap_or(0);
        (acl, version)
    }
}

/* ------------------------------------------------------------------ */
/* 行 → 领域对象                                                        */
/* ------------------------------------------------------------------ */

fn node_id(hex: &str) -> Option<NodeId> {
    parse_node_id_str(hex)
}

fn parse_status(s: &str) -> DeviceStatus {
    match s {
        "approved" => DeviceStatus::Approved,
        "revoked" => DeviceStatus::Revoked,
        _ => DeviceStatus::Pending,
    }
}

fn status_str(s: DeviceStatus) -> &'static str {
    match s {
        DeviceStatus::Pending => "pending",
        DeviceStatus::Approved => "approved",
        DeviceStatus::Revoked => "revoked",
    }
}

/// 读取设备行（列顺序固定，新增列只允许追加到末尾）。
fn read_device(row: &rusqlite::Row<'_>) -> rusqlite::Result<DeviceRecord> {
    let hex: String = row.get("node_id")?;
    let pubkey: Vec<u8> = row.get("identity_pubkey")?;
    let mut key = [0u8; 32];
    let n = pubkey.len().min(32);
    key[..n].copy_from_slice(&pubkey[..n]);
    Ok(DeviceRecord {
        node_id: node_id(&hex).unwrap_or(NodeId([0u8; 8])),
        identity_pubkey: key,
        hostname: row
            .get::<_, Option<String>>("hostname")?
            .unwrap_or_default(),
        os_arch: row.get::<_, Option<String>>("os_arch")?.unwrap_or_default(),
        status: parse_status(&row.get::<_, String>("status")?),
        virtual_ipv4: row
            .get::<_, Option<String>>("virtual_ipv4")?
            .and_then(|s| s.parse::<Ipv4Addr>().ok()),
        virtual_ipv6: row
            .get::<_, Option<String>>("virtual_ipv6")?
            .and_then(|s| s.parse::<Ipv6Addr>().ok()),
        registered_at_ms: row.get::<_, i64>("registered_at_ms")?.max(0) as u64,
        approved_at_ms: row
            .get::<_, Option<i64>>("approved_at_ms")?
            .map(|v| v.max(0) as u64),
        revoked_at_ms: row
            .get::<_, Option<i64>>("revoked_at_ms")?
            .map(|v| v.max(0) as u64),
    })
}

const DEVICE_COLUMNS: &str = "node_id, identity_pubkey, hostname, os_arch, status, virtual_ipv4, \
     virtual_ipv6, registered_at_ms, approved_at_ms, revoked_at_ms";

fn upsert_device(tx: &Transaction<'_>, d: &DeviceRecord) -> Result<(), StoreError> {
    tx.execute(
        "INSERT INTO devices (node_id, identity_pubkey, hostname, os_arch, status, virtual_ipv4, \
             virtual_ipv6, registered_at_ms, approved_at_ms, revoked_at_ms) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10) \
         ON CONFLICT(node_id) DO UPDATE SET hostname=excluded.hostname, os_arch=excluded.os_arch, \
             status=excluded.status, virtual_ipv4=excluded.virtual_ipv4, \
             virtual_ipv6=excluded.virtual_ipv6, approved_at_ms=excluded.approved_at_ms, \
             revoked_at_ms=excluded.revoked_at_ms",
        params![
            d.node_id.to_string(),
            d.identity_pubkey.to_vec(),
            d.hostname,
            d.os_arch,
            status_str(d.status),
            d.virtual_ipv4.map(|v| v.to_string()),
            d.virtual_ipv6.map(|v| v.to_string()),
            d.registered_at_ms as i64,
            d.approved_at_ms.map(|v| v as i64),
            d.revoked_at_ms.map(|v| v as i64),
        ],
    )
    .map_err(db_err)?;
    Ok(())
}

fn delete_device(tx: &Transaction<'_>, id: &str) -> Result<(), StoreError> {
    tx.execute("DELETE FROM devices WHERE node_id = ?1", params![id])
        .map_err(db_err)?;
    tx.execute(
        "DELETE FROM ipv4_allocations WHERE node_id = ?1",
        params![id],
    )
    .map_err(db_err)?;
    tx.execute(
        "DELETE FROM ipv6_allocations WHERE node_id = ?1",
        params![id],
    )
    .map_err(db_err)?;
    tx.execute("DELETE FROM device_meta WHERE node_id = ?1", params![id])
        .map_err(db_err)?;
    tx.execute("DELETE FROM devices_seen WHERE node_id = ?1", params![id])
        .map_err(db_err)?;
    Ok(())
}

/* ------------------------------------------------------------------ */
/* ControlStore 实现（M7 兼容面：State 快照 + 事务闭包）                 */
/* ------------------------------------------------------------------ */

impl SqliteStore {
    fn load_state(&self) -> Result<ControlState, StoreError> {
        let conn = lock(&self.conn);
        Self::load_state_from_conn(&conn)
    }

    fn load_state_from_conn(conn: &Connection) -> Result<ControlState, StoreError> {
        let mut state = ControlState::default();

        let mut stmt = conn
            .prepare(&format!(
                "SELECT {DEVICE_COLUMNS} FROM devices ORDER BY node_id"
            ))
            .map_err(db_err)?;
        let rows = stmt.query_map([], read_device).map_err(db_err)?;
        for row in rows {
            let d = row.map_err(db_err)?;
            state.devices.insert(d.node_id.to_string(), d);
        }

        let mut stmt = conn
            .prepare("SELECT node_id, ip FROM ipv4_allocations")
            .map_err(db_err)?;
        let rows = stmt
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
            .map_err(db_err)?;
        for row in rows {
            let (k, v) = row.map_err(db_err)?;
            state.ipv4_allocations.insert(k, v);
        }

        let mut stmt = conn
            .prepare("SELECT node_id, ip FROM ipv6_allocations")
            .map_err(db_err)?;
        let rows = stmt
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
            .map_err(db_err)?;
        for row in rows {
            let (k, v) = row.map_err(db_err)?;
            state.ipv6_allocations.insert(k, v);
        }

        let acl_json: Option<String> = conn
            .query_row(
                "SELECT acl_json FROM acl_versions ORDER BY version DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(db_err)?;
        if let Some(json) = acl_json {
            state.acl = serde_json::from_str(&json).ok();
        }
        state.acl_version = conn
            .query_row(
                "SELECT COALESCE(MAX(version), 0) FROM acl_versions",
                [],
                |r| r.get::<_, i64>(0),
            )
            .map_err(db_err)?
            .max(0) as u64;

        let mut tag_stmt = conn
            .prepare("SELECT node_id, tags FROM device_meta")
            .map_err(db_err)?;
        let tag_rows = tag_stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                ))
            })
            .map_err(db_err)?;
        for row in tag_rows {
            let (node_id, raw_tags) = row.map_err(db_err)?;
            let tags = parse_meta_tags(&raw_tags);
            if !tags.is_empty() {
                state.device_tags.insert(node_id, tags);
            }
        }

        state.audit = load_audit(conn, 10_000)?;
        Ok(state)
    }
}

fn load_audit(conn: &Connection, limit: usize) -> Result<Vec<AuditEvent>, StoreError> {
    let mut stmt = conn
        .prepare(
            "SELECT at_ms, actor, action, target, detail FROM audit \
             ORDER BY id DESC LIMIT ?1",
        )
        .map_err(db_err)?;
    let rows = stmt
        .query_map(params![limit as i64], |r| {
            let at_ms: i64 = r.get(0)?;
            let actor: String = r.get(1)?;
            let action: String = r.get(2)?;
            let target: Option<String> = r.get(3)?;
            let detail: String = r.get(4)?;
            Ok(AuditEvent {
                at_ms: at_ms.max(0) as u64,
                actor,
                action: crate::store::audit_action_from_str(&action),
                target: target.as_deref().and_then(node_id),
                detail,
            })
        })
        .map_err(db_err)?;
    let mut out: Vec<AuditEvent> = Vec::new();
    for row in rows {
        out.push(row.map_err(db_err)?);
    }
    // SQL 取「最新 limit 条（倒序）」，对外按时间正序返回（与内存实现一致）。
    out.reverse();
    Ok(out)
}

impl ControlStore for SqliteStore {
    fn state(&self) -> ControlState {
        // 与 `MemoryStore` 一致：读取失败降级为空状态（调用方均为展示/校验路径；
        // 写路径走 `with_state`，其错误会显式冒泡）。
        self.load_state().unwrap_or_default()
    }

    fn with_state(
        &self,
        f: &mut dyn FnMut(&mut ControlState) -> Result<(), StoreError>,
    ) -> Result<(), StoreError> {
        let mut conn = lock(&self.conn);
        // 全程持锁串行化读改写（禁止在 load 与 write 之间释放 Mutex 造成 TOCTOU 丢失更新）：
        // 先把当前状态读进内存，交给业务闭包完成校验与修改，成功后再在单个 SQLite 事务内落盘。
        let mut state = Self::load_state_from_conn(&conn)?;
        let snapshot = state.clone();
        f(&mut state)?;
        let tx = conn.transaction().map_err(db_err)?;
        // 设备：只处理有变化的部分（BTreeMap 比较，避免每次心跳全量重写）。
        for (key, record) in &state.devices {
            match snapshot.devices.get(key) {
                Some(old) if old == record => {}
                _ => upsert_device(&tx, record)?,
            }
        }
        for key in snapshot.devices.keys() {
            if !state.devices.contains_key(key) {
                delete_device(&tx, key)?;
            }
        }
        // IP 分配：整体替换（表很小，语义最直白）。
        tx.execute("DELETE FROM ipv4_allocations", [])
            .map_err(db_err)?;
        for (k, v) in &state.ipv4_allocations {
            tx.execute(
                "INSERT INTO ipv4_allocations (node_id, ip) VALUES (?1, ?2)",
                params![k, v],
            )
            .map_err(db_err)?;
        }
        tx.execute("DELETE FROM ipv6_allocations", [])
            .map_err(db_err)?;
        for (k, v) in &state.ipv6_allocations {
            tx.execute(
                "INSERT INTO ipv6_allocations (node_id, ip) VALUES (?1, ?2)",
                params![k, v],
            )
            .map_err(db_err)?;
        }
        // ACL：版本号单调，只追加不覆盖。
        if let Some(acl) = &state.acl {
            if acl.version > snapshot.acl.as_ref().map(|a| a.version).unwrap_or(0) {
                let json =
                    serde_json::to_string(acl).map_err(|e| StoreError::Corrupt(e.to_string()))?;
                tx.execute(
                    "INSERT OR REPLACE INTO acl_versions (version, issued_at_ms, acl_json) \
                     VALUES (?1, ?2, ?3)",
                    params![acl.version as i64, acl.issued_at_ms as i64, json],
                )
                .map_err(db_err)?;
            }
        }
        // 审计：只追加新增条目（闭包总是 push 到末尾）。
        for event in state.audit.iter().skip(snapshot.audit.len()) {
            insert_audit(&tx, event)?;
        }
        // 设备标签：在同一 SQLite 事务内把差量写入 `device_meta.tags`，与 ACL 版本同事务提交。
        // 清标签用 upsert `tags = '[]'` 而非 DELETE，保留同一行的 alias/notes/blocked。
        // 注意：持锁期间不可另调 `self.device_tags()`（会重入 `self.conn` 的 Mutex 死锁），故直接用内存差量。
        for (key, tags) in &state.device_tags {
            if state.devices.contains_key(key) && snapshot.device_tags.get(key) != Some(tags) {
                let json =
                    serde_json::to_string(tags).map_err(|e| StoreError::Corrupt(e.to_string()))?;
                tx.execute(
                    "INSERT INTO device_meta (node_id, tags) VALUES (?1, ?2) \
                     ON CONFLICT(node_id) DO UPDATE SET tags = excluded.tags",
                    params![key, json],
                )
                .map_err(db_err)?;
            }
        }
        for key in snapshot.device_tags.keys() {
            if !state.device_tags.contains_key(key) && state.devices.contains_key(key) {
                tx.execute(
                    "INSERT INTO device_meta (node_id, tags) VALUES (?1, '[]') \
                     ON CONFLICT(node_id) DO UPDATE SET tags = '[]'",
                    params![key],
                )
                .map_err(db_err)?;
            }
        }
        tx.commit().map_err(db_err)?;
        Ok(())
    }

    fn device_record(&self, node_id: &str) -> Option<DeviceRecord> {
        self.device_record_direct(node_id)
    }

    fn acl_current(&self) -> (Option<SignedAcl>, u64) {
        self.acl_current_direct()
    }

    /// P0-5：读取 `device_meta.tags`（管理员分配的分组标签），用于 ACL 标签背书。
    fn device_tags(&self) -> Vec<(String, Vec<String>)> {
        let conn = lock(&self.conn);
        let mut stmt = match conn.prepare("SELECT node_id, tags FROM device_meta") {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Option<String>>(1)?.unwrap_or_default(),
            ))
        });
        let Ok(rows) = rows else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for row in rows.flatten() {
            let tags = parse_meta_tags(&row.1);
            if !tags.is_empty() {
                out.push((row.0, tags));
            }
        }
        out
    }
}

fn insert_audit(tx: &Transaction<'_>, event: &AuditEvent) -> Result<(), StoreError> {
    tx.execute(
        "INSERT INTO audit (at_ms, actor, action, target, detail, kind) \
         VALUES (?1, ?2, ?3, ?4, ?5, 'node')",
        params![
            event.at_ms as i64,
            event.actor,
            crate::store::audit_action_str(event.action),
            event.target.map(|t| t.to_string()),
            event.detail,
        ],
    )
    .map_err(db_err)?;
    Ok(())
}

/// 管理员审计（迭代 5 新增：控制台操作用独立来源，与节点事件共用一张表但 `kind` 区分）。
pub fn insert_admin_audit(
    tx: &Transaction<'_>,
    admin_id: Option<&str>,
    actor: &str,
    action: &str,
    target: Option<&str>,
    detail: &str,
    at_ms: u64,
) -> Result<(), StoreError> {
    tx.execute(
        "INSERT INTO audit (at_ms, actor, action, target, detail, kind, admin_id) \
         VALUES (?1, ?2, ?3, ?4, ?5, 'admin', ?6)",
        params![at_ms as i64, actor, action, target, detail, admin_id],
    )
    .map_err(db_err)?;
    Ok(())
}

/// 用户行读取（供 `auth` 模块使用）。
pub(crate) fn read_user(row: &rusqlite::Row<'_>) -> rusqlite::Result<UserRecord> {
    Ok(UserRecord {
        id: row.get("id")?,
        username: row.get("username")?,
        role: row.get("role")?,
        password_hash: row.get("password_hash")?,
        created_at_ms: row.get::<_, i64>("created_at_ms")?.max(0) as u64,
        disabled: row.get::<_, i64>("disabled")? != 0,
        must_change: row.get::<_, i64>("must_change")? != 0,
    })
}

/// 公开别名（`db` 在 crate 外可见，`read_user` 供 `auth` 使用）。
pub(crate) use read_user as read_user_row;

/// 共享 SqliteStore 句柄。
pub fn sqlite_store(path: &Path) -> Result<Arc<SqliteStore>, StoreError> {
    Ok(Arc::new(SqliteStore::open(path)?))
}

/// 测试 / 无落盘部署用内存库。
pub fn memory_sqlite() -> Result<Arc<SqliteStore>, StoreError> {
    Ok(Arc::new(SqliteStore::open_in_memory()?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use mobihop_proto::{AclAction, AuditAction, SignedAcl};

    fn rec(hex: &str, status: DeviceStatus) -> DeviceRecord {
        DeviceRecord {
            node_id: parse_node_id_str(hex).unwrap(),
            identity_pubkey: [7u8; 32],
            hostname: "host".into(),
            os_arch: "linux-x86_64".into(),
            status,
            virtual_ipv4: None,
            virtual_ipv6: None,
            registered_at_ms: 1,
            approved_at_ms: None,
            revoked_at_ms: None,
        }
    }

    #[test]
    fn state_roundtrips_through_sqlite() {
        let store = SqliteStore::open_in_memory().unwrap();
        store
            .with_state(&mut |state| {
                state.devices.insert(
                    "0011223344556677".into(),
                    rec("0011223344556677", DeviceStatus::Approved),
                );
                state
                    .ipv4_allocations
                    .insert("0011223344556677".into(), "10.77.0.5".into());
                state.audit.push(AuditEvent {
                    at_ms: 5,
                    actor: "host".into(),
                    action: AuditAction::Register,
                    target: None,
                    detail: "注册".into(),
                });
                Ok(())
            })
            .unwrap();
        let state = store.state();
        assert_eq!(state.devices.len(), 1);
        assert_eq!(state.ipv4_allocations.len(), 1);
        assert_eq!(state.audit.len(), 1);
    }

    #[test]
    fn failed_closure_writes_nothing() {
        let store = SqliteStore::open_in_memory().unwrap();
        let err = store.with_state(&mut |state| {
            state.devices.insert(
                "0011223344556677".into(),
                rec("0011223344556677", DeviceStatus::Pending),
            );
            Err(StoreError::Corrupt("boom".into()))
        });
        assert!(err.is_err());
        assert_eq!(store.state().devices.len(), 0, "失败必须整体回滚");
    }

    #[test]
    fn acl_versions_are_append_only_and_latest_wins() {
        let store = SqliteStore::open_in_memory().unwrap();
        for v in 1..=3u64 {
            store
                .with_state(&mut |state| {
                    state.acl_version = v;
                    state.acl = Some(SignedAcl {
                        version: v,
                        network_id: [0u8; 32],
                        issued_at_ms: v,
                        default_action: AclAction::Deny,
                        rules: Vec::new(),
                        peer_tags: Vec::new(),
                        issuer_pubkey: [1u8; 32],
                        signature: vec![2u8; 64],
                        sig_version: None,
                        raw_signed_bytes: None,
                    });
                    Ok(())
                })
                .unwrap();
        }
        let state = store.state();
        assert_eq!(state.acl_version, 3);
        assert_eq!(state.acl.unwrap().version, 3);
    }

    #[test]
    fn audit_is_appended_not_duplicated() {
        let store = SqliteStore::open_in_memory().unwrap();
        for i in 0..3u64 {
            store
                .with_state(&mut |state| {
                    state.audit.push(AuditEvent {
                        at_ms: i,
                        actor: "a".into(),
                        action: AuditAction::Heartbeat,
                        target: None,
                        detail: format!("e{i}"),
                    });
                    Ok(())
                })
                .unwrap();
        }
        let state = store.state();
        assert_eq!(state.audit.len(), 3);
        assert_eq!(state.audit[2].detail, "e2");
    }

    #[test]
    fn device_tags_sync_in_with_state_preserves_meta_and_rolls_back() {
        let store = SqliteStore::open_in_memory().unwrap();
        let key = "0011223344556677";
        store
            .with_state(&mut |state| {
                state
                    .devices
                    .insert(key.into(), rec(key, DeviceStatus::Approved));
                state
                    .device_tags
                    .insert(key.into(), vec!["admin".into(), "prod".into()]);
                Ok(())
            })
            .unwrap();
        assert_eq!(
            store.device_tags(),
            vec![(key.to_string(), vec!["admin".into(), "prod".into()])]
        );

        // 模拟控制台写入了 alias / notes / blocked。
        {
            let conn = lock(&store.conn);
            conn.execute(
                "UPDATE device_meta SET alias = 'a1', notes = 'n1', blocked = 1 WHERE node_id = ?1",
                params![key],
            )
            .unwrap();
        }

        // 更新再清空 tags：alias / notes / blocked 必须保留，行不能被删。
        store
            .with_state(&mut |state| {
                state.device_tags.insert(key.into(), vec!["guest".into()]);
                Ok(())
            })
            .unwrap();
        store
            .with_state(&mut |state| {
                state.device_tags.clear();
                Ok(())
            })
            .unwrap();
        assert!(store.device_tags().is_empty());
        assert!(store.state().device_tags.is_empty());
        {
            let conn = lock(&store.conn);
            let row: (String, String, i64) = conn
                .query_row(
                    "SELECT COALESCE(alias, ''), COALESCE(notes, ''), blocked \
                     FROM device_meta WHERE node_id = ?1",
                    params![key],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .unwrap();
            assert_eq!(row, ("a1".into(), "n1".into(), 1));
        }

        // 闭包失败：标签变更必须整体回滚。
        let err = store.with_state(&mut |state| {
            state.device_tags.insert(key.into(), vec!["evil".into()]);
            Err(StoreError::Corrupt("boom".into()))
        });
        assert!(err.is_err());
        assert!(store.device_tags().is_empty());
        assert!(store.state().device_tags.is_empty());
    }

    #[test]
    fn backup_produces_readable_copy() {
        let dir = std::env::temp_dir().join(format!("mh-ctl-backup-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = SqliteStore::open(&dir.join("control.db")).unwrap();
        store
            .with_state(&mut |state| {
                state.devices.insert(
                    "0011223344556677".into(),
                    rec("0011223344556677", DeviceStatus::Approved),
                );
                Ok(())
            })
            .unwrap();
        let backup = dir.join("backup.db");
        let bytes = store.backup_to(&backup).unwrap();
        assert!(bytes > 0);
        let restored = SqliteStore::open(&backup).unwrap();
        assert_eq!(restored.state().devices.len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
