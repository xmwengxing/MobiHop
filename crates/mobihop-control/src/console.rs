//! 迭代 5：云控制台业务层（设备视图 / 在线状态机 / 告警 / enrollment / 远程动作 / 审计）。
//!
//! 与 `ControlService` 的分工：
//! - `ControlService` 负责 **M7 授权生命周期**（注册 → 授权 → 撤销、IPAM、ACL 签发）；
//! - 本模块负责 **运维视图与防失联**：心跳驱动的在线状态、告警、白名单远程动作、
//!   enrollment token、审计导出、在线备份。
//!
//! 在线判定（开发计划 §3.4）：
//! - 心跳周期默认 **5s**；`≤ 15s` 未心跳 → `degraded`；`> 30s` → `offline`；
//! - 状态由**心跳时间戳**推导（`heartbeat_tick` 周期重算），不依赖请求偶然触发；
//! - `online/degraded/offline` 与授权状态（`pending/approved/revoked`）**分开**：
//!   撤销设备也可能还在发心跳（因为控制面停止下发 ACL），二者不可混为一个字段。
//!
//! 远程动作（§3.4 第 3 层）：
//! - 封闭白名单 `collect_diagnostics` / `reload_config` / `restart_service` /
//!   `rotate_enrollment` / `upgrade`；
//! - 指令体由控制面独立 Ed25519 密钥签名（与 ACL 签发密钥**相同**——同为控制面权威密钥，
//!   节点侧已有该公钥的信任锚，无需新增分发通道）；
//! - 带 `expires_at_ms`（默认 300s）与幂等 `id`；节点执行前必须验签 + 查过期 + 查 node_id。

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use mobihop_crypto::identity::IdentityKey;
use mobihop_proto::{
    ControlCommand, DeviceStatus, HeartbeatRequest, HeartbeatResponse, NodeId, RegisterRequest,
};
use rand::RngCore;
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};

use crate::auth::{token_digest, AuthError};
use crate::db::insert_admin_audit;
use crate::store::{audit_action_from_str, parse_node_id_str, StoreError};
use crate::ControlService;

/// 心跳周期（控制面下发，节点按其执行）。
pub const HEARTBEAT_MS: u64 = 5_000;
/// 超过该时长未心跳 → `degraded`。
pub const DEGRADED_AFTER_MS: u64 = 15_000;
/// 超过该时长未心跳 → `offline`。
pub const OFFLINE_AFTER_MS: u64 = 30_000;
/// 版本过旧告警阈值（低于该版本的在线设备产生告警）。
pub const OUTDATED_BELOW: &str = "0.1.0";
/// 远程动作默认有效期。
pub const DEFAULT_COMMAND_TTL_S: u64 = 300;
/// 已投递（delivered）但未收到结单的动作，超过该时长后允许重新投递。
/// 节点侧按动作 id 幂等去重（`control_client::execute_command`），重复投递安全。
pub const COMMAND_REDELIVER_AFTER_MS: i64 = 60_000;
/// 审计保留条数上限（超出后由巡检任务裁剪）。
pub const AUDIT_RETAIN: usize = 50_000;

/// 控制台错误。
#[derive(Debug, thiserror::Error)]
pub enum ConsoleError {
    #[error("未找到：{0}")]
    NotFound(String),
    #[error("冲突：{0}")]
    Conflict(String),
    #[error("参数错误：{0}")]
    BadRequest(String),
    #[error("存储错误：{0}")]
    Db(String),
}

impl From<rusqlite::Error> for ConsoleError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Db(format!("sqlite: {e}"))
    }
}

impl From<StoreError> for ConsoleError {
    fn from(e: StoreError) -> Self {
        Self::Db(e.to_string())
    }
}

pub(crate) fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    rand::thread_rng().fill_bytes(&mut buf);
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

/// 设备在线状态（由心跳推导）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OnlineState {
    Online,
    Degraded,
    Offline,
}

impl OnlineState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Online => "online",
            Self::Degraded => "degraded",
            Self::Offline => "offline",
        }
    }

    /// 纯函数判定（便于单测：给定「上次心跳」与「现在」）。
    pub fn from_ages(last_ok_ms: Option<u64>, last_seen_ms: Option<u64>, now: u64) -> Self {
        // 优先用「最后成功心跳」：心跳失败（例如节点侧网络故障但 TCP 仍通）也要退化为 degraded。
        let reference = last_ok_ms.or(last_seen_ms);
        let Some(t) = reference else {
            return Self::Offline;
        };
        let age = now.saturating_sub(t);
        if age > OFFLINE_AFTER_MS {
            Self::Offline
        } else if age > DEGRADED_AFTER_MS {
            Self::Degraded
        } else {
            Self::Online
        }
    }
}

/// 设备列表 / 详情视图（前端契约）。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceView {
    pub node_id: String,
    /// 运维别名（未设置时回退 hostname）。
    pub alias: String,
    pub hostname: String,
    pub os_arch: String,
    pub platform: String,
    pub version: String,
    /// 授权生命周期：`pending` / `approved` / `revoked`。
    pub status: String,
    /// 在线状态：`online` / `degraded` / `offline`。
    pub online: String,
    pub virtual_ipv4: Option<String>,
    pub virtual_ipv6: Option<String>,
    pub registered_at_ms: u64,
    pub approved_at_ms: Option<u64>,
    pub revoked_at_ms: Option<u64>,
    pub last_seen_ms: Option<u64>,
    pub last_ok_ms: Option<u64>,
    pub last_ip: Option<String>,
    pub consecutive_miss: u64,
    pub tags: Vec<String>,
    pub blocked: bool,
    pub notes: Option<String>,
    pub open_alerts: usize,
}

/// 网络实体。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkView {
    pub id: String,
    pub name: String,
    pub ipv4_pool: String,
    pub ipv6_pool: Option<String>,
    pub description: Option<String>,
    pub created_at_ms: u64,
    pub archived: bool,
    pub member_count: usize,
    pub acl_version: u64,
}

/// enrollment token 视图（**绝不含明文**）。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnrollmentTokenView {
    pub id: String,
    pub network_id: String,
    pub created_by: Option<String>,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    pub max_uses: u32,
    pub used_count: u32,
    pub revoked: bool,
    pub note: Option<String>,
    pub expired: bool,
}

/// 新建 enrollment token 的应答（**明文只出现这一次**）。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnrollmentTokenCreated {
    pub id: String,
    pub token: String,
    pub expires_at_ms: u64,
    pub max_uses: u32,
    /// 可直接粘贴到节点配置的一行命令（含 token 明文，只显示一次）。
    pub join_command: String,
}

/// 远程动作视图。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CommandView {
    pub id: String,
    pub node_id: String,
    pub action: String,
    pub payload: String,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub state: String,
    pub result: Option<String>,
    pub updated_at_ms: u64,
    pub expired: bool,
}

/// 告警视图。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AlertView {
    pub id: String,
    pub kind: String,
    pub severity: String,
    pub node_id: Option<String>,
    pub message: String,
    pub detail: Option<String>,
    pub opened_at_ms: u64,
    pub closed_at_ms: Option<u64>,
    pub acked_at_ms: Option<u64>,
}

/// 审计条目（节点事件 + 控制台操作统一视图）。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditView {
    pub id: i64,
    pub at_ms: u64,
    pub actor: String,
    pub action: String,
    pub target: Option<String>,
    pub detail: String,
    pub kind: String,
}

/// 总览。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Summary {
    pub devices_total: usize,
    pub devices_online: usize,
    pub devices_degraded: usize,
    pub devices_offline: usize,
    pub devices_pending: usize,
    pub devices_revoked: usize,
    pub alerts_open: usize,
    pub alerts_high: usize,
    pub acl_version: u64,
    pub networks: usize,
    pub enrollment_active: usize,
    pub commands_pending: usize,
    pub sessions: usize,
    pub version_distribution: BTreeMap<String, usize>,
    pub generated_at_ms: u64,
}

/// 控制台存储 + 业务。
pub struct ConsoleStore {
    conn: Mutex<rusqlite::Connection>,
    issuer: IdentityKey,
    data_dir: PathBuf,
    service: std::sync::Weak<ControlService>,
}

impl ConsoleStore {
    /// 打开（独立连接；与 `SqliteStore` 共用同一数据库文件，WAL 下并发安全）。
    pub fn open(
        db_path: &Path,
        data_dir: &Path,
        issuer: IdentityKey,
        service: std::sync::Weak<ControlService>,
    ) -> Result<Self, ConsoleError> {
        let conn = rusqlite::Connection::open(db_path)?;
        conn.pragma_update(None, "busy_timeout", 5000)?;
        Ok(Self {
            conn: Mutex::new(conn),
            issuer,
            data_dir: data_dir.to_path_buf(),
            service,
        })
    }

    pub fn schema_version(&self) -> u64 {
        let conn = lock(&self.conn);
        conn.query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
            [],
            |r| r.get::<_, i64>(0),
        )
        .unwrap_or(0)
        .max(0) as u64
    }

    /* ---------------- 心跳驱动 ---------------- */

    /// 心跳后处理：在线状态、版本记录、告警收敛、远程动作终态回填。
    pub fn on_heartbeat(&self, req: &HeartbeatRequest) -> Result<(), ConsoleError> {
        let now = now_ms();
        let hex = req.node_id.to_string();
        {
            let conn = lock(&self.conn);
            conn.execute(
                "INSERT INTO devices_seen (node_id, first_seen_ms, last_seen_ms, last_ok_ms, \
                     last_version, consecutive_miss, online) VALUES (?1, ?2, ?2, ?2, ?3, 0, 1) \
                 ON CONFLICT(node_id) DO UPDATE SET last_seen_ms = ?2, last_ok_ms = ?2, \
                     last_version = COALESCE(?3, last_version), consecutive_miss = 0, online = 1",
                params![hex, now as i64, req.version.clone()],
            )?;
            if let Some(version) = &req.version {
                conn.execute(
                    "UPDATE device_meta SET version = ?1 WHERE node_id = ?2",
                    params![version, hex],
                )?;
            }
            // Store only known, implemented actions from a verified heartbeat. An old
            // node reports no capabilities: keep only the legacy diagnostics baseline.
            let actions: Vec<_> = ControlCommand::IMPLEMENTED
                .into_iter()
                .filter(|action| {
                    req.supported_actions
                        .as_ref()
                        .is_none_or(|set| set.iter().any(|s| s == action))
                })
                .collect();
            conn.execute("INSERT INTO settings(key,value) VALUES (?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value WHERE settings.value!=excluded.value",params![format!("actions:{hex}"),serde_json::to_string(&actions).map_err(|_| ConsoleError::Db("能力编码失败".into()))?])?;
        }
        // 在线恢复：关闭 offline / heartbeat_timeout 告警。
        self.close_alert_for(&hex, "offline")?;
        self.close_alert_for(&hex, "heartbeat_timeout")?;
        // 版本过旧：开/关告警（按字符串比较语义化版本；非法值不告警，避免误报）。
        if let Some(version) = &req.version {
            if version_is_outdated(version, OUTDATED_BELOW) {
                self.open_alert(
                    "outdated_version",
                    "info",
                    Some(&hex),
                    &format!("节点版本 {version} 低于 {OUTDATED_BELOW}"),
                    Some("升级到最新版本以获得安全修复"),
                )?;
            } else {
                self.close_alert_for(&hex, "outdated_version")?;
            }
        }
        // 远程动作：节点汇报已执行到的序号 → 把更早的 pending 标记为 delivered。
        if let Some(seq) = req.command_seq {
            let conn = lock(&self.conn);
            conn.execute(
                "UPDATE device_meta SET last_seq = MAX(last_seq, ?1) WHERE node_id = ?2",
                params![seq as i64, hex],
            )?;
        }
        Ok(())
    }

    /// 巡检（周期任务）：重算在线状态、开告警、裁剪审计、清理过期会话。
    pub fn heartbeat_tick(&self, auth: &crate::auth::AuthStore) -> Result<(), ConsoleError> {
        let now = now_ms();
        let rows: Vec<(String, Option<i64>, Option<i64>)> = {
            let conn = lock(&self.conn);
            let mut stmt = conn.prepare(
                "SELECT s.node_id, s.last_seen_ms, s.last_ok_ms FROM devices_seen s \
                 JOIN devices d ON d.node_id = s.node_id \
                 WHERE d.status = 'approved'",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Option<i64>>(1)?,
                    r.get::<_, Option<i64>>(2)?,
                ))
            })?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            out
        };
        for (node, seen, ok) in rows {
            let state = OnlineState::from_ages(
                ok.map(|v| v.max(0) as u64),
                seen.map(|v| v.max(0) as u64),
                now,
            );
            {
                let conn = lock(&self.conn);
                conn.execute(
                    "UPDATE devices_seen SET online = ?1, consecutive_miss = consecutive_miss + \
                         CASE WHEN ?1 = 1 THEN 0 ELSE 1 END WHERE node_id = ?2",
                    params![i64::from(state == OnlineState::Online), node],
                )?;
            }
            match state {
                OnlineState::Online => {
                    self.close_alert_for(&node, "offline")?;
                    self.close_alert_for(&node, "heartbeat_timeout")?;
                }
                OnlineState::Degraded => {
                    self.open_alert(
                        "heartbeat_timeout",
                        "warning",
                        Some(&node),
                        "心跳延迟超过 15s",
                        Some("检查节点网络/服务，或等待其自行恢复"),
                    )?;
                }
                OnlineState::Offline => {
                    self.close_alert_for(&node, "heartbeat_timeout")?;
                    self.open_alert(
                        "offline",
                        "high",
                        Some(&node),
                        "设备离线超过 30s",
                        Some("检查网络、systemd/SCM 服务状态与配置文件"),
                    )?;
                }
            }
        }
        // 远程动作过期：pending → expired（节点再也拿不到）。
        {
            let conn = lock(&self.conn);
            conn.execute(
                // pending 与 delivered 都要过期：控制面标记 delivered 后节点可能因网络
                // 抖动从未收到应答，若只过期 pending，这类指令会永久卡在 delivered。
                "UPDATE commands SET state = 'expired', updated_at_ms = ?1 \
                 WHERE state IN ('pending', 'delivered') AND expires_at_ms <= ?1",
                params![now as i64],
            )?;
            // 审计日志按 AUDIT_RETAIN 保留上限裁剪（保留最新记录，防止长期运行库体积无限膨胀）。
            conn.execute(
                "DELETE FROM audit WHERE id <= COALESCE((\
                     SELECT id FROM audit ORDER BY id DESC LIMIT 1 OFFSET ?1\
                 ), 0)",
                params![AUDIT_RETAIN as i64],
            )?;
        }
        // 过期会话、孤儿 CSRF 与陈旧登录记录清理。
        let _ = auth.prune();
        Ok(())
    }

    /* ---------------- 设备 ---------------- */

    fn device_rows(
        &self,
        status: Option<&str>,
        q: Option<&str>,
    ) -> Result<Vec<DeviceView>, ConsoleError> {
        let now = now_ms();
        let conn = lock(&self.conn);
        let mut stmt = conn.prepare(
            "SELECT d.node_id, d.hostname, d.os_arch, d.status, d.virtual_ipv4, d.virtual_ipv6, \
                 d.registered_at_ms, d.approved_at_ms, d.revoked_at_ms, \
                 m.alias, m.tags, m.platform, m.version, m.notes, m.blocked, \
                 s.last_seen_ms, s.last_ok_ms, s.last_ip, s.consecutive_miss, \
                 (SELECT COUNT(*) FROM alerts a WHERE a.node_id = d.node_id AND a.closed_at_ms IS NULL) \
             FROM devices d \
             LEFT JOIN device_meta m ON m.node_id = d.node_id \
             LEFT JOIN devices_seen s ON s.node_id = d.node_id \
             ORDER BY d.hostname, d.node_id",
        )?;
        let rows = stmt.query_map([], |r| {
            let node: String = r.get(0)?;
            let hostname: Option<String> = r.get(1)?;
            let alias: Option<String> = r.get(9)?;
            Ok(DeviceView {
                node_id: node.clone(),
                alias: alias
                    .clone()
                    .unwrap_or_else(|| hostname.clone().unwrap_or_default()),
                hostname: hostname.unwrap_or_default(),
                os_arch: r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                platform: r.get::<_, Option<String>>(11)?.unwrap_or_default(),
                version: r.get::<_, Option<String>>(12)?.unwrap_or_default(),
                status: r.get(3)?,
                online: "offline".to_string(),
                virtual_ipv4: r.get(4)?,
                virtual_ipv6: r.get(5)?,
                registered_at_ms: r.get::<_, i64>(6)?.max(0) as u64,
                approved_at_ms: r.get::<_, Option<i64>>(7)?.map(|v| v.max(0) as u64),
                revoked_at_ms: r.get::<_, Option<i64>>(8)?.map(|v| v.max(0) as u64),
                last_seen_ms: r.get::<_, Option<i64>>(15)?.map(|v| v.max(0) as u64),
                last_ok_ms: r.get::<_, Option<i64>>(16)?.map(|v| v.max(0) as u64),
                last_ip: r.get(17)?,
                consecutive_miss: r.get::<_, Option<i64>>(18)?.unwrap_or(0).max(0) as u64,
                tags: serde_json::from_str::<Vec<String>>(
                    &r.get::<_, Option<String>>(10)?.unwrap_or_default(),
                )
                .unwrap_or_default(),
                blocked: r.get::<_, Option<i64>>(14)?.unwrap_or(0) != 0,
                notes: r.get(13)?,
                open_alerts: r.get::<_, i64>(19)?.max(0) as usize,
            })
        })?;
        let mut list = Vec::new();
        for row in rows {
            let mut d = row?;
            let online = if d.status == "approved" {
                OnlineState::from_ages(d.last_ok_ms, d.last_seen_ms, now)
            } else {
                OnlineState::Offline
            };
            d.online = online.as_str().to_string();
            list.push(d);
        }
        drop(stmt);
        drop(conn);
        let list = list
            .into_iter()
            .filter(|d| {
                status
                    .map(|s| d.online == s || d.status == s)
                    .unwrap_or(true)
            })
            .filter(|d| {
                q.map(|needle| {
                    let n = needle.to_ascii_lowercase();
                    d.node_id.contains(&n)
                        || d.alias.to_ascii_lowercase().contains(&n)
                        || d.hostname.to_ascii_lowercase().contains(&n)
                        || d.virtual_ipv4.as_deref().unwrap_or("").contains(&n)
                        || d.tags.iter().any(|t| t.to_ascii_lowercase().contains(&n))
                })
                .unwrap_or(true)
            })
            .collect();
        Ok(list)
    }

    pub fn devices(
        &self,
        status: Option<&str>,
        q: Option<&str>,
    ) -> Result<Vec<DeviceView>, ConsoleError> {
        self.device_rows(status, q)
    }

    pub fn device_detail(&self, node_id: &str) -> Result<serde_json::Value, ConsoleError> {
        let list = self.device_rows(None, None)?;
        let device = list
            .into_iter()
            .find(|d| d.node_id == node_id)
            .ok_or_else(|| ConsoleError::NotFound(node_id.to_string()))?;
        let commands = self.commands(Some(node_id), 20)?;
        let alerts: Vec<AlertView> = self
            .alerts(200)?
            .into_iter()
            .filter(|a| a.node_id.as_deref() == Some(node_id))
            .collect();
        let logs = self.device_logs(node_id)?;
        let supported_actions = if device.status == "approved" && !device.blocked {
            supported_device_actions(&lock(&self.conn), node_id)?
        } else {
            Vec::new()
        };
        let (acl_version, acl_default) = {
            let conn = lock(&self.conn);
            let version: i64 = conn
                .query_row(
                    "SELECT COALESCE(MAX(version), 0) FROM acl_versions",
                    [],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            let default: Option<String> = conn
                .query_row(
                    "SELECT acl_json FROM acl_versions ORDER BY version DESC LIMIT 1",
                    [],
                    |r| r.get(0),
                )
                .optional()?;
            let default = default
                .and_then(|j| serde_json::from_str::<serde_json::Value>(&j).ok())
                .and_then(|v| v.get("default_action").cloned())
                .map(|v| v.to_string());
            (version.max(0) as u64, default)
        };
        Ok(serde_json::json!({
            "device": device,
            "supportedActions": supported_actions,
            "commands": commands,
            "alerts": alerts,
            "logs": logs,
            "aclVersion": acl_version,
            "aclDefaultAction": acl_default,
        }))
    }

    pub fn patch_device(
        &self,
        node_id: &str,
        alias: Option<&str>,
        tags: Option<&[String]>,
        notes: Option<&str>,
        blocked: Option<bool>,
    ) -> Result<DeviceView, ConsoleError> {
        {
            let conn = lock(&self.conn);
            let exists: Option<i64> = conn
                .query_row(
                    "SELECT 1 FROM devices WHERE node_id = ?1",
                    params![node_id],
                    |r| r.get(0),
                )
                .optional()?;
            if exists.is_none() {
                return Err(ConsoleError::NotFound(node_id.to_string()));
            }
            if let Some(alias) = alias {
                if alias.chars().count() > 64 {
                    return Err(ConsoleError::BadRequest("别名最长 64 字符".into()));
                }
            }
            if let Some(tags) = tags {
                if tags.len() > 32 {
                    return Err(ConsoleError::BadRequest("标签最多 32 个".into()));
                }
                for t in tags {
                    if t.trim().is_empty() || t.chars().count() > 32 {
                        return Err(ConsoleError::BadRequest("标签需为 1–32 字符".into()));
                    }
                }
            }
            conn.execute(
                "INSERT INTO device_meta (node_id) VALUES (?1) ON CONFLICT(node_id) DO NOTHING",
                params![node_id],
            )?;
            if let Some(alias) = alias {
                conn.execute(
                    "UPDATE device_meta SET alias = ?1 WHERE node_id = ?2",
                    params![alias.trim(), node_id],
                )?;
            }
            if let Some(tags) = tags {
                let json = serde_json::to_string(tags).unwrap_or_else(|_| "[]".into());
                conn.execute(
                    "UPDATE device_meta SET tags = ?1 WHERE node_id = ?2",
                    params![json, node_id],
                )?;
            }
            if let Some(notes) = notes {
                conn.execute(
                    "UPDATE device_meta SET notes = ?1 WHERE node_id = ?2",
                    params![notes, node_id],
                )?;
            }
            if let Some(blocked) = blocked {
                conn.execute(
                    "UPDATE device_meta SET blocked = ?1 WHERE node_id = ?2",
                    params![i64::from(blocked), node_id],
                )?;
            }
        }
        let list = self.device_rows(None, None)?;
        list.into_iter()
            .find(|d| d.node_id == node_id)
            .ok_or_else(|| ConsoleError::NotFound(node_id.to_string()))
    }

    /// 设备最近上报的诊断日志（节点通过 `collect_diagnostics` 动作回报，存 `settings`）。
    pub fn device_logs(&self, node_id: &str) -> Result<Vec<String>, ConsoleError> {
        let conn = lock(&self.conn);
        let raw: Option<String> = conn
            .query_row(
                "SELECT value FROM settings WHERE key = ?1",
                params![format!("logs:{node_id}")],
                |r| r.get(0),
            )
            .optional()?;
        Ok(raw
            .and_then(|j| serde_json::from_str::<Vec<String>>(&j).ok())
            .unwrap_or_default())
    }

    /// 节点回报诊断日志（由 `/heartbeat` 扩展或 `collect_diagnostics` 结果写入）。
    pub fn store_device_logs(&self, node_id: &str, lines: &[String]) -> Result<(), ConsoleError> {
        // 只保留最后 200 行，且行数/长度受限，避免被节点写入撑爆库。
        let clipped: Vec<String> = lines
            .iter()
            .rev()
            .take(200)
            .map(|l| l.chars().take(500).collect::<String>())
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        let json = serde_json::to_string(&clipped).unwrap_or_else(|_| "[]".into());
        let conn = lock(&self.conn);
        conn.execute(
            "INSERT OR REPLACE INTO settings (key, value) VALUES (?1, ?2)",
            params![format!("logs:{node_id}"), json],
        )?;
        conn.execute(
            "INSERT INTO device_meta (node_id, last_log_at_ms) VALUES (?1, ?2) \
             ON CONFLICT(node_id) DO UPDATE SET last_log_at_ms = ?2",
            params![node_id, now_ms() as i64],
        )?;
        Ok(())
    }

    /* ---------------- 网络 ---------------- */

    pub fn networks(&self) -> Result<Vec<NetworkView>, ConsoleError> {
        let conn = lock(&self.conn);
        let acl_version: i64 = conn
            .query_row(
                "SELECT COALESCE(MAX(version), 0) FROM acl_versions",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0);
        let members: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM devices WHERE status = 'approved'",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0);
        let mut stmt = conn.prepare(
            "SELECT id, name, ipv4_pool, ipv6_pool, description, created_at_ms, archived \
             FROM networks WHERE archived = 0 ORDER BY created_at_ms",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(NetworkView {
                id: r.get(0)?,
                name: r.get(1)?,
                ipv4_pool: r.get(2)?,
                ipv6_pool: r.get(3)?,
                description: r.get(4)?,
                created_at_ms: r.get::<_, i64>(5)?.max(0) as u64,
                archived: r.get::<_, i64>(6)? != 0,
                member_count: 0,
                acl_version: 0,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            let mut n = row?;
            // 当前部署只有单一数据面网络（`--network`），全部已授权设备都算该网络成员。
            n.member_count = members.max(0) as usize;
            n.acl_version = acl_version.max(0) as u64;
            out.push(n);
        }
        Ok(out)
    }

    pub fn network(&self, id: &str) -> Result<NetworkView, ConsoleError> {
        self.networks()?
            .into_iter()
            .find(|n| n.id == id || n.name == id)
            .ok_or_else(|| ConsoleError::NotFound(id.to_string()))
    }

    pub fn create_network(
        &self,
        name: &str,
        ipv4_pool: Option<&str>,
        ipv6_pool: Option<&str>,
        description: Option<&str>,
    ) -> Result<NetworkView, ConsoleError> {
        let name = name.trim();
        let chars = name.chars().count();
        if !(2..=64).contains(&chars) {
            return Err(ConsoleError::BadRequest("网络名需 2–64 字符".into()));
        }
        let pool = ipv4_pool.unwrap_or("10.77.0.0/24");
        // 校验 CIDR 合法性与地址族（拒绝后不再落库，避免脏数据导致节点侧下发失败）。
        match pool.parse::<ipnet::IpNet>() {
            Ok(ipnet::IpNet::V4(_)) => {}
            _ => {
                return Err(ConsoleError::BadRequest(format!(
                    "ipv4Pool 必须是合法 IPv4 CIDR：{pool}"
                )));
            }
        }
        if let Some(v6) = ipv6_pool {
            match v6.parse::<ipnet::IpNet>() {
                Ok(ipnet::IpNet::V6(_)) => {}
                _ => {
                    return Err(ConsoleError::BadRequest(format!(
                        "ipv6Pool 必须是合法 IPv6 CIDR：{v6}"
                    )));
                }
            }
        }
        let id = random_hex(8);
        {
            let conn = lock(&self.conn);
            conn.execute(
                "INSERT INTO networks (id, name, ipv4_pool, ipv6_pool, description, created_at_ms, archived) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0)",
                params![id, name, pool, ipv6_pool, description, now_ms() as i64],
            )
            .map_err(|e| match e {
                rusqlite::Error::SqliteFailure(f, _)
                    if f.code == rusqlite::ErrorCode::ConstraintViolation =>
                {
                    ConsoleError::Conflict(format!("网络名已存在：{name}"))
                }
                other => ConsoleError::Db(other.to_string()),
            })?;
        }
        self.network(&id)
    }

    /* ---------------- enrollment token ---------------- */

    pub fn tokens(&self) -> Result<Vec<EnrollmentTokenView>, ConsoleError> {
        let now = now_ms();
        let conn = lock(&self.conn);
        let mut stmt = conn.prepare(
            "SELECT id, network_id, created_by, created_at_ms, expires_at_ms, max_uses, \
                 used_count, revoked, note FROM enrollment_tokens ORDER BY created_at_ms DESC",
        )?;
        let rows = stmt.query_map([], |r| {
            let expires: i64 = r.get(4)?;
            Ok(EnrollmentTokenView {
                id: r.get(0)?,
                network_id: r.get(1)?,
                created_by: r.get(2)?,
                created_at_ms: r.get::<_, i64>(3)?.max(0) as u64,
                expires_at_ms: expires.max(0) as u64,
                max_uses: r.get::<_, i64>(5)?.max(0) as u32,
                used_count: r.get::<_, i64>(6)?.max(0) as u32,
                revoked: r.get::<_, i64>(7)? != 0,
                note: r.get(8)?,
                expired: (expires.max(0) as u64) <= now,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// 创建 enrollment token：**只存摘要**，明文随应答返回一次。
    pub fn create_token(
        &self,
        network_id: Option<&str>,
        ttl_minutes: u64,
        max_uses: u32,
        note: Option<&str>,
        actor: &str,
    ) -> Result<EnrollmentTokenCreated, ConsoleError> {
        if ttl_minutes == 0 || ttl_minutes > 7 * 24 * 60 {
            return Err(ConsoleError::BadRequest(
                "有效期需在 1 分钟 – 7 天之间".into(),
            ));
        }
        if max_uses == 0 || max_uses > 1000 {
            return Err(ConsoleError::BadRequest("可用次数需在 1–1000 之间".into()));
        }
        let network = match network_id {
            Some(id) => self.network(id)?.id,
            None => self
                .networks()?
                .first()
                .map(|n| n.id.clone())
                .unwrap_or_default(),
        };
        let id = random_hex(8);
        // 32 字节随机 → 64 位 hex；节点侧按字面量使用。
        let token = format!("mhe_{}", random_hex(32));
        let digest = token_digest(&token);
        let now = now_ms();
        let expires = now + ttl_minutes * 60_000;
        {
            let conn = lock(&self.conn);
            conn.execute(
                "INSERT INTO enrollment_tokens (id, network_id, token_digest, created_by, \
                     created_at_ms, expires_at_ms, max_uses, used_count, revoked, note) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, 0, ?8)",
                params![
                    id,
                    network,
                    digest,
                    actor,
                    now as i64,
                    expires as i64,
                    max_uses as i64,
                    note
                ],
            )?;
        }
        Ok(EnrollmentTokenCreated {
            id,
            join_command: format!(
                "mobihop control join --token {token} --endpoint https://<控制面域名>"
            ),
            token,
            expires_at_ms: expires,
            max_uses,
        })
    }

    pub fn revoke_token(&self, id: &str) -> Result<(), ConsoleError> {
        let conn = lock(&self.conn);
        let n = conn.execute(
            "UPDATE enrollment_tokens SET revoked = 1 WHERE id = ?1",
            params![id],
        )?;
        if n == 0 {
            return Err(ConsoleError::NotFound(id.to_string()));
        }
        Ok(())
    }

    /// 校验并消费接入令牌（`X-Enrollment-Token`）：
    /// - 当库内尚无未吊销且未过期的活跃接入令牌时，允许兼容 M7 免令牌注册（若调用方仍携带了令牌，则必须有效）；
    /// - 一旦管理员签发了有效接入令牌，新设备注册必须携带有效且未超用量的 `X-Enrollment-Token`，
    ///   并在单条原子 SQL 中递增 `used_count`（防并发超额消费）。
    pub fn verify_and_consume_enrollment_token(
        &self,
        provided: Option<&str>,
    ) -> Result<Option<String>, ConsoleError> {
        let now = now_ms() as i64;
        let token = provided.map(str::trim).filter(|s| !s.is_empty());
        let conn = lock(&self.conn);
        let active_count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM enrollment_tokens \
             WHERE revoked = 0 AND expires_at_ms > ?1 AND used_count < max_uses",
            params![now],
            |r| r.get(0),
        )?;
        let Some(raw) = token else {
            if active_count > 0 {
                return Err(ConsoleError::BadRequest(
                    "当前控制面已启用接入凭据准入，注册需携带有效的 X-Enrollment-Token".into(),
                ));
            }
            return Ok(None);
        };
        let digest = token_digest(raw);
        let token_id: Option<String> = conn
            .query_row(
                "SELECT id FROM enrollment_tokens WHERE token_digest = ?1",
                params![digest],
                |r| r.get(0),
            )
            .optional()?;
        let Some(id) = token_id else {
            return Err(ConsoleError::BadRequest("接入凭据无效".into()));
        };
        let changed = conn.execute(
            "UPDATE enrollment_tokens SET used_count = used_count + 1 \
             WHERE id = ?1 AND revoked = 0 AND expires_at_ms > ?2 AND used_count < max_uses",
            params![id, now],
        )?;
        if changed == 0 {
            return Err(ConsoleError::BadRequest(
                "接入凭据已过期、已吊销或已达可用次数上限".into(),
            ));
        }
        Ok(Some(id))
    }

    /// 查询设备是否被管理员标记为拉黑（`device_meta.blocked = 1`）。
    pub fn is_device_blocked(&self, node_id: &str) -> Result<bool, ConsoleError> {
        let conn = lock(&self.conn);
        let blocked: Option<i64> = conn
            .query_row(
                "SELECT blocked FROM device_meta WHERE node_id = ?1",
                params![node_id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(blocked.unwrap_or(0) != 0)
    }

    /// 设备注册成功后同步初始化运维元数据（平台 / 版本 / 默认别名 / 首次发现时间）。
    pub fn on_register(&self, req: &RegisterRequest) -> Result<(), ConsoleError> {
        let conn = lock(&self.conn);
        record_registration(&conn, req, now_ms())
    }

    /* ---------------- 远程动作 ---------------- */

    /// 生成并签名一条远程动作（只入队，不直接执行；节点下次心跳拉取）。
    pub fn create_command(
        &self,
        node_id: &str,
        action: &str,
        payload: Option<&serde_json::Value>,
        ttl_seconds: u64,
        issuer_id: &str,
        _actor: &str,
    ) -> Result<CommandView, ConsoleError> {
        if !ControlCommand::is_known_action(action) {
            return Err(ConsoleError::BadRequest(format!(
                "动作不在白名单内：{action}（允许：{}）",
                ControlCommand::ACTIONS.join(", ")
            )));
        }
        let id_nid = parse_node_id_str(node_id)
            .ok_or_else(|| ConsoleError::BadRequest(format!("node_id 非法：{node_id}")))?;
        // 目标设备必须存在且已授权（撤销设备不接受远程动作）。
        let status: Option<(String, bool)> = {
            let conn = lock(&self.conn);
            conn.query_row(
                "SELECT d.status,COALESCE(m.blocked,0) FROM devices d LEFT JOIN device_meta m ON m.node_id=d.node_id WHERE d.node_id = ?1",
                params![node_id],
                |r| Ok((r.get(0)?,r.get(1)?)),
            )
            .optional()?
        };
        match status {
            None => return Err(ConsoleError::NotFound(node_id.to_string())),
            Some((s, blocked)) if blocked || s != "approved" => {
                return Err(ConsoleError::BadRequest(
                    "仅可向已批准且未封禁的设备下发远程动作".into(),
                ))
            }
            _ => {}
        }
        if ttl_seconds == 0 || ttl_seconds > 3600 {
            return Err(ConsoleError::BadRequest("有效期需在 1–3600 秒之间".into()));
        }
        let payload_text = match payload {
            Some(v) => {
                let s = serde_json::to_string(v)
                    .map_err(|e| ConsoleError::BadRequest(e.to_string()))?;
                if s.len() > 4096 {
                    return Err(ConsoleError::BadRequest("动作参数过大（>4KiB）".into()));
                }
                reject_secret_payload(&s)?;
                s
            }
            None => "{}".to_string(),
        };
        if !supported_device_actions(&lock(&self.conn), node_id)?
            .iter()
            .any(|a| a == action)
        {
            return Err(ConsoleError::BadRequest(
                "目标设备不支持该远程动作，未入队".into(),
            ));
        }
        let now = now_ms();
        let mut cmd = ControlCommand {
            id: random_hex(8),
            node_id: id_nid,
            action: action.to_string(),
            payload: payload_text,
            issued_at_ms: now,
            expires_at_ms: now + ttl_seconds * 1000,
            issuer_pubkey: [0u8; 32],
            signature: Vec::new(),
            sig_version: None,
            raw_signed_bytes: None,
        };
        mobihop_crypto::sign_command(&self.issuer, &mut cmd)
            .map_err(|e| ConsoleError::Db(format!("签名失败: {e}")))?;
        {
            let conn = lock(&self.conn);
            conn.execute(
                "INSERT INTO commands (id, node_id, action, payload_json, issuer_id, issued_at_ms, \
                     expires_at_ms, signature, state, result, updated_at_ms) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'pending', NULL, ?6)",
                params![
                    cmd.id,
                    node_id,
                    cmd.action,
                    cmd.payload,
                    issuer_id,
                    now as i64,
                    cmd.expires_at_ms as i64,
                    cmd.signature
                ],
            )?;
        }
        let view = lock(&self.conn).query_row("SELECT id,node_id,action,payload_json,issued_at_ms,expires_at_ms,state,result,updated_at_ms FROM commands WHERE id=?1",params![cmd.id],read_command)?;
        Ok(view)
    }

    pub fn commands(
        &self,
        node_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<CommandView>, ConsoleError> {
        let now = now_ms();
        let conn = lock(&self.conn);
        let limit = limit.clamp(1, 500) as i64;
        let mut out = Vec::new();
        match node_id {
            Some(node) => {
                let mut stmt = conn.prepare(
                    "SELECT id, node_id, action, payload_json, issued_at_ms, expires_at_ms, state, \
                         result, updated_at_ms FROM commands WHERE node_id = ?1 \
                     ORDER BY issued_at_ms DESC LIMIT ?2",
                )?;
                let rows = stmt.query_map(params![node, limit], read_command)?;
                for row in rows {
                    out.push(row?);
                }
            }
            None => {
                let mut stmt = conn.prepare(
                    "SELECT id, node_id, action, payload_json, issued_at_ms, expires_at_ms, state, \
                         result, updated_at_ms FROM commands ORDER BY issued_at_ms DESC LIMIT ?1",
                )?;
                let rows = stmt.query_map(params![limit], read_command)?;
                for row in rows {
                    out.push(row?);
                }
            }
        }
        for c in out.iter_mut() {
            c.expired = c.expires_at_ms <= now;
        }
        Ok(out)
    }

    /// 取出该节点的待执行动作（心跳下发）。**已签名**，按 5 条一批。
    ///
    /// 安全与可靠性判据：
    /// - 只投给 **已授权（approved）** 设备：pending/delivered 队列在设备被撤销后
    ///   必须立即失效（撤销设备不得再执行控制面动作）；
    /// - `delivered` 但未收到结单、且已超过重新投递窗口的动作会再次下发——
    ///   覆盖「控制面标记 delivered 后应答在网络上丢失」的场景；
    ///   节点侧按动作 id 幂等去重，重复投递不产生二次执行。
    pub fn take_pending_commands(
        &self,
        node_id: &str,
        issuer: &IdentityKey,
    ) -> Vec<ControlCommand> {
        let now = now_ms();
        let redeliver_before = now as i64 - COMMAND_REDELIVER_AFTER_MS;
        let rows: Vec<(String, String, String, i64, i64)> = {
            let conn = lock(&self.conn);
            let mut stmt = match conn.prepare(
                "SELECT c.id, c.action, c.payload_json, c.issued_at_ms, c.expires_at_ms \n                 FROM commands c JOIN devices d ON d.node_id = c.node_id \n                 WHERE c.node_id = ?1 AND d.status = 'approved' AND c.expires_at_ms > ?2 \n                   AND ( (c.state = 'pending') \n                      OR (c.state = 'delivered' AND c.result IS NULL \n                          AND c.updated_at_ms <= ?3) ) \n                 ORDER BY c.issued_at_ms LIMIT 5",
            ) {
                Ok(s) => s,
                Err(_) => return Vec::new(),
            };
            let rows = stmt.query_map(params![node_id, now as i64, redeliver_before], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
            });
            let Ok(rows) = rows else { return Vec::new() };
            rows.filter_map(Result::ok).collect()
        };
        let Some(nid) = parse_node_id_str(node_id) else {
            return Vec::new();
        };
        // 能力变化约束：设备最近一次签名心跳上报的能力集（旧版节点无上报 →
        // 保留 legacy 诊断基线）也必须约束**待投递**指令——入队时支持 ≠ 投递时
        // 仍支持。不支持的指令保持 pending（不标记 delivered），等设备重新上报
        // 能力后仍可在有效期内投递。读取失败按 fail-closed 处理（不下发）。
        let supported = supported_device_actions(&lock(&self.conn), node_id).unwrap_or_default();
        let mut out = Vec::new();
        for (id, action, payload, issued, expires) in rows {
            if !supported.iter().any(|a| a == &action) {
                tracing::debug!(node = %node_id, %action, "设备当前未上报该能力，暂缓投递（保持 pending）");
                continue;
            }
            let mut cmd = ControlCommand {
                id: id.clone(),
                node_id: nid,
                action,
                payload,
                issued_at_ms: issued.max(0) as u64,
                expires_at_ms: expires.max(0) as u64,
                issuer_pubkey: [0u8; 32],
                signature: Vec::new(),
                sig_version: None,
                raw_signed_bytes: None,
            };
            if mobihop_crypto::sign_command(issuer, &mut cmd).is_ok() {
                let conn = lock(&self.conn);
                let _ = conn.execute(
                    "UPDATE commands SET state = 'delivered', updated_at_ms = ?1 WHERE id = ?2",
                    params![now as i64, id],
                );
                drop(conn);
                out.push(cmd);
            }
        }
        out
    }

    /// 节点回报动作执行结果（幂等：重复回报忽略；必须绑定目标 `node_id` 防跨节点伪造结单）。
    ///
    /// **必须由设备签名**：否则任何人都能伪造「已执行」。控制面用注册时保存的
    /// `identity_pubkey` 验签（见 `api::command_result`），并校验该 `command_id` 确实属于该 `node_id`。
    pub fn complete_command(
        &self,
        node_id: &str,
        id: &str,
        ok: bool,
        result: &str,
    ) -> Result<(), ConsoleError> {
        let conn = lock(&self.conn);
        let owner: Option<(String, String)> = conn
            .query_row(
                "SELECT node_id, state FROM commands WHERE id = ?1",
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((target_node, state)) = owner else {
            return Err(ConsoleError::NotFound(id.to_string()));
        };
        if target_node != node_id {
            return Err(ConsoleError::BadRequest(
                "动作不属于当前回报节点，拒绝结单".into(),
            ));
        }
        if matches!(state.as_str(), "pending" | "delivered") {
            conn.execute(
                "UPDATE commands SET state = ?1, result = ?2, updated_at_ms = ?3 \
                 WHERE id = ?4 AND node_id = ?5 AND state IN ('pending','delivered')",
                params![
                    if ok { "done" } else { "failed" },
                    result.chars().take(2000).collect::<String>(),
                    now_ms() as i64,
                    id,
                    node_id
                ],
            )?;
        }
        Ok(())
    }

    /* ---------------- 告警 ---------------- */

    fn open_alert(
        &self,
        kind: &str,
        severity: &str,
        node_id: Option<&str>,
        message: &str,
        detail: Option<&str>,
    ) -> Result<(), ConsoleError> {
        let conn = lock(&self.conn);
        let existing: Option<String> = conn
            .query_row(
                "SELECT id FROM alerts WHERE kind = ?1 AND node_id IS ?2 AND closed_at_ms IS NULL",
                params![kind, node_id],
                |r| r.get(0),
            )
            .optional()?;
        if existing.is_some() {
            return Ok(());
        }
        conn.execute(
            "INSERT INTO alerts (id, kind, severity, node_id, message, detail, opened_at_ms) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                random_hex(8),
                kind,
                severity,
                node_id,
                message,
                detail,
                now_ms() as i64
            ],
        )?;
        Ok(())
    }

    fn close_alert_for(&self, node_id: &str, kind: &str) -> Result<(), ConsoleError> {
        let conn = lock(&self.conn);
        conn.execute(
            "UPDATE alerts SET closed_at_ms = ?1 WHERE node_id = ?2 AND kind = ?3 \
             AND closed_at_ms IS NULL",
            params![now_ms() as i64, node_id, kind],
        )?;
        Ok(())
    }

    /// 外部原因开告警（例如配置错误 / 服务停止）。
    pub fn raise(
        &self,
        kind: &str,
        severity: &str,
        node_id: Option<&str>,
        message: &str,
        detail: Option<&str>,
    ) -> Result<(), ConsoleError> {
        self.open_alert(kind, severity, node_id, message, detail)
    }

    pub fn resolve(&self, node_id: &str, kind: &str) -> Result<(), ConsoleError> {
        self.close_alert_for(node_id, kind)
    }

    pub fn alerts(&self, limit: usize) -> Result<Vec<AlertView>, ConsoleError> {
        let conn = lock(&self.conn);
        let mut stmt = conn.prepare(
            "SELECT id, kind, severity, node_id, message, detail, opened_at_ms, closed_at_ms, \
                 acked_at_ms FROM alerts ORDER BY (closed_at_ms IS NULL) DESC, opened_at_ms DESC \
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit.clamp(1, 1000) as i64], |r| {
            Ok(AlertView {
                id: r.get(0)?,
                kind: r.get(1)?,
                severity: r.get(2)?,
                node_id: r.get(3)?,
                message: r.get(4)?,
                detail: r.get(5)?,
                opened_at_ms: r.get::<_, i64>(6)?.max(0) as u64,
                closed_at_ms: r.get::<_, Option<i64>>(7)?.map(|v| v.max(0) as u64),
                acked_at_ms: r.get::<_, Option<i64>>(8)?.map(|v| v.max(0) as u64),
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn ack_alert(&self, id: &str) -> Result<(), ConsoleError> {
        let conn = lock(&self.conn);
        let n = conn.execute(
            "UPDATE alerts SET acked_at_ms = ?1 WHERE id = ?2",
            params![now_ms() as i64, id],
        )?;
        if n == 0 {
            return Err(ConsoleError::NotFound(id.to_string()));
        }
        Ok(())
    }

    /* ---------------- 审计 ---------------- */

    /// 控制台操作审计（独立于节点事件的 `kind='admin'`）。
    pub fn admin_audit(
        &self,
        admin_id: Option<&str>,
        actor: &str,
        action: &str,
        target: Option<&str>,
        detail: &str,
    ) -> Result<(), ConsoleError> {
        let mut conn = lock(&self.conn);
        let tx = conn
            .transaction()
            .map_err(|e| ConsoleError::Db(e.to_string()))?;
        insert_admin_audit(&tx, admin_id, actor, action, target, detail, now_ms())?;
        tx.commit().map_err(|e| ConsoleError::Db(e.to_string()))?;
        Ok(())
    }

    pub fn audit(
        &self,
        limit: usize,
        cursor: Option<&str>,
        kind: Option<&str>,
    ) -> Result<(Vec<AuditView>, Option<String>), ConsoleError> {
        let conn = lock(&self.conn);
        let limit = limit.clamp(1, 2000) as i64;
        let before: Option<i64> = cursor.and_then(|c| c.parse::<i64>().ok());
        let mut out = Vec::new();
        let rows = {
            let mut stmt = conn.prepare(
                "SELECT id, at_ms, actor, action, target, detail, kind FROM audit \
                 WHERE (?1 IS NULL OR (?1 = 'all') OR kind = ?1) \
                   AND (?2 IS NULL OR id < ?2) \
                 ORDER BY id DESC LIMIT ?3",
            )?;
            let rows = stmt.query_map(params![kind, before, limit + 1], |r| {
                Ok(AuditView {
                    id: r.get(0)?,
                    at_ms: r.get::<_, i64>(1)?.max(0) as u64,
                    actor: r.get(2)?,
                    action: r.get(3)?,
                    target: r.get(4)?,
                    detail: r.get(5)?,
                    kind: r.get(6)?,
                })
            })?;
            let mut buf = Vec::new();
            for row in rows {
                buf.push(row?);
            }
            buf
        };
        // 多取的一条（`rows[limit]`）只用于判断「还有下一页」；游标必须是本页最后一条
        // 已返回记录（id 最小者），否则下一页 `id < cursor` 会跳过这条多取的行。
        let next = if rows.len() as i64 > limit {
            rows.get(limit as usize - 1).map(|r| r.id.to_string())
        } else {
            None
        };
        out.extend(rows.into_iter().take(limit as usize));
        Ok((out, next))
    }

    /* ---------------- 总览 ---------------- */

    pub fn summary(&self) -> Result<Summary, ConsoleError> {
        let devices = self.device_rows(None, None)?;
        let mut version_distribution: BTreeMap<String, usize> = BTreeMap::new();
        for d in &devices {
            let key = if d.version.is_empty() {
                "unknown".to_string()
            } else {
                d.version.clone()
            };
            *version_distribution.entry(key).or_insert(0) += 1;
        }
        let alerts = self.alerts(1000)?;
        let open: Vec<&AlertView> = alerts.iter().filter(|a| a.closed_at_ms.is_none()).collect();
        let acl_version = self
            .service
            .upgrade()
            .map(|s| s.health().acl_version)
            .unwrap_or(0);
        let networks = self.networks()?.len();
        let now = now_ms();
        let enrollment_active = self
            .tokens()?
            .into_iter()
            .filter(|t| !t.revoked && !t.expired && t.used_count < t.max_uses)
            .count();
        let commands_pending = {
            let conn = lock(&self.conn);
            conn.query_row(
                "SELECT COUNT(*) FROM commands WHERE state IN ('pending','delivered') \
                 AND expires_at_ms > ?1",
                params![now as i64],
                |r| r.get::<_, i64>(0),
            )
            .unwrap_or(0)
            .max(0) as usize
        };
        let sessions = {
            let conn = lock(&self.conn);
            conn.query_row(
                "SELECT COUNT(*) FROM sessions WHERE expires_at_ms > ?1",
                params![now as i64],
                |r| r.get::<_, i64>(0),
            )
            .unwrap_or(0)
            .max(0) as usize
        };
        Ok(Summary {
            devices_total: devices.len(),
            devices_online: devices.iter().filter(|d| d.online == "online").count(),
            devices_degraded: devices.iter().filter(|d| d.online == "degraded").count(),
            devices_offline: devices
                .iter()
                .filter(|d| d.online == "offline" && d.status == "approved")
                .count(),
            devices_pending: devices.iter().filter(|d| d.status == "pending").count(),
            devices_revoked: devices.iter().filter(|d| d.status == "revoked").count(),
            alerts_open: open.len(),
            alerts_high: open.iter().filter(|a| a.severity == "high").count(),
            acl_version,
            networks,
            enrollment_active,
            commands_pending,
            sessions,
            version_distribution,
            generated_at_ms: now,
        })
    }

    /* ---------------- 备份 ---------------- */

    /// 数据库在线备份到 `data_dir/backups/control-<ts>.db`，保留最近 10 份。
    pub fn backup(&self) -> Result<(PathBuf, u64), ConsoleError> {
        let dir = self.data_dir.join("backups");
        std::fs::create_dir_all(&dir).map_err(|e| ConsoleError::Db(e.to_string()))?;
        let path = unique_backup_path(&dir, "control", now_ms());
        let bytes = {
            let conn = lock(&self.conn);
            conn.execute(
                "VACUUM INTO ?1",
                params![path.to_string_lossy().to_string()],
            )?;
            std::fs::metadata(&path)
                .map_err(|e| ConsoleError::Db(e.to_string()))?
                .len()
        };
        // 只保留最近 10 份常规备份 `control-*.db`（不与 `restore-before-*.db` 混排互挤）。
        if let Ok(entries) = std::fs::read_dir(&dir) {
            let mut control_files: Vec<PathBuf> = Vec::new();
            let mut snapshot_files: Vec<PathBuf> = Vec::new();
            for path in entries.filter_map(Result::ok).map(|e| e.path()) {
                if !path.extension().map(|x| x == "db").unwrap_or(false) {
                    continue;
                }
                let name = path
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_default();
                if name.starts_with("control-") {
                    control_files.push(path);
                } else if name.starts_with("restore-before-") {
                    snapshot_files.push(path);
                }
            }
            control_files.sort();
            while control_files.len() > 10 {
                let old = control_files.remove(0);
                let _ = std::fs::remove_file(old);
            }
            snapshot_files.sort();
            while snapshot_files.len() > 10 {
                let old = snapshot_files.remove(0);
                let _ = std::fs::remove_file(old);
            }
        }
        Ok((path, bytes))
    }

    /* ---------------- 备份恢复（迭代 6 回滚演练） ---------------- */

    /// 列出可用备份（文件名排序，新→旧；只含 `control-*.db`，不含活跃库）。
    pub fn list_backups(&self) -> Result<Vec<BackupView>, ConsoleError> {
        let dir = self.data_dir.join("backups");
        let mut out = Vec::new();
        if let Ok(entries) = std::fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                let name = path
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_default();
                if path.extension().map(|x| x == "db").unwrap_or(false)
                    && name.starts_with("control-")
                {
                    let meta = std::fs::metadata(&path).ok();
                    // 用 SQLite 读取备份里的设备数/ACL 版本（只读打开，不修改备份）。
                    let (devices, acl_version) = inspect_backup(&path);
                    out.push(BackupView {
                        name: name.clone(),
                        bytes: meta.as_ref().map(|m| m.len()).unwrap_or(0),
                        created_at_ms: meta
                            .and_then(|m| m.modified().ok())
                            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                            .map(|d| d.as_millis() as u64)
                            .unwrap_or(0),
                        devices,
                        acl_version,
                    });
                }
            }
        }
        out.sort_by(|a, b| b.name.cmp(&a.name));
        Ok(out)
    }

    /// 校验备份文件完整可打开（`PRAGMA integrity_check`），不修改文件。
    pub fn verify_backup(&self, name: &str) -> Result<bool, ConsoleError> {
        let path = self.backup_path(name)?;
        let conn = rusqlite::Connection::open_with_flags(
            &path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .map_err(|e| ConsoleError::BadRequest(format!("备份无法打开: {e}")))?;
        let result: String = conn
            .query_row("PRAGMA integrity_check", [], |r| r.get(0))
            .map_err(|e| ConsoleError::Db(e.to_string()))?;
        Ok(result.eq_ignore_ascii_case("ok"))
    }

    /// 从备份恢复数据库（**破坏性操作**，调用方须 admin + 显式确认）。
    ///
    /// 安全设计：
    /// 1. 只允许恢复 `data_dir/backups/` 下的 `control-*.db` 或 `restore-before-*.db`
    ///    （`backup_path` 拒绝路径穿越）；
    /// 2. 恢复前先把当前库完整复制成 `restore-before-<ts>.db` 快照（可回退）；
    /// 3. 恢复前验证备份 `integrity_check`，损坏即拒绝；
    /// 4. **就地事务恢复**：`ATTACH` 备份库，在一个事务内逐表 DELETE+INSERT，
    ///    不替换数据库文件（Windows 上活跃连接会锁定文件，rename 必然失败）；
    ///    事务保证「全部成功或全部回滚」；
    /// 5. 会话表不参与恢复（否则管理员会被当场踢下线）——运行时状态，文档明示。
    pub fn restore_from(&self, name: &str) -> Result<RestoreResult, ConsoleError> {
        let backup = self.backup_path(name)?;
        if !self.verify_backup(name)? {
            return Err(ConsoleError::BadRequest(
                "备份完整性校验失败，拒绝恢复".into(),
            ));
        }
        let now = now_ms();
        let before = unique_backup_path(&self.data_dir.join("backups"), "restore-before", now);
        {
            let conn = lock(&self.conn);
            conn.execute(
                "VACUUM INTO ?1",
                params![before.to_string_lossy().to_string()],
            )?;
        }
        // 就地事务恢复：不换文件，规避 Windows 文件锁。
        let tables = [
            "devices",
            "ipv4_allocations",
            "ipv6_allocations",
            "acl_versions",
            "audit",
            "users",
            "networks",
            "enrollment_tokens",
            "commands",
            "device_meta",
            "devices_seen",
            "alerts",
            "settings",
        ];
        {
            let mut conn = lock(&self.conn);
            conn.execute(
                "ATTACH DATABASE ?1 AS restore_src",
                params![backup.to_string_lossy().to_string()],
            )
            .map_err(|e| ConsoleError::Db(format!("ATTACH 备份失败: {e}")))?;
            let mut result: Result<(), ConsoleError> = Ok(());
            {
                let tx = conn
                    .transaction()
                    .map_err(|e| ConsoleError::Db(e.to_string()))?;
                // 会话表不参与恢复，因此必须保留当前活跃会话对应的 `csrf:<digest>` 条目，
                // 避免恢复成功后管理员后续写操作全部因 CSRF 丢失报 403。
                let preserved_csrf: Vec<(String, String)> = {
                    let mut stmt = tx
                        .prepare(
                            "SELECT key, value FROM settings WHERE key LIKE 'csrf:%' \
                             AND substr(key, 6) IN (SELECT token_digest FROM sessions)",
                        )
                        .map_err(|e| ConsoleError::Db(e.to_string()))?;
                    let rows = stmt
                        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
                        .map_err(|e| ConsoleError::Db(e.to_string()))?;
                    rows.filter_map(Result::ok).collect()
                };
                for table in tables {
                    if let Err(e) = tx.execute(&format!("DELETE FROM {table}"), []) {
                        result = Err(ConsoleError::Db(format!("恢复 {table} 失败: {e}")));
                        break;
                    }
                    if let Err(e) = tx.execute(
                        &format!("INSERT INTO {table} SELECT * FROM restore_src.{table}"),
                        [],
                    ) {
                        result = Err(ConsoleError::Db(format!("恢复 {table} 失败: {e}")));
                        break;
                    }
                }
                if result.is_ok() {
                    let _ = tx.execute(
                        "DELETE FROM settings WHERE key LIKE 'csrf:%' \
                         AND substr(key, 6) NOT IN (SELECT token_digest FROM sessions)",
                        [],
                    );
                    for (k, v) in preserved_csrf {
                        if let Err(e) = tx.execute(
                            "INSERT OR REPLACE INTO settings (key, value) VALUES (?1, ?2)",
                            params![k, v],
                        ) {
                            result = Err(ConsoleError::Db(format!("恢复活跃会话 CSRF 失败: {e}")));
                            break;
                        }
                    }
                }
                match result {
                    Ok(()) => {
                        if let Err(e) = tx.commit() {
                            let _ = conn.execute("DETACH DATABASE restore_src", []);
                            return Err(ConsoleError::Db(format!("恢复提交失败: {e}")));
                        }
                    }
                    Err(e) => {
                        drop(tx); // 自动 rollback
                        let _ = conn.execute("DETACH DATABASE restore_src", []);
                        return Err(e);
                    }
                }
            }
            let _ = conn.execute("DETACH DATABASE restore_src", []);
        }
        let bytes = std::fs::metadata(&backup)
            .map(|m| m.len())
            .map_err(|e| ConsoleError::Db(e.to_string()))?;
        Ok(RestoreResult {
            restored_from: name.to_string(),
            snapshot_before: before
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default(),
            bytes,
            requires_restart: false, // 就地恢复已立即生效
        })
    }

    /// 解析并约束备份文件名：只允许 `data_dir/backups/` 下的 `control-*.db` / `restore-before-*.db`。
    fn backup_path(&self, name: &str) -> Result<PathBuf, ConsoleError> {
        // 拒绝任何路径分隔符与 `..`（防路径穿越）。
        if name.contains('/') || name.contains('\\') || name.contains("..") || name.is_empty() {
            return Err(ConsoleError::BadRequest("非法的备份文件名".into()));
        }
        if !name.ends_with(".db")
            || !(name.starts_with("control-") || name.starts_with("restore-before-"))
        {
            return Err(ConsoleError::BadRequest(
                "只允许恢复 control-*.db 或 restore-before-*.db 备份".into(),
            ));
        }
        let path = self.data_dir.join("backups").join(name);
        if !path.is_file() {
            return Err(ConsoleError::NotFound(name.to_string()));
        }
        Ok(path)
    }
}

/// 备份文件视图。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupView {
    pub name: String,
    pub bytes: u64,
    pub created_at_ms: u64,
    pub devices: usize,
    pub acl_version: u64,
}

/// 恢复结果（就地事务恢复，立即生效，无需重启控制面进程）。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RestoreResult {
    pub restored_from: String,
    pub snapshot_before: String,
    pub bytes: u64,
    pub requires_restart: bool,
}

/// 只读检查备份里的设备数与 ACL 版本（失败返回 0，不阻断列举）。
fn inspect_backup(path: &Path) -> (usize, u64) {
    let Ok(conn) =
        rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
    else {
        return (0, 0);
    };
    let devices = conn
        .query_row("SELECT COUNT(*) FROM devices", [], |r| r.get::<_, i64>(0))
        .unwrap_or(0)
        .max(0) as usize;
    let acl_version = conn
        .query_row(
            "SELECT COALESCE(MAX(version), 0) FROM acl_versions",
            [],
            |r| r.get::<_, i64>(0),
        )
        .unwrap_or(0)
        .max(0) as u64;
    (devices, acl_version)
}

fn supported_device_actions(
    conn: &rusqlite::Connection,
    node_id: &str,
) -> Result<Vec<String>, ConsoleError> {
    let raw: Option<String> = conn
        .query_row(
            "SELECT value FROM settings WHERE key=?1",
            params![format!("actions:{node_id}")],
            |r| r.get(0),
        )
        .optional()?;
    match raw {
        None => Ok(vec!["collect_diagnostics".into()]),
        Some(s) => serde_json::from_str::<Vec<String>>(&s)
            .map(|v| {
                v.into_iter()
                    .filter(|a| ControlCommand::IMPLEMENTED.contains(&a.as_str()))
                    .collect()
            })
            .map_err(|_| ConsoleError::Db("设备能力记录无效".into())),
    }
}

fn read_command(r: &rusqlite::Row<'_>) -> rusqlite::Result<CommandView> {
    Ok(CommandView {
        id: r.get(0)?,
        node_id: r.get(1)?,
        action: r.get(2)?,
        payload: r.get(3)?,
        issued_at_ms: r.get::<_, i64>(4)?.max(0) as u64,
        expires_at_ms: r.get::<_, i64>(5)?.max(0) as u64,
        state: r.get(6)?,
        result: r.get(7)?,
        updated_at_ms: r.get::<_, i64>(8)?.max(0) as u64,
        expired: false,
    })
}

/// 拒绝把密钥/口令塞进远程动作参数（防止审计与队列成为密钥泄漏面）。
fn reject_secret_payload(text: &str) -> Result<(), ConsoleError> {
    let lower = text.to_ascii_lowercase();
    for needle in [
        "psk",
        "private_key",
        "privatekey",
        "password",
        "secret",
        "token",
    ] {
        if lower.contains(needle) {
            return Err(ConsoleError::BadRequest(format!(
                "动作参数不允许包含敏感字段（{needle}）"
            )));
        }
    }
    Ok(())
}

/// 语义化版本比较（只比较数字段；非法版本视为「不旧」，不误报告警）。
pub fn version_is_outdated(version: &str, threshold: &str) -> bool {
    fn parts(v: &str) -> Option<Vec<u64>> {
        // 去掉 `v` 前缀与 `-pre` 后缀。
        let core = v.trim().trim_start_matches('v');
        let core = core.split(['-', '+']).next().unwrap_or(core);
        let mut out = Vec::new();
        for p in core.split('.') {
            out.push(p.parse::<u64>().ok()?);
        }
        (!out.is_empty()).then_some(out)
    }
    let (Some(a), Some(b)) = (parts(version), parts(threshold)) else {
        return false;
    };
    for i in 0..a.len().max(b.len()) {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        if x != y {
            return x < y;
        }
    }
    false
}

/// 时间戳 → `YYYYMMDD-HHMMSS`（不引入 chrono：手算 UTC 年月日）。
pub fn chrono_like_stamp(ms: u64) -> String {
    let secs = ms / 1000;
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let (y, m, d) = civil_from_days(days as i64);
    format!(
        "{y:04}{m:02}{d:02}-{:02}{:02}{:02}",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

/// Howard Hinnant 的 `civil_from_days`（公历，UTC）。
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// 审计导出 CSV（RFC 4180 转义；`at_ms` 同时给出 ISO 时间便于人工阅读）。
pub fn audit_export_csv(entries: &[AuditView]) -> String {
    let mut out = String::from("id,at_utc,at_ms,kind,actor,action,target,detail\n");
    for e in entries {
        out.push_str(&format!(
            "{},{},{},{},{},{},{},{}\n",
            e.id,
            chrono_like_stamp(e.at_ms),
            e.at_ms,
            csv_field(&e.kind),
            csv_field(&e.actor),
            csv_field(&e.action),
            csv_field(e.target.as_deref().unwrap_or("")),
            csv_field(&e.detail),
        ));
    }
    out
}

fn csv_field(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

/// 设备注册后写入运维元数据（平台 / 版本 / 别名默认值）。
pub fn record_registration(
    conn: &rusqlite::Connection,
    req: &RegisterRequest,
    at_ms: u64,
) -> Result<(), ConsoleError> {
    let hex = req.node_id.to_string();
    let platform = platform_of(&req.os_arch);
    conn.execute(
        "INSERT INTO device_meta (node_id, alias, tags, platform, version) \
         VALUES (?1, ?2, '[]', ?3, ?4) \
         ON CONFLICT(node_id) DO UPDATE SET platform = ?3, version = COALESCE(?4, version)",
        params![hex, req.hostname, platform, req.version],
    )?;
    conn.execute(
        "INSERT INTO devices_seen (node_id, first_seen_ms, last_seen_ms, last_ok_ms, online) \
         VALUES (?1, ?2, ?2, ?2, 0) ON CONFLICT(node_id) DO NOTHING",
        params![hex, at_ms as i64],
    )?;
    Ok(())
}

/// `os_arch` → 平台分类（展示用；不参与决策）。
pub fn platform_of(os_arch: &str) -> String {
    let a = os_arch.to_ascii_lowercase();
    if a.starts_with("windows") {
        "windows".into()
    } else if a.contains("linux") {
        "linux".into()
    } else if a.contains("darwin") || a.contains("macos") {
        "macos".into()
    } else {
        "other".into()
    }
}

/// 在线状态纯函数（供测试直接调用，避免构造 `ConsoleStore`）。
pub fn online_state(last_ok_ms: Option<u64>, last_seen_ms: Option<u64>, now: u64) -> OnlineState {
    OnlineState::from_ages(last_ok_ms, last_seen_ms, now)
}

/// 授权状态字符串。
pub fn status_str(status: DeviceStatus) -> &'static str {
    match status {
        DeviceStatus::Pending => "pending",
        DeviceStatus::Approved => "approved",
        DeviceStatus::Revoked => "revoked",
    }
}

/// 把审计动作枚举转成可读标签（节点事件审计展示）。
pub fn audit_action_label(action: mobihop_proto::AuditAction) -> String {
    crate::store::audit_action_str(action).to_string()
}

/// 解析审计动作（导出 / 反序列化用）。
pub fn parse_audit_action(s: &str) -> mobihop_proto::AuditAction {
    audit_action_from_str(s)
}

/// 首次启动时若数据库为空，则创建默认网络实体（与 `--network` 同名）。
pub fn ensure_default_network(
    conn: &rusqlite::Connection,
    name: &str,
    pool: &str,
) -> Result<(), ConsoleError> {
    conn.execute(
        "INSERT INTO networks (id, name, ipv4_pool, ipv6_pool, description, created_at_ms, archived) \
         VALUES (?1, ?2, ?3, NULL, ?4, ?5, 0) ON CONFLICT(name) DO NOTHING",
        params![
            random_hex(8),
            name,
            pool,
            "由控制面启动参数自动创建",
            now_ms() as i64
        ],
    )?;
    Ok(())
}

/// 心跳应答里附加的远程动作（供 `api::heartbeat` 使用）。
pub fn attach_commands(resp: &mut HeartbeatResponse, cmds: Vec<ControlCommand>) {
    resp.commands = cmds;
}

/// 计算 IPv4 分配的展示顺序（IPAM 已保证唯一；此处只做排序）。
pub fn sort_v4(mut ips: Vec<Ipv4Addr>) -> Vec<Ipv4Addr> {
    ips.sort();
    ips
}

/// `AuthError` → `ConsoleError`（备份/巡检路径的便捷转换）。
impl From<AuthError> for ConsoleError {
    fn from(e: AuthError) -> Self {
        Self::Db(e.to_string())
    }
}

/// 生成 `<prefix>-<YYYYMMDD-HHMMSS>.db` 形式的快照路径；同一秒内重复备份/恢复时
/// 追加 `-1`、`-2`… 后缀，避免 `VACUUM INTO` 因目标文件已存在而失败。
fn unique_backup_path(dir: &Path, prefix: &str, at_ms: u64) -> PathBuf {
    let base = format!("{prefix}-{}", chrono_like_stamp(at_ms));
    let mut candidate = dir.join(format!("{base}.db"));
    let mut seq = 1u32;
    while candidate.exists() {
        candidate = dir.join(format!("{base}-{seq}.db"));
        seq += 1;
    }
    candidate
}

/// 节点 NodeId 解析（供 API 复用）。
pub fn parse_node(hex: &str) -> Option<NodeId> {
    parse_node_id_str(hex)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn online_state_boundaries_are_exact() {
        let now = 1_000_000u64;
        assert_eq!(online_state(Some(now), Some(now), now), OnlineState::Online);
        assert_eq!(
            online_state(Some(now - DEGRADED_AFTER_MS), Some(now), now),
            OnlineState::Online
        );
        assert_eq!(
            online_state(Some(now - DEGRADED_AFTER_MS - 1), Some(now), now),
            OnlineState::Degraded
        );
        assert_eq!(
            online_state(Some(now - OFFLINE_AFTER_MS), Some(now), now),
            OnlineState::Degraded
        );
        assert_eq!(
            online_state(Some(now - OFFLINE_AFTER_MS - 1), Some(now), now),
            OnlineState::Offline
        );
        assert_eq!(online_state(None, None, now), OnlineState::Offline);
    }

    #[test]
    fn last_successful_heartbeat_wins_over_last_seen() {
        // 30s 内收到过请求（last_seen 新），但最后一次**成功**心跳很旧 → 必须按旧的判。
        let now = 5_000_000;
        assert_eq!(
            online_state(Some(now - 40_000), Some(now), now),
            OnlineState::Offline
        );
    }

    #[test]
    fn version_comparison_is_numeric() {
        assert!(version_is_outdated("0.0.9", "0.1.0"));
        assert!(!version_is_outdated("0.1.0", "0.1.0"));
        assert!(!version_is_outdated("0.1.1", "0.1.0"));
        assert!(!version_is_outdated("v0.2.0", "0.1.0"));
        // 段数不同时按缺省 0 补齐。
        assert!(version_is_outdated("1.0", "1.0.1"));
        // 非法版本不误报。
        assert!(!version_is_outdated("dev", "0.1.0"));
        assert!(!version_is_outdated("", "0.1.0"));
    }

    #[test]
    fn platform_detection_matches_os_arch() {
        assert_eq!(platform_of("windows-x86_64"), "windows");
        assert_eq!(platform_of("linux-x86_64"), "linux");
        assert_eq!(platform_of("darwin-aarch64"), "macos");
        assert_eq!(platform_of("unknown"), "other");
    }

    #[test]
    fn csv_export_escapes_commas_and_quotes() {
        let entries = vec![AuditView {
            id: 1,
            at_ms: 1_700_000_000_000,
            actor: "admin,ops".into(),
            action: "device_approve".into(),
            target: Some("0011".into()),
            detail: "他说\"可以\"".into(),
            kind: "admin".into(),
        }];
        let csv = audit_export_csv(&entries);
        assert!(csv.starts_with("id,at_utc,at_ms,kind,actor"));
        assert!(csv.contains("\"admin,ops\""));
        assert!(
            csv.contains("\"他说\"\"可以\"\"\""),
            "CSV 引号必须转义: {csv}"
        );
        assert!(csv.contains("20231114-221320"), "时间戳格式: {csv}");
    }

    #[test]
    fn secret_payload_is_rejected() {
        assert!(reject_secret_payload("{\"path\":\"/tmp/a\"}").is_ok());
        for bad in [
            "{\"psk\":\"x\"}",
            "{\"Password\":\"x\"}",
            "{\"token\":\"x\"}",
            "{\"private_key\":\"x\"}",
        ] {
            assert!(
                matches!(reject_secret_payload(bad), Err(ConsoleError::BadRequest(_))),
                "必须拒绝敏感字段: {bad}"
            );
        }
    }

    #[test]
    fn stamp_matches_known_epoch() {
        // 2024-01-01T00:00:00Z = 1_704_067_200_000 ms
        assert_eq!(chrono_like_stamp(1_704_067_200_000), "20240101-000000");
    }

    #[test]
    fn unique_backup_path_avoids_same_second_collision() {
        let dir = std::env::temp_dir().join(format!(
            "mh-console-unique-{}-{}",
            std::process::id(),
            now_ms()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let at = 1_704_067_200_000u64;
        let first = unique_backup_path(&dir, "control", at);
        assert_eq!(
            first.file_name().unwrap().to_string_lossy(),
            "control-20240101-000000.db"
        );
        std::fs::write(&first, b"x").unwrap();
        let second = unique_backup_path(&dir, "control", at);
        assert_eq!(
            second.file_name().unwrap().to_string_lossy(),
            "control-20240101-000000-1.db"
        );
        std::fs::write(&second, b"x").unwrap();
        let third = unique_backup_path(&dir, "restore-before", at);
        assert_eq!(
            third.file_name().unwrap().to_string_lossy(),
            "restore-before-20240101-000000.db"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn known_actions_are_closed_set() {
        assert!(ControlCommand::is_known_action("collect_diagnostics"));
        assert!(ControlCommand::is_known_action("restart_service"));
        assert!(!ControlCommand::is_known_action("shell"));
        assert!(!ControlCommand::is_known_action("exec"));
    }
}
