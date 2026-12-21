//! SQLite schema 与迁移（`schema_migrations` 版本表 + 顺序迁移）。
//!
//! 纪律：
//! - **只追加迁移**，已发布的迁移语句永不修改（旧库按版本号逐条补齐）；
//! - 迁移在 `BEGIN IMMEDIATE` 事务内执行，失败整体回滚，不留半迁移状态；
//! - 每个迁移只做「新建表 / 新建索引」，不改写既有列（避免停机升级时锁表）。

use rusqlite::Connection;

use crate::store::StoreError;

/// 当前 schema 版本（新增迁移时 +1）。
pub const SCHEMA_VERSION: u64 = 1;

fn db_err(e: rusqlite::Error) -> StoreError {
    StoreError::Corrupt(format!("sqlite: {e}"))
}

/// 迁移列表：`(version, SQL)`，按版本号升序执行。
const MIGRATIONS: &[(u64, &str)] = &[(
    1,
    r#"
    -- M7 兼容面：设备 / IP 分配 / ACL 版本 / 节点审计
    CREATE TABLE IF NOT EXISTS devices (
        node_id          TEXT PRIMARY KEY,
        identity_pubkey  BLOB NOT NULL,
        hostname         TEXT,
        os_arch          TEXT,
        status           TEXT NOT NULL,
        virtual_ipv4     TEXT,
        virtual_ipv6     TEXT,
        registered_at_ms INTEGER NOT NULL,
        approved_at_ms   INTEGER,
        revoked_at_ms    INTEGER
    );
    CREATE INDEX IF NOT EXISTS idx_devices_status ON devices(status);

    CREATE TABLE IF NOT EXISTS ipv4_allocations (
        node_id TEXT PRIMARY KEY,
        ip      TEXT NOT NULL UNIQUE
    );
    CREATE TABLE IF NOT EXISTS ipv6_allocations (
        node_id TEXT PRIMARY KEY,
        ip      TEXT NOT NULL UNIQUE
    );

    CREATE TABLE IF NOT EXISTS acl_versions (
        version      INTEGER PRIMARY KEY,
        issued_at_ms INTEGER NOT NULL,
        acl_json     TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS audit (
        id       INTEGER PRIMARY KEY AUTOINCREMENT,
        at_ms    INTEGER NOT NULL,
        actor    TEXT NOT NULL,
        action   TEXT NOT NULL,
        target   TEXT,
        detail   TEXT NOT NULL,
        kind     TEXT NOT NULL DEFAULT 'node',
        admin_id TEXT
    );
    CREATE INDEX IF NOT EXISTS idx_audit_at ON audit(at_ms);

    -- 迭代 5：控制台账号 / 会话 / CSRF / 登录限速
    CREATE TABLE IF NOT EXISTS users (
        id            TEXT PRIMARY KEY,
        username      TEXT NOT NULL UNIQUE,
        role          TEXT NOT NULL,
        password_hash TEXT NOT NULL,
        created_at_ms INTEGER NOT NULL,
        disabled      INTEGER NOT NULL DEFAULT 0,
        must_change   INTEGER NOT NULL DEFAULT 0
    );

    CREATE TABLE IF NOT EXISTS sessions (
        token_digest TEXT PRIMARY KEY,
        user_id      TEXT NOT NULL,
        created_at_ms INTEGER NOT NULL,
        last_seen_ms INTEGER NOT NULL,
        expires_at_ms INTEGER NOT NULL,
        user_agent   TEXT,
        ip           TEXT
    );
    CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);

    CREATE TABLE IF NOT EXISTS login_attempts (
        id       INTEGER PRIMARY KEY AUTOINCREMENT,
        at_ms    INTEGER NOT NULL,
        username TEXT NOT NULL,
        ok       INTEGER NOT NULL,
        ip       TEXT
    );
    CREATE INDEX IF NOT EXISTS idx_login_at ON login_attempts(at_ms);
    CREATE INDEX IF NOT EXISTS idx_login_user ON login_attempts(username, at_ms);

    -- 迭代 5：网络实体 / 成员
    CREATE TABLE IF NOT EXISTS networks (
        id          TEXT PRIMARY KEY,
        name        TEXT NOT NULL UNIQUE,
        ipv4_pool   TEXT NOT NULL,
        ipv6_pool   TEXT,
        description TEXT,
        created_at_ms INTEGER NOT NULL,
        archived    INTEGER NOT NULL DEFAULT 0
    );

    -- 迭代 5：enrollment token（只存摘要，明文仅创建时返回一次）
    CREATE TABLE IF NOT EXISTS enrollment_tokens (
        id           TEXT PRIMARY KEY,
        network_id   TEXT NOT NULL,
        token_digest TEXT NOT NULL UNIQUE,
        created_by   TEXT,
        created_at_ms INTEGER NOT NULL,
        expires_at_ms INTEGER NOT NULL,
        max_uses     INTEGER NOT NULL,
        used_count   INTEGER NOT NULL DEFAULT 0,
        revoked      INTEGER NOT NULL DEFAULT 0,
        note         TEXT
    );

    -- 迭代 5：远程动作队列（签名 + 过期 + 幂等，节点出站拉取）
    CREATE TABLE IF NOT EXISTS commands (
        id           TEXT PRIMARY KEY,
        node_id      TEXT NOT NULL,
        action       TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        issuer_id    TEXT,
        issued_at_ms INTEGER NOT NULL,
        expires_at_ms INTEGER NOT NULL,
        signature    BLOB NOT NULL,
        state        TEXT NOT NULL,
        result       TEXT,
        updated_at_ms INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_commands_node ON commands(node_id, state);

    -- 迭代 5：设备运维字段（别名 / 标签 / 在线状态 / 版本 / 最后日志）
    CREATE TABLE IF NOT EXISTS device_meta (
        node_id          TEXT PRIMARY KEY,
        alias            TEXT,
        tags             TEXT NOT NULL DEFAULT '[]',
        platform         TEXT,
        version          TEXT,
        last_seq         INTEGER NOT NULL DEFAULT 0,
        last_log_seq     INTEGER NOT NULL DEFAULT 0,
        last_log_at_ms   INTEGER,
        last_error       TEXT,
        notes            TEXT,
        blocked          INTEGER NOT NULL DEFAULT 0
    );

    -- 迭代 5：心跳 / 在线状态（与 devices.status 分离：后者是授权生命周期）
    CREATE TABLE IF NOT EXISTS devices_seen (
        node_id          TEXT PRIMARY KEY,
        first_seen_ms    INTEGER NOT NULL,
        last_seen_ms     INTEGER NOT NULL,
        last_ok_ms       INTEGER,
        last_ip          TEXT,
        last_version     TEXT,
        last_os_arch     TEXT,
        consecutive_miss INTEGER NOT NULL DEFAULT 0,
        online           INTEGER NOT NULL DEFAULT 1
    );

    -- 迭代 5：告警（离线 / 心跳超时 / 版本过旧 / 配置漂移 / ACL 变更 / 证书到期）
    CREATE TABLE IF NOT EXISTS alerts (
        id          TEXT PRIMARY KEY,
        kind        TEXT NOT NULL,
        severity    TEXT NOT NULL,
        node_id     TEXT,
        message     TEXT NOT NULL,
        detail      TEXT,
        opened_at_ms INTEGER NOT NULL,
        closed_at_ms INTEGER,
        acked_at_ms INTEGER
    );
    CREATE INDEX IF NOT EXISTS idx_alerts_open ON alerts(closed_at_ms);

    -- 迭代 5：控制面设置（保留期、Webhook、TLS 提示等；敏感值单独加密/不落库）
    CREATE TABLE IF NOT EXISTS settings (
        key   TEXT PRIMARY KEY,
        value TEXT NOT NULL
    );
    "#,
)];

/// 执行全部未应用的迁移。
pub fn migrate(conn: &Connection) -> Result<(), StoreError> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_migrations (
             version    INTEGER PRIMARY KEY,
             applied_at_ms INTEGER NOT NULL
         )",
    )
    .map_err(db_err)?;
    let current: u64 = conn
        .query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
            [],
            |r| r.get::<_, i64>(0),
        )
        .map_err(db_err)?
        .max(0) as u64;
    for (version, sql) in MIGRATIONS {
        if *version <= current {
            continue;
        }
        conn.execute_batch("BEGIN IMMEDIATE").map_err(db_err)?;
        let applied = conn.execute_batch(sql).and_then(|()| {
            conn.execute(
                "INSERT INTO schema_migrations (version, applied_at_ms) VALUES (?1, ?2)",
                rusqlite::params![*version as i64, now_ms() as i64],
            )
            .map(|_| ())
        });
        match applied {
            Ok(()) => {
                conn.execute_batch("COMMIT").map_err(db_err)?;
                tracing::info!(version, "控制面数据库已迁移");
            }
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK");
                return Err(StoreError::Corrupt(format!(
                    "migration v{version} 失败: {e}"
                )));
            }
        }
    }
    Ok(())
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
