//! N3：临时协助的邀请会话账本（`data_dir/invite-sessions.json`）。
//!
//! 只保存**非秘密**的会话元数据：会话 id、创建 / 过期时间、网络名、Seed 地址、
//! 以及被判定为「受邀客」的设备列表。**不保存 PSK**，也不保存邀请链接本身。
//!
//! 客设备的判定是**启发式**（见 [`attribute_guests`]）：会话创建之后、首次完成
//! 握手、且不在创建时既有 peer 集合里的节点，被归到最新的有效会话。它不是密码学
//! 身份，只是在「临时协助」这条产品路径上把「刚加入的那台设备」呈现给用户。

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

/// 账本文件版本。
pub const VERSION: u32 = 1;
/// 邀请默认有效期：2 小时（临时协助的典型时长）。
pub const DEFAULT_TTL_SECS: u64 = 2 * 60 * 60;
/// 允许的最短有效期：5 分钟（防止误设成“一贴就过期”）。
pub const MIN_TTL_SECS: u64 = 5 * 60;
/// 允许的最长有效期：24 小时。
pub const MAX_TTL_SECS: u64 = 24 * 60 * 60;
/// 最多保留的历史会话数（超出时先删最旧的已撤销 / 已过期记录）。
pub const MAX_SESSIONS: usize = 32;
/// 文件权限：只允许本用户读写（不含秘密，但仍是网络元数据）。
#[cfg(unix)]
const FILE_MODE: u32 = 0o600;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// 一台被归到某次临时协助里的设备。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InviteGuest {
    /// 对端 NodeId（十六进制）。
    pub node_id: String,
    /// 对端别名（来自签名描述符；可能为空）。
    #[serde(default)]
    pub alias: String,
    /// 对端虚拟 IPv4（来自签名描述符；可能为空）。
    #[serde(default)]
    pub virtual_ipv4: String,
    pub first_seen_ms: u64,
    pub last_seen_ms: u64,
    /// 本机是否已断开这台设备（入口拒绝 + 摘除链路）。
    #[serde(default)]
    pub blocked: bool,
}

/// 一次邀请会话。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InviteSession {
    /// 8 位十六进制会话 id（写进邀请链接的 `sid`）。
    pub id: String,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    #[serde(default)]
    pub revoked: bool,
    pub network_name: String,
    /// 邀请链接里携带的 Seed 地址（用于回显“邀请发往哪里”，不是秘密）。
    #[serde(default)]
    pub seed_addr: String,
    /// 会话创建时已在网络里的节点：它们不算本次受邀客。
    #[serde(default)]
    pub known_peers: Vec<String>,
    #[serde(default)]
    pub guests: Vec<InviteGuest>,
}

impl InviteSession {
    pub fn is_active(&self, now_ms: u64) -> bool {
        // `expires_at_ms == 0` 是「永久有效」哨兵：不用 `u64::MAX`，避免前端
        // 把它当成一个真实时间戳格式化（JS 的 Number 也会丢精度）。
        !self.revoked && (self.expires_at_ms == 0 || now_ms < self.expires_at_ms)
    }

    pub fn guest(&self, node_id: &str) -> Option<&InviteGuest> {
        self.guests.iter().find(|g| g.node_id == node_id)
    }

    pub fn guest_mut(&mut self, node_id: &str) -> Option<&mut InviteGuest> {
        self.guests.iter_mut().find(|g| g.node_id == node_id)
    }
}

/// 账本文件。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InviteFile {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default)]
    pub sessions: Vec<InviteSession>,
}

fn default_version() -> u32 {
    VERSION
}

impl Default for InviteFile {
    fn default() -> Self {
        Self {
            version: VERSION,
            sessions: Vec::new(),
        }
    }
}

/// 持久化的邀请会话账本。
pub struct InviteSessionStore {
    path: PathBuf,
    lock: Mutex<()>,
}

impl InviteSessionStore {
    /// `data_dir/invite-sessions.json`。
    pub fn new(data_dir: impl AsRef<Path>) -> Self {
        Self {
            path: data_dir.as_ref().join("invite-sessions.json"),
            lock: Mutex::new(()),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, ()> {
        self.lock.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// 读取账本；文件不存在视为空账本，损坏则报错（不静默覆盖用户数据）。
    pub fn load(&self) -> Result<InviteFile, String> {
        match fs::read(&self.path) {
            Ok(bytes) => {
                let mut file: InviteFile = serde_json::from_slice(&bytes)
                    .map_err(|e| format!("邀请会话账本损坏（{}）：{e}", self.path.display()))?;
                if file.version > VERSION {
                    return Err(format!(
                        "邀请会话账本版本 {} 高于本程序支持的 {VERSION}",
                        file.version
                    ));
                }
                file.version = VERSION;
                Ok(file)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(InviteFile::default()),
            Err(e) => Err(format!(
                "读取邀请会话账本失败（{}）：{e}",
                self.path.display()
            )),
        }
    }

    /// 原子写入（同目录临时文件 + rename），Unix 下 0600。
    pub fn save(&self, file: &InviteFile) -> Result<(), String> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("创建数据目录失败：{e}"))?;
        }
        let text =
            serde_json::to_vec_pretty(file).map_err(|e| format!("序列化邀请会话账本失败：{e}"))?;
        let tmp = self
            .path
            .with_extension(format!("json.tmp.{}", std::process::id()));
        let write = || -> io::Result<()> {
            let mut options = fs::OpenOptions::new();
            options.create(true).truncate(true).write(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(FILE_MODE);
            }
            let mut f = options.open(&tmp)?;
            f.write_all(&text)?;
            f.flush()?;
            f.sync_all()?;
            fs::rename(&tmp, &self.path)
        };
        write().map_err(|e| {
            let _ = fs::remove_file(&tmp);
            format!("写入邀请会话账本失败（{}）：{e}", self.path.display())
        })
    }

    /// 新建会话：`ttl_secs = Some(0)` 表示永久有效；其它值夹到 [5min, 24h]。
    ///
    /// 永久会话用 `expires_at_ms = 0` 表示，避免 `u64::MAX` 在 JSON / JS 里
    /// 被当成真实时间戳（`new Date(u64::MAX)` 是 Invalid Date）。
    pub fn create(
        &self,
        network_name: &str,
        seed_addr: &str,
        known_peers: Vec<String>,
        ttl_secs: Option<u64>,
    ) -> Result<InviteSession, String> {
        let _guard = self.lock();
        let mut file = self.load()?;
        let now = now_ms();
        let expires_at_ms = match ttl_secs {
            Some(0) => 0,
            Some(ttl) => now.saturating_add(ttl.clamp(MIN_TTL_SECS, MAX_TTL_SECS) * 1000),
            None => now.saturating_add(DEFAULT_TTL_SECS * 1000),
        };
        let mut id = new_session_id();
        while file.sessions.iter().any(|s| s.id == id) {
            id = new_session_id();
        }
        let session = InviteSession {
            id,
            created_at_ms: now,
            expires_at_ms,
            revoked: false,
            network_name: network_name.to_string(),
            seed_addr: seed_addr.to_string(),
            known_peers: known_peers
                .into_iter()
                .map(|s| s.to_ascii_lowercase())
                .collect(),
            guests: Vec::new(),
        };
        file.sessions.push(session.clone());
        prune(&mut file, now);
        self.save(&file)?;
        Ok(session)
    }

    pub fn list(&self) -> Result<Vec<InviteSession>, String> {
        Ok(self.load()?.sessions)
    }

    pub fn get(&self, id: &str) -> Result<Option<InviteSession>, String> {
        Ok(self.load()?.sessions.into_iter().find(|s| s.id == id))
    }

    /// 撤销邀请（已发出的链接不能再完成“受邀客”归因；已建立的链路不因此断开）。
    pub fn revoke(&self, id: &str) -> Result<InviteSession, String> {
        let _guard = self.lock();
        let mut file = self.load()?;
        let session = file
            .sessions
            .iter_mut()
            .find(|s| s.id == id)
            .ok_or_else(|| format!("邀请会话不存在：{id}"))?;
        session.revoked = true;
        let out = session.clone();
        self.save(&file)?;
        Ok(out)
    }

    /// 记录 / 更新一台受邀客（先由 [`attribute_guests`] 判定，再落账）。
    pub fn record_guest(
        &self,
        id: &str,
        node_id: &str,
        alias: &str,
        virtual_ipv4: &str,
    ) -> Result<InviteSession, String> {
        let _guard = self.lock();
        let mut file = self.load()?;
        let now = now_ms();
        let session = file
            .sessions
            .iter_mut()
            .find(|s| s.id == id)
            .ok_or_else(|| format!("邀请会话不存在：{id}"))?;
        if let Some(guest) = session.guest_mut(node_id) {
            guest.last_seen_ms = now;
            if !alias.is_empty() {
                guest.alias = alias.to_string();
            }
            if !virtual_ipv4.is_empty() {
                guest.virtual_ipv4 = virtual_ipv4.to_string();
            }
        } else {
            session.guests.push(InviteGuest {
                node_id: node_id.to_string(),
                alias: alias.to_string(),
                virtual_ipv4: virtual_ipv4.to_string(),
                first_seen_ms: now,
                last_seen_ms: now,
                blocked: false,
            });
        }
        let out = session.clone();
        self.save(&file)?;
        Ok(out)
    }

    /// 标记 / 取消「本机已断开这台设备」。
    pub fn set_blocked(
        &self,
        id: &str,
        node_id: &str,
        blocked: bool,
    ) -> Result<InviteSession, String> {
        let _guard = self.lock();
        let mut file = self.load()?;
        let session = file
            .sessions
            .iter_mut()
            .find(|s| s.id == id)
            .ok_or_else(|| format!("邀请会话不存在：{id}"))?;
        let guest = session
            .guests
            .iter_mut()
            .find(|g| g.node_id == node_id)
            .ok_or_else(|| format!("邀请会话 {id} 里没有设备 {node_id}"))?;
        guest.blocked = blocked;
        guest.last_seen_ms = now_ms();
        // 解除断开意味着重新允许这次临时协助：仍在有效期内就恢复为进行中。
        if !blocked && (session.expires_at_ms == 0 || now_ms() < session.expires_at_ms) {
            session.revoked = false;
        }
        let out = session.clone();
        self.save(&file)?;
        Ok(out)
    }

    /// 撤销指定网络的全部会话（轮换密钥用），返回撤销数量；其它网络的邀请不受影响。
    pub fn revoke_all(&self, network_name: &str) -> Result<usize, String> {
        let _guard = self.lock();
        let mut file = self.load()?;
        let mut count = 0;
        for session in file.sessions.iter_mut() {
            if session.network_name == network_name && !session.revoked {
                session.revoked = true;
                count += 1;
            }
        }
        self.save(&file)?;
        Ok(count)
    }

    /// 删除会话记录（不改变已建立的网络）。
    pub fn remove(&self, id: &str) -> Result<(), String> {
        let _guard = self.lock();
        let mut file = self.load()?;
        let before = file.sessions.len();
        file.sessions.retain(|s| s.id != id);
        if file.sessions.len() == before {
            return Err(format!("邀请会话不存在：{id}"));
        }
        self.save(&file)
    }

    /// 有限期会话在全部受邀客都被断开时自动结束；永久邀请只能显式撤销。
    pub fn finish_if_empty(&self, id: &str) -> Result<(), String> {
        let _guard = self.lock();
        let mut file = self.load()?;
        let Some(session) = file.sessions.iter_mut().find(|s| s.id == id) else {
            return Ok(());
        };
        // `expires_at_ms == 0` 是用户明确选择的永久邀请，不因为当前客都被断开而失效。
        if session.expires_at_ms != 0 && session.guests.iter().all(|g| g.blocked) {
            session.revoked = true;
        }
        self.save(&file)
    }

    /// 客归因：把当前在线、但会话创建时不存在的节点写进**当前网络**最新的有效会话。
    ///
    /// `online` 是 `(node_id, alias, virtual_ipv4)` 快照。返回是否发生变化。
    pub fn attribute_and_save(
        &self,
        online: &[(String, String, String)],
        network_name: &str,
    ) -> Result<bool, String> {
        let _guard = self.lock();
        let mut file = self.load()?;
        let now = now_ms();
        if !attribute_guests(&mut file, now, online, network_name) {
            return Ok(false);
        }
        self.save(&file)?;
        Ok(true)
    }
}

fn prune(file: &mut InviteFile, now_ms: u64) {
    if file.sessions.len() <= MAX_SESSIONS {
        return;
    }
    // 先删「已撤销 / 已过期」的最旧记录；仍在有效期内的不删（用户还要看）。
    let mut removable: Vec<(u64, String)> = file
        .sessions
        .iter()
        .filter(|s| !s.is_active(now_ms))
        .map(|s| (s.created_at_ms, s.id.clone()))
        .collect();
    removable.sort();
    for (_, id) in removable {
        if file.sessions.len() <= MAX_SESSIONS {
            break;
        }
        file.sessions.retain(|s| s.id != id);
    }
    // 极端情况下仍超限：只保留最新的 MAX_SESSIONS 条。
    if file.sessions.len() > MAX_SESSIONS {
        file.sessions.sort_by_key(|s| s.created_at_ms);
        let drop = file.sessions.len() - MAX_SESSIONS;
        file.sessions.drain(0..drop);
    }
}

/// 生成 8 位十六进制会话 id。
pub fn new_session_id() -> String {
    use rand::RngCore;
    let mut buf = [0u8; 4];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

/// 纯函数：把 `online` 里的新节点归因到最新一个有效会话。
///
/// 规则（刻意保守，宁可漏判也不把老设备当客人）：
/// - 只看 `network_name` 相同的会话，切换档案后旧网络的会话不会抢走新客；
/// - 跳过自己、已在**仍有效**会话 guests 里的节点、以及目标会话 `known_peers` 里的节点；
///   已撤销/过期会话里的旧客可以重新归因，否则「断开后重新邀请同一台设备」永远看不到它；
/// - 只归因到 `!revoked && now < expires_at` 的**最新**会话；
/// - 已被标记 blocked 的设备不再自动改回未阻断（用户显式解除后才恢复）。
pub fn attribute_guests(
    file: &mut InviteFile,
    now_ms: u64,
    online: &[(String, String, String)],
    network_name: &str,
) -> bool {
    let target = file
        .sessions
        .iter()
        .enumerate()
        .filter(|(_, s)| s.network_name == network_name && s.is_active(now_ms))
        .max_by_key(|(_, s)| s.created_at_ms)
        .map(|(i, _)| i);
    let Some(target) = target else {
        return false;
    };
    let known_peers = file.sessions[target].known_peers.clone();
    let mut known: std::collections::HashSet<String> = file
        .sessions
        .iter()
        .filter(|s| s.is_active(now_ms))
        .flat_map(|s| s.guests.iter().map(|g| g.node_id.clone()))
        .collect();
    known.extend(known_peers);
    let mut changed = false;
    let session = &mut file.sessions[target];
    for (node_id, alias, ip) in online {
        if known.contains(node_id) {
            // 已在客列表里的：只刷新在线时间 / 别名 / 地址。
            if let Some(guest) = session.guest_mut(node_id) {
                if guest.last_seen_ms != now_ms {
                    guest.last_seen_ms = now_ms;
                    changed = true;
                }
                if !alias.is_empty() && guest.alias != *alias {
                    guest.alias = alias.clone();
                    changed = true;
                }
                if !ip.is_empty() && guest.virtual_ipv4 != *ip {
                    guest.virtual_ipv4 = ip.clone();
                    changed = true;
                }
            }
            continue;
        }
        session.guests.push(InviteGuest {
            node_id: node_id.clone(),
            alias: alias.clone(),
            virtual_ipv4: ip.clone(),
            first_seen_ms: now_ms,
            last_seen_ms: now_ms,
            blocked: false,
        });
        known.insert(node_id.clone());
        changed = true;
    }
    changed
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> (tempfile::TempDir, InviteSessionStore) {
        let dir = tempfile::tempdir().unwrap();
        let store = InviteSessionStore::new(dir.path());
        (dir, store)
    }

    fn online(id: &str, alias: &str, ip: &str) -> Vec<(String, String, String)> {
        vec![(id.to_string(), alias.to_string(), ip.to_string())]
    }

    #[test]
    fn create_load_revoke_roundtrip_without_secrets() {
        let (dir, store) = store();
        let session = store
            .create(
                "mobi-abcd",
                "203.0.113.7:51820",
                vec!["aa".into()],
                Some(60),
            )
            .unwrap();
        // TTL 夹到 5 分钟下限。
        assert_eq!(
            session.expires_at_ms - session.created_at_ms,
            MIN_TTL_SECS * 1000
        );
        let raw = fs::read_to_string(dir.path().join("invite-sessions.json")).unwrap();
        assert!(
            !raw.to_ascii_lowercase().contains("psk"),
            "账本不得写入 PSK"
        );
        let loaded = store.list().unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].id, session.id);
        assert_eq!(loaded[0].known_peers, vec!["aa".to_string()]);

        let revoked = store.revoke(&session.id).unwrap();
        assert!(revoked.revoked);
        assert!(!revoked.is_active(now_ms()));
        assert!(store.revoke("deadbeef").is_err());
    }

    #[test]
    fn permanent_session_stays_active_without_expiry() {
        let (_dir, store) = store();
        let session = store.create("n", "seed:1", vec![], Some(0)).unwrap();
        assert_eq!(session.expires_at_ms, 0, "永久会话用 0 作哨兵");
        assert!(session.is_active(now_ms()));
        assert!(session.is_active(u64::MAX - 1));

        // 解除断开时也应按永久有效恢复，而不是因为 0 < now 被当成已过期。
        store
            .record_guest(&session.id, "node-a", "A", "10.77.1.5")
            .unwrap();
        store.set_blocked(&session.id, "node-a", true).unwrap();
        store.finish_if_empty(&session.id).unwrap();
        assert!(
            store.get(&session.id).unwrap().unwrap().is_active(now_ms()),
            "永久邀请不因最后一台设备被断开而自动失效"
        );
        let unblocked = store.set_blocked(&session.id, "node-a", false).unwrap();
        assert!(unblocked.is_active(now_ms()));
    }

    #[test]
    fn attribution_skips_self_known_and_already_attributed() {
        let (_dir, store) = store();
        let older = store
            .create("n", "seed:1", vec!["old".into()], None)
            .unwrap();
        let newer = store
            .create("n", "seed:1", vec!["old".into()], None)
            .unwrap();
        let mut file = store.load().unwrap();
        let now = now_ms();
        let changed = attribute_guests(
            &mut file,
            now,
            &[
                ("old".into(), "老设备".into(), "10.77.1.2".into()),
                ("newbie".into(), "新设备".into(), "10.77.1.9".into()),
            ],
            "n",
        );
        assert!(changed);
        let newest = file.sessions.iter().find(|s| s.id == newer.id).unwrap();
        assert_eq!(newest.guests.len(), 1);
        assert_eq!(newest.guests[0].node_id, "newbie");
        assert_eq!(newest.guests[0].alias, "新设备");
        let oldest = file.sessions.iter().find(|s| s.id == older.id).unwrap();
        assert!(oldest.guests.is_empty(), "老设备不得被当成受邀客");

        // 第二次归因：已在客列表，不重复添加，但刷新 last_seen。
        let before = file.sessions[1].guests[0].last_seen_ms;
        attribute_guests(
            &mut file,
            now + 10,
            &online("newbie", "新设备", "10.77.1.9"),
            "n",
        );
        let after = &file.sessions[1].guests[0];
        assert!(after.last_seen_ms > before);
        assert!(!after.blocked);
    }

    #[test]
    fn revoked_session_guest_can_be_reattributed_to_new_invite() {
        let (_dir, store) = store();
        let old = store.create("n", "seed:1", vec![], None).unwrap();
        store
            .record_guest(&old.id, "node-a", "A", "10.77.1.5")
            .unwrap();
        store.revoke(&old.id).unwrap();
        let new = store.create("n", "seed:1", vec![], None).unwrap();
        let mut file = store.load().unwrap();
        assert!(attribute_guests(
            &mut file,
            now_ms(),
            &online("node-a", "A", "10.77.1.5"),
            "n",
        ));
        let newest = file.sessions.iter().find(|s| s.id == new.id).unwrap();
        assert_eq!(newest.guests.len(), 1);
        assert_eq!(newest.guests[0].node_id, "node-a");
    }

    #[test]
    fn attribution_ignores_revoked_or_expired_sessions() {
        let (_dir, store) = store();
        let s = store.create("n", "seed:1", vec![], None).unwrap();
        store.revoke(&s.id).unwrap();
        let mut file = store.load().unwrap();
        assert!(!attribute_guests(
            &mut file,
            now_ms(),
            &online("x", "X", "10.0.0.1"),
            "n",
        ));

        let s2 = store.create("n", "seed:1", vec![], None).unwrap();
        let mut file = store.load().unwrap();
        assert!(!attribute_guests(
            &mut file,
            s2.expires_at_ms + 1,
            &online("x", "X", "10.0.0.1"),
            "n",
        ));
    }

    #[test]
    fn record_and_block_guest() {
        let (_dir, store) = store();
        let s = store.create("n", "seed:1", vec![], None).unwrap();
        let s = store
            .record_guest(&s.id, "node-a", "A", "10.77.1.5")
            .unwrap();
        assert_eq!(s.guests.len(), 1);
        assert_eq!(s.guests[0].first_seen_ms, s.guests[0].last_seen_ms);
        let s = store.set_blocked(&s.id, "node-a", true).unwrap();
        assert!(s.guests[0].blocked);
        assert!(store.set_blocked(&s.id, "node-b", true).is_err());
        store.finish_if_empty(&s.id).unwrap();
        let loaded = store.get(&s.id).unwrap().unwrap();
        assert!(loaded.revoked, "全部客人都断开后会话应标记为结束");
    }

    #[test]
    fn revoke_all_is_scoped_to_one_network() {
        let (_dir, store) = store();
        let a = store.create("network-a", "seed:1", vec![], None).unwrap();
        let b = store.create("network-b", "seed:1", vec![], None).unwrap();
        assert_eq!(store.revoke_all("network-a").unwrap(), 1);
        assert!(store.get(&a.id).unwrap().unwrap().revoked);
        assert!(!store.get(&b.id).unwrap().unwrap().revoked);
        assert_eq!(
            store.revoke_all("network-a").unwrap(),
            0,
            "已撤销的不重复计数"
        );
    }

    #[test]
    fn corrupt_file_is_reported_not_overwritten() {
        let (dir, store) = store();
        fs::write(dir.path().join("invite-sessions.json"), b"not json").unwrap();
        assert!(store.load().is_err());
        assert!(store.create("n", "seed:1", vec![], None).is_err());
        let raw = fs::read(dir.path().join("invite-sessions.json")).unwrap();
        assert_eq!(raw, b"not json", "损坏文件不得被静默覆盖");
    }

    #[test]
    fn session_id_is_eight_hex() {
        let id = new_session_id();
        assert_eq!(id.len(), 8);
        assert!(id.chars().all(|c| c.is_ascii_hexdigit()));
    }
}
