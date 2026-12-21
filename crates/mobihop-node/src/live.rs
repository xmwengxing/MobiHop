//! 配置保存后的**热加载**契约。
//!
//! 磁盘配置由 [`crate::config_store::FileConfigStore`] 原子写入；写入成功后，如果
//! 节点仍在运行（控制 API 场景），就通过这里的 trait 把新值推给运行中的组件：
//!
//! - 网络名 / 入网凭据 → 数据面会话层换密钥并丢弃旧会话（不重启进程）；
//! - Seed / 中继 → 自愈对账与中继注册循环读取最新列表；
//! - 监听地址 / 虚拟地址 / 别名 / 接口 / MTU / 网关 → 仍需要重启（由调用方如实报告）。
//!
//! 这里只定义契约，真实实现由 `node.rs` 在启动时注入；`FileConfigStore` 也可以在
//! 单元测试 / CLI 场景下没有实现（此时写入照常成功，只是报告「需要重启」）。

use crate::config::Config;

/// 把新配置推给运行中的节点。
///
/// 实现方只处理可热加载字段，**不得**自行改写磁盘配置；失败时返回面向用户的
/// 简短原因（不得包含 PSK / 令牌等秘密）。
pub trait ConfigLiveApplier: Send + Sync {
    /// `old` 是写入前的配置，`new` 是刚写入磁盘的配置。
    ///
    /// 返回实际热加载成功的字段名（camelCase，例如 `networkName`）。
    fn apply_live(&self, old: &Config, new: &Config) -> Result<Vec<String>, String>;
}

/// 提供「已知已占用的虚拟 IP」视图（生成邀请时用于避免重复分配）。
///
/// 由节点在启动时注入（读取路由表 / 邻居视图）；没有实现时邀请只避开本机地址。
pub trait PeerAddresses: Send + Sync {
    /// 返回形如 `10.77.0.3` 或 `10.77.0.3/24` 的地址列表。
    fn used_virtual_ips(&self) -> Vec<String>;

    /// N3：当前已知节点 id（十六进制）。生成邀请时作为「既有设备」快照，
    /// 之后出现的新节点才会被归因为受邀客。未实现时返回空。
    fn known_peer_ids(&self) -> Vec<String> {
        Vec::new()
    }
}

/// 两版配置的 Seed 列表是否等价（地址 / 节点 ID / 钉住公钥 / WSS 字段）。
pub(crate) fn same_seeds(a: &Config, b: &Config) -> bool {
    a.seeds.len() == b.seeds.len()
        && a.seeds.iter().zip(&b.seeds).all(|(x, y)| {
            x.addr == y.addr
                && x.node_id == y.node_id
                && x.identity_pubkey == y.identity_pubkey
                && x.ws == y.ws
                && x.ws_fingerprint == y.ws_fingerprint
                && x.ws_only == y.ws_only
                && x.ws_connect_ip == y.ws_connect_ip
                && x.tcp == y.tcp
        })
}

/// 两版配置的中继列表是否等价。
pub(crate) fn same_relays(a: &Config, b: &Config) -> bool {
    a.relays.len() == b.relays.len()
        && a.relays.iter().zip(&b.relays).all(|(x, y)| {
            // 域名端点按**用户输入**比较：两次加载解析到不同 IP 不算配置变化。
            x.addr.raw() == y.addr.raw()
                && x.node_id == y.node_id
                && x.blind == y.blind
                && x.tcp == y.tcp
        })
}
