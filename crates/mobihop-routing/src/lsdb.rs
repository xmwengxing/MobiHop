//! 链路状态数据库（LSDB）：存储签名描述符、seq 去重、双向边确认、租约过期、摘要交换。
//!
//! 安全纪律（PROTOCOL_DESIGN §4.2）：
//! - 只接受源节点签名有效且 node_id 绑定正确的描述符（防伪造）。
//! - 仅接受 seq 严格递增的描述符（防重放旧拓扑）。
//! - 边 A→B 仅当 A、B 描述符**互相**声明对方时才成立（防虚假捷径/黑洞注入）。
//! - 租约（默认 90s）过期摘除节点与路由。

use std::collections::HashMap;
use std::time::{Duration, Instant};

use mobihop_proto::{AgentCapabilityDescriptor, NodeId};

use crate::descriptor::NodeDescriptor;
use crate::error::RoutingError;

/// 双向确认后的有向边（携带测量值供 Dijkstra 加权）。
#[derive(Clone, Debug)]
pub struct Edge {
    /// 起点。
    pub from: NodeId,
    /// 终点。
    pub to: NodeId,
    /// 起点测得到终点的 RTT（毫秒）。
    pub rtt_ms: u32,
    /// 起点测得到终点的丢包率 [0,1]。
    pub loss_rate: f64,
    /// H3-2：窗口内最小 RTT（毫秒）；旧节点宣告里没有该字段时为 `None`。
    pub rtt_min_ms: Option<u32>,
    /// H3-2：RFC 3550 平滑抖动（毫秒）；旧节点宣告里没有该字段时为 `None`。
    pub jitter_ms: Option<u32>,
    /// 该边是否不可作为第三方转发跳板（任一端声明即生效，如边缘房间 RoomLink）。
    pub non_transit: bool,
}

impl Default for Edge {
    fn default() -> Self {
        Self {
            from: NodeId([0; 8]),
            to: NodeId([0; 8]),
            rtt_ms: 0,
            loss_rate: 0.0,
            rtt_min_ms: None,
            jitter_ms: None,
            non_transit: false,
        }
    }
}

struct Stored {
    descriptor: NodeDescriptor,
    received_at: Instant,
}

/// 链路状态数据库。
#[derive(Default)]
pub struct Lsdb {
    nodes: HashMap<NodeId, Stored>,
}

impl Lsdb {
    /// 空 LSDB。
    pub fn new() -> Self {
        Self::default()
    }

    /// 以当前时间插入/更新描述符。
    pub fn insert(&mut self, descriptor: NodeDescriptor) -> Result<bool, RoutingError> {
        self.insert_at(descriptor, Instant::now())
    }

    /// 以指定时间插入/更新（测试可控时钟）。验签 + node_id 绑定 + seq 新鲜度。
    /// 返回 `true` 表示有更新；陈旧 seq 静默忽略返回 `false`；伪造返回 Err。
    ///
    /// **顺序：seq 新鲜度检查在前，验签在后**（M8 性能修复）。
    /// 原实现先验签（Ed25519 verify ≈ 78.8 µs）再查 seq，导致**拓扑稳定期**的
    /// 重复摄入（陈旧 seq，本就要丢弃）也要付全额验签代价（实测 83 µs/条）。
    /// 前置 seq 检查后，这类消息被廉价丢弃。
    ///
    /// **安全性不变**：验签仍在**接受路径**上 —— 只有「确定会被丢弃」的消息才跳过验签；
    /// 陈旧 seq 的消息本来就进不了 LSDB，验不验签结果都一样（都是丢弃）。
    /// 任何**会**被接受的消息仍必须通过完整验签 + node_id 绑定检查。
    pub fn insert_at(
        &mut self,
        descriptor: NodeDescriptor,
        now: Instant,
    ) -> Result<bool, RoutingError> {
        // 1) 廉价的新鲜度检查（先于昂贵的验签）。
        if let Some(existing) = self.nodes.get(&descriptor.node_id) {
            if descriptor.seq <= existing.descriptor.seq {
                return Ok(false);
            }
        }
        // 2) 验签 + node_id 绑定（接受路径的强制门禁）。
        descriptor.verify()?;
        self.nodes.insert(
            descriptor.node_id,
            Stored {
                descriptor,
                received_at: now,
            },
        );
        Ok(true)
    }

    /// 查询描述符。
    pub fn get(&self, id: NodeId) -> Option<&NodeDescriptor> {
        self.nodes.get(&id).map(|s| &s.descriptor)
    }

    /// 是否含有节点。
    pub fn contains(&self, id: NodeId) -> bool {
        self.nodes.contains_key(&id)
    }

    /// N3：直接摘除某节点（本机拒绝该对端时使用）。返回是否确实存在。
    ///
    /// 与 `expire` 不同：这是**本机策略**造成的移除，不等待租约；调用方负责随后
    /// `recompute` 转发表，避免继续把流量发往已摘除的节点。
    pub fn remove(&mut self, id: NodeId) -> bool {
        self.nodes.remove(&id).is_some()
    }

    /// 节点数。
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    /// 是否为空。
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// 所有描述符快照（克隆，供反熵全量同步）。
    pub fn snapshot(&self) -> Vec<NodeDescriptor> {
        self.nodes.values().map(|s| s.descriptor.clone()).collect()
    }

    /// 某节点的智能体能力宣告（`None` = 未宣告 **或** 该节点不在 LSDB 中）。
    ///
    /// 综合开发计划 §6.4：未宣告能力的节点**不出现**在 `tools/list` 聚合结果中，
    /// 故调用方应直接用本方法的结果过滤，**不要**自行判空字符串。
    pub fn agent_capabilities(&self, id: NodeId) -> Option<&AgentCapabilityDescriptor> {
        self.nodes
            .get(&id)
            .and_then(|s| s.descriptor.agent_capabilities.as_ref())
    }

    /// 所有**已宣告**智能体能力的节点（`(node_id, 能力宣告)` 对）。
    ///
    /// 按 `node_id` 排序，保证结果稳定（聚合顺序可复现）。
    pub fn all_agent_capabilities(&self) -> Vec<(NodeId, &AgentCapabilityDescriptor)> {
        let mut out: Vec<(NodeId, &AgentCapabilityDescriptor)> = self
            .nodes
            .values()
            .filter_map(|s| {
                s.descriptor
                    .agent_capabilities
                    .as_ref()
                    .map(|c| (s.descriptor.node_id, c))
            })
            .collect();
        out.sort_by_key(|(id, _)| *id);
        out
    }

    /// 以当前时间摘除过期租约节点，返回被摘除的 node_id。
    pub fn expire(&mut self) -> Vec<NodeId> {
        self.expire_at(Instant::now())
    }

    /// 以指定时间摘除过期租约节点（测试可控时钟）。
    pub fn expire_at(&mut self, now: Instant) -> Vec<NodeId> {
        let mut removed = Vec::new();
        self.nodes.retain(|id, stored| {
            let lease = Duration::from_secs(stored.descriptor.lease_secs as u64);
            let alive = now.duration_since(stored.received_at) <= lease;
            if !alive {
                removed.push(*id);
            }
            alive
        });
        removed
    }

    /// 双向确认边集合：A→B 仅当 A 声明 B 且 B 声明 A。
    pub fn bidirectional_edges(&self) -> Vec<Edge> {
        let mut edges = Vec::new();
        for stored in self.nodes.values() {
            let a = &stored.descriptor;
            for n in &a.neighbors {
                if let Some(b_stored) = self.nodes.get(&n.node_id) {
                    if b_stored.descriptor.has_neighbor(a.node_id) {
                        let non_transit = a.is_non_transit_neighbor(n.node_id)
                            || b_stored.descriptor.is_non_transit_neighbor(a.node_id);
                        edges.push(Edge {
                            from: a.node_id,
                            to: n.node_id,
                            rtt_ms: n.rtt_ms,
                            loss_rate: n.loss_rate,
                            rtt_min_ms: n.rtt_min_ms,
                            jitter_ms: n.jitter_ms,
                            non_transit,
                        });
                    }
                }
            }
        }
        edges
    }

    /// 摘要：排序 `(node_id, seq)` 表的 BLAKE3（用于反熵比对）。
    pub fn digest(&self) -> [u8; 32] {
        let mut entries: Vec<(NodeId, u64)> = self
            .nodes
            .values()
            .map(|s| (s.descriptor.node_id, s.descriptor.seq))
            .collect();
        entries.sort_by_key(|(id, _)| *id);
        let mut hasher = blake3::Hasher::new();
        for (id, seq) in entries {
            hasher.update(id.as_bytes());
            hasher.update(&seq.to_be_bytes());
        }
        *hasher.finalize().as_bytes()
    }
}
