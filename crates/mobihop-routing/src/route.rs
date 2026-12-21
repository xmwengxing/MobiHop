//! Dijkstra 最短路径路由（PROTOCOL_DESIGN §4.3 + H3）。
//!
//! 边权 `Cost = rtt_min + 1.5×(rtt_ewma − rtt_min) + 2×jitter + Loss_Rate × 500 + Relay_Penalty(15ms)`；
//! 每跳固定中继罚使路径在同等质量下偏好更少跳数（直连优先）。没有 `rtt_min`/`jitter`
//! 样本的边（旧节点宣告、刚建链）退化成 `rtt + loss×500 + 15`，与 H3 之前逐字节等价。
//!
//! 由最短路径树推导每个目的地的**下一跳**，并为每条路径计算一条**备用下一跳**
//! （H3-1：与主路径节点集不相交的次优首跳，供水平分割与同函数内回退使用）。

use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap, HashSet};

use mobihop_proto::NodeId;

use crate::lsdb::Edge;

/// 丢包率权重。
pub const LOSS_WEIGHT: f64 = 500.0;
/// 每跳中继惩罚（毫秒）。
pub const RELAY_PENALTY_MS: f64 = 15.0;
/// H3-2：`rtt_min` 项权重。
pub const W_RTT_MIN: f64 = 1.0;
/// H3-2：`rtt_ewma − rtt_min` 项权重（越大越回避抖动链路）。
pub const W_RTT_VAR: f64 = 1.5;
/// H3-2：RFC 3550 平滑抖动项权重。
pub const W_JITTER: f64 = 2.0;

/// 单边代价（不含质量明细的历史接口，等价于 `edge_cost_quality(rtt, None, None, loss)`）。
pub fn edge_cost(rtt_ms: u32, loss_rate: f64) -> f64 {
    edge_cost_quality(rtt_ms, None, None, loss_rate)
}

/// H3-2：带质量明细的边权。
///
/// 各项统一折算到「毫秒」量纲后相加：
/// - `rtt_min`：窗口内最小 RTT（链路固有延迟，抖动不抬高它）；
/// - `rtt_ewma − rtt_min`：当前平滑 RTT 高出固有延迟的部分（排队/拥塞）；
/// - `jitter`：RFC 3550 平滑抖动（口吃/链路不稳）；
/// - `loss × 500`：丢包；
/// - `RELAY_PENALTY_MS`：每跳固定罚，保证同等质量下少跳。
///
/// 缺少质量明细时（`None`）退化为 `rtt + loss×500 + 15`，保证旧节点宣告的边权不变。
pub fn edge_cost_quality(
    rtt_ms: u32,
    rtt_min_ms: Option<u32>,
    jitter_ms: Option<u32>,
    loss_rate: f64,
) -> f64 {
    let rtt_min = rtt_min_ms.unwrap_or(rtt_ms).min(rtt_ms);
    let variance = rtt_ms.saturating_sub(rtt_min) as f64;
    let jitter = jitter_ms.unwrap_or(0) as f64;
    W_RTT_MIN * rtt_min as f64
        + W_RTT_VAR * variance
        + W_JITTER * jitter
        + loss_rate * LOSS_WEIGHT
        + RELAY_PENALTY_MS
}

/// H3-1：一条目的地的路由决策（主用 + 备用首跳）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RouteDecision {
    /// 主用下一跳（Dijkstra 最优）。
    pub primary: NodeId,
    /// 备用下一跳：与主路径**节点集不相交**的次优路径首跳；不存在则为 `None`。
    pub backup: Option<NodeId>,
}

impl RouteDecision {
    /// 只有主用下一跳（覆盖/缓存路径等没有备用信息的场景）。
    pub fn primary_only(primary: NodeId) -> Self {
        Self {
            primary,
            backup: None,
        }
    }
}

/// 最小堆状态（按 cost 升序弹出，NodeId 决胜保证确定性）。
#[derive(PartialEq)]
struct State {
    cost: f64,
    node: NodeId,
}

impl Eq for State {}

impl Ord for State {
    fn cmp(&self, other: &Self) -> Ordering {
        // 反向：cost 小者为「更大」，使 BinaryHeap（最大堆）先弹出最小 cost。
        other
            .cost
            .total_cmp(&self.cost)
            .then_with(|| self.node.cmp(&other.node))
    }
}

impl PartialOrd for State {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn adjacency(edges: &[Edge]) -> HashMap<NodeId, Vec<(NodeId, f64)>> {
    let mut adj: HashMap<NodeId, Vec<(NodeId, f64)>> = HashMap::new();
    for e in edges {
        adj.entry(e.from).or_default().push((
            e.to,
            edge_cost_quality(e.rtt_ms, e.rtt_min_ms, e.jitter_ms, e.loss_rate),
        ));
    }
    adj
}

/// Dijkstra 复用的临时缓冲（`dist` / `prev` / 最小堆）。
///
/// `compute_routes` 对每个目的地都要再跑一次 Dijkstra 求备用首跳；原实现每轮新建
/// 两个 `HashMap` 与一个 `BinaryHeap`，节点多时反复扩容。这里在目的地循环外
/// 复用一个 scratch，每轮 `clear()` 保留容量。
#[derive(Default)]
struct DijkstraScratch {
    dist: HashMap<NodeId, f64>,
    prev: HashMap<NodeId, NodeId>,
    heap: BinaryHeap<State>,
}

impl DijkstraScratch {
    fn with_capacity(nodes: usize) -> Self {
        Self {
            dist: HashMap::with_capacity(nodes),
            prev: HashMap::with_capacity(nodes),
            heap: BinaryHeap::with_capacity(nodes),
        }
    }

    /// H3-1：在 `banned` 节点 / `banned_edge` 被摘除的图上跑一次 Dijkstra。
    fn run(
        &mut self,
        adj: &HashMap<NodeId, Vec<(NodeId, f64)>>,
        source: NodeId,
        banned: &HashSet<NodeId>,
        banned_edge: Option<(NodeId, NodeId)>,
    ) {
        self.dist.clear();
        self.prev.clear();
        self.heap.clear();
        self.dist.insert(source, 0.0);
        self.heap.push(State {
            cost: 0.0,
            node: source,
        });

        while let Some(State { cost, node }) = self.heap.pop() {
            if cost > *self.dist.get(&node).unwrap_or(&f64::INFINITY) {
                continue; // 陈旧堆条目
            }
            let Some(neighbors) = adj.get(&node) else {
                continue;
            };
            for &(next, weight) in neighbors {
                if banned.contains(&next) {
                    continue;
                }
                if banned_edge == Some((node, next)) {
                    continue;
                }
                let candidate = cost + weight;
                if candidate < *self.dist.get(&next).unwrap_or(&f64::INFINITY) {
                    self.dist.insert(next, candidate);
                    self.prev.insert(next, node);
                    self.heap.push(State {
                        cost: candidate,
                        node: next,
                    });
                }
            }
        }
    }
}

/// H3-1：由边集计算 `DstNodeId → 路由决策`（主用 + 备用首跳）。
///
/// 备用首跳的求法：把主路径的**中间节点**全部从图里摘掉再跑一次 Dijkstra，取到同一
/// 目的地的首跳。这样备用路径与主路径除源/宿外**节点集不相交**（不会在主路径断掉时
/// 立刻绕回同一条坏路径），且天然满足「备用 ≠ 主用」。
pub fn compute_routes(edges: &[Edge], source: NodeId) -> HashMap<NodeId, RouteDecision> {
    let adj = adjacency(edges);
    let empty_banned = HashSet::new();
    let mut main = DijkstraScratch::with_capacity(adj.len());
    let mut backup = DijkstraScratch::with_capacity(adj.len());
    main.run(&adj, source, &empty_banned, None);

    let mut banned: HashSet<NodeId> = HashSet::new();
    let mut out = HashMap::with_capacity(main.dist.len());
    for &dst in main.dist.keys() {
        if dst == source {
            continue;
        }
        let Some(primary) = trace_next_hop(&main.prev, source, dst) else {
            continue;
        };
        // 备用 = 把主路径的**中间节点**与**主用首跳边**一起摘掉后重算的首跳。
        // 摘中间节点保证「备用与主用节点集不相交」；摘首跳边让**直连主用**也能有备用
        // （否则 `A—B` 直连断掉时同函数内无路可退）。
        //
        // 直接从 `prev` 回溯主路径并跳过源/首跳/宿（等价于原 `trace_path` 后取
        // `path[1..len-1]`），不再为每个目的地分配一个 `Vec`。
        banned.clear();
        let mut cur = dst;
        while let Some(&parent) = main.prev.get(&cur) {
            if parent == source {
                break;
            }
            banned.insert(parent);
            cur = parent;
        }
        banned.remove(&source);
        banned.remove(&dst);
        backup.run(&adj, source, &banned, Some((source, primary)));
        let backup_hop = trace_next_hop(&backup.prev, source, dst).filter(|hop| *hop != primary);
        out.insert(
            dst,
            RouteDecision {
                primary,
                backup: backup_hop,
            },
        );
    }
    out
}

/// 由双向边集计算从 `source` 出发的转发表：`DstNodeId → 下一跳 NodeId`（只要主用）。
pub fn compute_forward_table(edges: &[Edge], source: NodeId) -> HashMap<NodeId, NodeId> {
    compute_routes(edges, source)
        .into_iter()
        .map(|(dst, decision)| (dst, decision.primary))
        .collect()
}

/// 沿前驱链回溯，返回 source 到 dst 路径上的第一跳。
fn trace_next_hop(prev: &HashMap<NodeId, NodeId>, source: NodeId, dst: NodeId) -> Option<NodeId> {
    let mut cur = dst;
    loop {
        let &parent = prev.get(&cur)?;
        if parent == source {
            return Some(cur);
        }
        cur = parent;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u8) -> NodeId {
        NodeId([0, 0, 0, 0, 0, 0, 0, n])
    }

    fn edge(from: u8, to: u8, rtt_ms: u32, loss: f64) -> Edge {
        Edge {
            from: id(from),
            to: id(to),
            rtt_ms,
            loss_rate: loss,
            rtt_min_ms: None,
            jitter_ms: None,
        }
    }

    #[test]
    fn qos_fields_do_not_beat_rtt_min() {
        // 抖动 20ms、当前比最小多 30ms：代价高过「同样 RTT 但没有抖动」的边。
        let stable = edge_cost_quality(50, Some(50), Some(0), 0.0);
        let jittery = edge_cost_quality(50, Some(20), Some(20), 0.0);
        assert_eq!(stable, 50.0 + RELAY_PENALTY_MS);
        assert_eq!(
            jittery,
            20.0 + W_RTT_VAR * 30.0 + W_JITTER * 20.0 + RELAY_PENALTY_MS
        );
        assert!(jittery > stable);
    }

    #[test]
    fn missing_quality_equals_legacy_cost() {
        assert_eq!(edge_cost_quality(42, None, None, 0.25), edge_cost(42, 0.25));
    }

    #[test]
    fn backup_is_node_disjoint_from_primary() {
        // A(1)–B(2) 直连 20ms；A–R(3)–B：A–R 5ms、R–B 5ms（2 跳各 +15 罚 → 40ms）。
        // 主用是直连 B；把 B 之外的中间节点摘掉后，A–R–B 仍可用 → 备用 = R。
        let edges = [edge(1, 2, 20, 0.0), edge(1, 3, 5, 0.0), edge(3, 2, 5, 0.0)];
        let routes = compute_routes(&edges, id(1));
        let d = routes.get(&id(2)).expect("有到 B 的路由");
        assert_eq!(d.primary, id(2));
        assert_eq!(d.backup, Some(id(3)), "直连主用、经 R 备用");
    }

    #[test]
    fn direct_destination_has_no_backup() {
        let edges = [edge(1, 2, 10, 0.0)];
        let routes = compute_routes(&edges, id(1));
        assert_eq!(routes.get(&id(2)).unwrap().backup, None);
    }

    #[test]
    fn backup_path_avoids_primary_interior() {
        // A–B–C 唯一路径：到 C 的主用是 B，摘掉 B 后无路 → 无备用。
        let edges = [edge(1, 2, 10, 0.0), edge(2, 3, 10, 0.0)];
        let routes = compute_routes(&edges, id(1));
        assert_eq!(routes.get(&id(3)).unwrap().primary, id(2));
        assert_eq!(routes.get(&id(3)).unwrap().backup, None);
    }
}
