//! Gossip 描述符的**跨帧分片**与接收端**重组**。
//!
//! 背景：边缘房间 Gossip 按 `MAX_FRAME`（1400B）贪心装帧，**单条描述符必须整条装进
//! 一帧**，装不下就整条跳过 ⇒ 对端永远收不到该节点的最新描述符/地址，
//! 表现为「节点反复重启才能连通」。
//!
//! 本机描述符可以在**签名前**裁剪（见 [`crate::descriptor::NodeDescriptor::trim_to_budget`]），
//! 但**别人的描述符已经签名，本机无权裁剪**（裁了就验签失败）。于是给出路：
//! 把超大描述符的**字节流**切成若干片，分散在多个 Gossip 帧里发出去，
//! 接收端集齐后按原字节重组 → 得到的字节与线上原本的字节**逐字节相同**
//! ⇒ 签名仍然可验。
//!
//! ## 线格式兼容
//!
//! 分片复用 `MessageType::Gossip`（**不新增消息类型**：CF Worker 的消息类型白名单
//! 只认 `0x01..0x08`，新类型会被边缘房间直接拒收），只给
//! [`crate::gossip::GossipMessage`] 增加一个**可选**字段 `fragment`：
//!
//! - 未使用分片时该键**完全不出现** ⇒ 编码与旧版**逐字节一致**；
//! - 旧节点解码时按 serde 默认行为**忽略未知键** ⇒ 收到分片帧只是「本批没有描述符」，
//!   **安全忽略、不会崩**；
//! - 新节点解码旧帧时 `fragment` 缺失 ⇒ `None`（`Option` 字段缺失即 `None`）。
//!
//! ## 重组安全性
//!
//! - 重组出来的字节必须**逐字节等于**发送方序列化的字节（不做任何重新编码），
//!   否则签名基线会漂移；
//! - 重组后照常走 [`crate::Lsdb`] 的验签 + seq 新鲜度检查（`raw_signed_bytes` 保持
//!   `None`，与普通 Gossip 路径完全一致，验签基线由 `signing_bytes()` 规范重算）。

use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant};

use mobihop_proto::NodeId;
use serde::{Deserialize, Serialize};

use crate::descriptor::NodeDescriptor;
use crate::error::RoutingError;

/// 单个分片的字节上限（描述符字节流按此切分）。
///
/// 900 + 分片头开销（约 70B）+ Gossip 包装（约 20B）< `MAX_FRAME`(1400)。
pub const FRAGMENT_CHUNK_BYTES: usize = 900;

/// 单条描述符允许的最大分片数（防止超大描述符造成帧风暴）。
pub const MAX_FRAGMENTS_PER_DESCRIPTOR: usize = 16;

/// 分片重组的等待上限（超时未集齐即丢弃，避免内存被半截分片占住）。
pub const FRAGMENT_TTL: Duration = Duration::from_secs(30);

/// 同时等待重组的分片组上限（超出后淘汰最老的一组）。
pub const MAX_PENDING_FRAGMENT_GROUPS: usize = 64;

/// 一条描述符的一个分片。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GossipFragment {
    /// 被分片描述符的节点标识（重组键 + 去重）。
    pub node_id: NodeId,
    /// 分片序号（0 起）。
    pub index: u32,
    /// 分片总数。
    pub total: u32,
    /// 被分片描述符的完整序列化长度（字节）。
    pub total_len: u32,
    /// 本片字节。
    pub bytes: Vec<u8>,
}

/// 把一条描述符切成若干分片（**按线上字节原样切**，不改一个字节）。
///
/// 返回 `Err` 表示该描述符太大（分片数超上限）——此时只能放弃并告警。
pub fn fragment_descriptor(desc: &NodeDescriptor) -> Result<Vec<GossipFragment>, RoutingError> {
    let bytes =
        rmp_serde::to_vec_named(desc).map_err(|e| RoutingError::Serialization(e.to_string()))?;
    split_descriptor_bytes(desc.node_id, &bytes)
}

/// 把描述符字节流切成若干分片。
pub fn split_descriptor_bytes(
    node_id: NodeId,
    bytes: &[u8],
) -> Result<Vec<GossipFragment>, RoutingError> {
    let total = bytes.len().div_ceil(FRAGMENT_CHUNK_BYTES).max(1) as u32;
    if total as usize > MAX_FRAGMENTS_PER_DESCRIPTOR {
        return Err(RoutingError::Serialization(format!(
            "描述符 {} 字节 {} 超过分片上限（{} 片 × {}B）",
            node_id,
            bytes.len(),
            MAX_FRAGMENTS_PER_DESCRIPTOR,
            FRAGMENT_CHUNK_BYTES
        )));
    }
    let total_len = bytes.len() as u32;
    let mut out = Vec::with_capacity(total as usize);
    for index in 0..total {
        let start = index as usize * FRAGMENT_CHUNK_BYTES;
        let end = ((index as usize + 1) * FRAGMENT_CHUNK_BYTES).min(bytes.len());
        out.push(GossipFragment {
            node_id,
            index,
            total,
            total_len,
            bytes: bytes[start..end].to_vec(),
        });
    }
    Ok(out)
}

/// 重组结果。
#[derive(Debug)]
pub enum FragmentOutcome {
    /// 尚未集齐（继续等待后续分片）。
    Pending,
    /// 集齐且重组成功（字节与发送方一致，签名可验）。
    Reassembled(Box<NodeDescriptor>),
    /// 分片非法或重组失败（丢弃并计数）。
    Invalid(String),
}

/// 接收端分片重组器。
///
/// 重组键 = `(来源节点, 被分片描述符的 node_id)`：同一来源的同一描述符只保留一组，
/// 重复分片天然幂等（覆盖写）。
#[derive(Debug, Default)]
pub struct GossipFragmentAssembler {
    pending: HashMap<(NodeId, NodeId), PendingGroup>,
}

#[derive(Debug)]
struct PendingGroup {
    total: u32,
    total_len: u32,
    parts: BTreeMap<u32, Vec<u8>>,
    created: Instant,
}

impl GossipFragmentAssembler {
    /// 收到一个分片。
    ///
    /// - `Pending`：还没集齐；
    /// - `Reassembled`：集齐且解码成功（**未验签**：验签由 LSDB 统一做）；
    /// - `Invalid`：分片自相矛盾 / 超出上限 / 重组后解码失败。
    pub fn accept(&mut self, from: NodeId, fragment: GossipFragment) -> FragmentOutcome {
        self.prune_expired();
        if fragment.total == 0 || fragment.total as usize > MAX_FRAGMENTS_PER_DESCRIPTOR {
            return FragmentOutcome::Invalid(format!("分片总数非法（total={}）", fragment.total));
        }
        if fragment.index >= fragment.total {
            return FragmentOutcome::Invalid(format!(
                "分片序号越界（index={} total={}）",
                fragment.index, fragment.total
            ));
        }
        if fragment.bytes.len() > FRAGMENT_CHUNK_BYTES {
            return FragmentOutcome::Invalid(format!(
                "分片字节数 {} 超过单片上限 {}",
                fragment.bytes.len(),
                FRAGMENT_CHUNK_BYTES
            ));
        }
        if fragment.total_len as usize > MAX_FRAGMENTS_PER_DESCRIPTOR * FRAGMENT_CHUNK_BYTES {
            return FragmentOutcome::Invalid(format!(
                "描述符总长 {} 超过分片上限",
                fragment.total_len
            ));
        }

        let key = (from, fragment.node_id);
        // 同时等待重组的分组数超限 ⇒ 淘汰最老的一组（防半截分片占内存）。
        if self.pending.len() >= MAX_PENDING_FRAGMENT_GROUPS && !self.pending.contains_key(&key) {
            if let Some(oldest) = self
                .pending
                .iter()
                .min_by_key(|(_, g)| g.created)
                .map(|(k, _)| *k)
            {
                self.pending.remove(&oldest);
            }
        }
        let group = self.pending.entry(key).or_insert_with(|| PendingGroup {
            total: fragment.total,
            total_len: fragment.total_len,
            parts: BTreeMap::new(),
            created: Instant::now(),
        });
        // 组头不一致（同一描述符被两种切法描述）⇒ 整组作废重来。
        if group.total != fragment.total || group.total_len != fragment.total_len {
            group.total = fragment.total;
            group.total_len = fragment.total_len;
            group.parts.clear();
            group.created = Instant::now();
        }
        group.parts.insert(fragment.index, fragment.bytes);
        if group.parts.len() as u32 != group.total {
            return FragmentOutcome::Pending;
        }

        let group = self.pending.remove(&key).expect("刚插入的分组");
        let mut bytes = Vec::with_capacity(group.total_len as usize);
        for part in group.parts.values() {
            bytes.extend_from_slice(part);
        }
        if bytes.len() != group.total_len as usize {
            return FragmentOutcome::Invalid(format!(
                "重组长度不符（{} != {}）",
                bytes.len(),
                group.total_len
            ));
        }
        // 用**普通 serde** 解码（不是 `NodeDescriptor::from_bytes`）：
        // 后者会把 `raw_signed_bytes` 写成「未量化 loss_rate 的重编码」，
        // 对 v2 签名基线是错的；普通路径与常规 Gossip 摄入完全一致。
        match rmp_serde::from_slice::<NodeDescriptor>(&bytes) {
            Ok(desc) => {
                if desc.node_id != fragment.node_id {
                    return FragmentOutcome::Invalid(format!(
                        "重组后的描述符 node_id 不符（{} != {}）",
                        desc.node_id, fragment.node_id
                    ));
                }
                FragmentOutcome::Reassembled(Box::new(desc))
            }
            Err(e) => FragmentOutcome::Invalid(format!("重组后的描述符解码失败: {e}")),
        }
    }

    /// 当前等待重组的分组数（观测用）。
    pub fn pending_groups(&self) -> usize {
        self.pending.len()
    }

    /// 淘汰超时的分组，返回淘汰数量。
    pub fn prune_expired(&mut self) -> usize {
        let now = Instant::now();
        let before = self.pending.len();
        self.pending
            .retain(|_, group| now.duration_since(group.created) <= FRAGMENT_TTL);
        before - self.pending.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::descriptor::{NeighborEntry, NodeDescriptor};
    use mobihop_crypto::identity::{IdentityKey, TunnelKey};

    fn oversized_descriptor() -> (IdentityKey, NodeDescriptor) {
        let id = IdentityKey::generate();
        let tun = TunnelKey::generate();
        let mut desc = NodeDescriptor::new(&id, &tun);
        desc.neighbors = (1..=48u8)
            .map(|i| NeighborEntry {
                node_id: NodeId([i; 8]),
                rtt_ms: 10 + u32::from(i),
                loss_rate: 0.01 * f64::from(i),
                rtt_min_ms: Some(5),
                jitter_ms: Some(1),
            })
            .collect();
        desc.sign(&id).unwrap();
        (id, desc)
    }

    /// 分片 → 重组 ⇒ 字节**逐字节相同**，签名仍可验。
    #[test]
    fn fragment_roundtrip_preserves_bytes_and_signature() {
        let (_id, desc) = oversized_descriptor();
        let original = rmp_serde::to_vec_named(&desc).unwrap();
        assert!(original.len() > FRAGMENT_CHUNK_BYTES);

        let fragments = fragment_descriptor(&desc).unwrap();
        assert!(fragments.len() >= 2, "超大描述符必须切成多片");

        let mut assembler = GossipFragmentAssembler::default();
        let mut outcome = None;
        for fragment in fragments {
            match assembler.accept(desc.node_id, fragment) {
                FragmentOutcome::Pending => {}
                other => {
                    outcome = Some(other);
                    break;
                }
            }
        }
        let FragmentOutcome::Reassembled(reassembled) = outcome.expect("应重组完成") else {
            panic!("重组必须成功");
        };
        assert_eq!(reassembled.node_id, desc.node_id);
        assert_eq!(reassembled.neighbors.len(), desc.neighbors.len());
        // 签名必须仍能验（重组字节与原字节一致 ⇒ 签名基线未漂移）。
        reassembled.verify().expect("重组后的描述符必须仍能验签");
        assert_eq!(
            rmp_serde::to_vec_named(&*reassembled).unwrap(),
            original,
            "重组字节必须与原字节逐字节相同"
        );
    }

    /// v2 签名基线（wire-canonical）下分片重组后**仍能验签**。
    ///
    /// v2 的签名基线是「json → 规范化重编码」，且 `loss_rate` 会被量化到 0.01；
    /// 重组必须走**普通 serde**（`raw_signed_bytes` 保持 `None`），
    /// 让验签按与常规 Gossip 摄入完全一致的方式重算基线。
    #[test]
    fn fragment_roundtrip_verifies_v2_signature() {
        let id = IdentityKey::generate();
        let tun = TunnelKey::generate();
        let mut desc = NodeDescriptor::new(&id, &tun);
        desc.sig_version = Some(2);
        // 故意用「非 2 位小数」的丢包率（量化前后编码不同）。
        desc.neighbors = (1..=48u8)
            .map(|i| NeighborEntry {
                node_id: NodeId([i; 8]),
                rtt_ms: 10 + u32::from(i),
                loss_rate: 0.012345 * f64::from(i),
                rtt_min_ms: Some(5),
                jitter_ms: Some(1),
            })
            .collect();
        desc.sign(&id).unwrap();

        let fragments = fragment_descriptor(&desc).unwrap();
        let mut assembler = GossipFragmentAssembler::default();
        let mut outcome = None;
        for fragment in fragments {
            match assembler.accept(desc.node_id, fragment) {
                FragmentOutcome::Pending => {}
                other => {
                    outcome = Some(other);
                    break;
                }
            }
        }
        let FragmentOutcome::Reassembled(reassembled) = outcome.expect("应重组完成") else {
            panic!("重组必须成功");
        };
        assert_eq!(reassembled.sig_version, Some(2));
        reassembled.verify().expect("v2 签名在重组后必须仍能验签");
    }

    /// 旧节点兼容：旧版 `GossipMessage`（只有 `descriptors`）收到分片帧必须**安全忽略**。
    #[derive(Deserialize)]
    struct LegacyGossipMessage {
        descriptors: Vec<NodeDescriptor>,
    }

    #[test]
    fn legacy_decoder_ignores_unknown_fragment_key() {
        let (_id, desc) = oversized_descriptor();
        let fragments = fragment_descriptor(&desc).unwrap();
        let payload = rmp_serde::to_vec_named(&crate::gossip::GossipMessage {
            descriptors: Vec::new(),
            fragment: Some(fragments[0].clone()),
            digest: None,
            need_sync: None,
        })
        .unwrap();

        let legacy: LegacyGossipMessage =
            rmp_serde::from_slice(&payload).expect("旧节点必须能解码分片帧");
        assert!(
            legacy.descriptors.is_empty(),
            "旧节点应把分片帧看成「本批没有描述符」"
        );
    }

    /// 未使用分片时，`GossipMessage` 的编码与旧版**逐字节一致**（不引入新键）。
    #[test]
    fn gossip_message_without_fragment_is_byte_identical_to_legacy() {
        #[derive(Serialize)]
        struct LegacyGossipMessage<'a> {
            descriptors: &'a Vec<NodeDescriptor>,
        }
        let desc = NodeDescriptor::new(&IdentityKey::generate(), &TunnelKey::generate());
        let current = rmp_serde::to_vec_named(&crate::gossip::GossipMessage {
            descriptors: vec![desc.clone()],
            fragment: None,
            digest: None,
            need_sync: None,
        })
        .unwrap();
        let legacy = rmp_serde::to_vec_named(&LegacyGossipMessage {
            descriptors: &vec![desc],
        })
        .unwrap();
        assert_eq!(current, legacy);
    }

    /// 非法分片（序号越界 / 片过长）必须被拒，不进入重组。
    #[test]
    fn assembler_rejects_invalid_fragments() {
        let mut assembler = GossipFragmentAssembler::default();
        let bad_index = GossipFragment {
            node_id: NodeId([1; 8]),
            index: 5,
            total: 2,
            total_len: 10,
            bytes: vec![0; 10],
        };
        assert!(matches!(
            assembler.accept(NodeId([9; 8]), bad_index),
            FragmentOutcome::Invalid(_)
        ));

        let too_long = GossipFragment {
            node_id: NodeId([1; 8]),
            index: 0,
            total: 1,
            total_len: (FRAGMENT_CHUNK_BYTES + 1) as u32,
            bytes: vec![0; FRAGMENT_CHUNK_BYTES + 1],
        };
        assert!(matches!(
            assembler.accept(NodeId([9; 8]), too_long),
            FragmentOutcome::Invalid(_)
        ));
    }

    /// 乱序到达也能重组。
    #[test]
    fn assembler_handles_out_of_order_fragments() {
        let (_id, desc) = oversized_descriptor();
        let mut fragments = fragment_descriptor(&desc).unwrap();
        fragments.reverse();
        let mut assembler = GossipFragmentAssembler::default();
        let mut outcome = None;
        for fragment in fragments {
            match assembler.accept(desc.node_id, fragment) {
                FragmentOutcome::Pending => {}
                other => {
                    outcome = Some(other);
                    break;
                }
            }
        }
        assert!(matches!(outcome, Some(FragmentOutcome::Reassembled(_))));
    }
}
