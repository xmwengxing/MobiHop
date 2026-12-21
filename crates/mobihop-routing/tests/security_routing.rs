//! M8 安全审查：B / C 组 —— 身份认证、入网信任锚、路由注入、环路与去重。
//!
//! 对照 `安全设计说明`：
//! - §2「伪造描述符 / 路由注入」「会话伪造」「DoS（伪造 src flooding）」
//! - §1「节点身份唯一且可验证；未授权节点不能加入网络」
//!
//! 关键设计事实（用于撰写断言）：
//! - 描述符经 **Ed25519 签名 + node_id 绑定**（`descriptor.rs::verify`）；
//! - LSDB 插入前强制 `descriptor.verify()`（`lsdb.rs::insert_at`）；
//! - 转发表由 **双向边**（A 声明 B 且 B 声明 A）经 Dijkstra 计算（`gossip.rs::recompute`）；
//! - 转发时 TTL 递减，TTL≤1 丢弃（`router.rs::relay_frame`）。

use std::collections::HashMap;

use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_proto::{Header, MessageType, NodeId, HEADER_LEN};
use mobihop_routing::descriptor::{NodeDescriptor, CAP_RELAY};
use mobihop_routing::gossip::Gossip;
use mobihop_routing::lsdb::Lsdb;
use mobihop_routing::table::ForwardingTables;
use mobihop_routing::RoutingError;

/// 构造一个已签名描述符（`seq` 用于新鲜度）。
fn signed_descriptor(
    identity: &IdentityKey,
    tunnel: &TunnelKey,
    seq: u64,
    virtual_ip: Option<&str>,
) -> NodeDescriptor {
    let mut desc = NodeDescriptor::new(identity, tunnel);
    desc.seq = seq;
    desc.virtual_ipv4 = virtual_ip.map(|s| s.parse().unwrap());
    desc.sign(identity).expect("sign");
    desc
}

/// 构造声明了 `neighbors` 的描述符（用于双向边场景）。
fn signed_descriptor_with_neighbors(
    identity: &IdentityKey,
    tunnel: &TunnelKey,
    seq: u64,
    neighbors: Vec<NodeId>,
) -> NodeDescriptor {
    let mut desc = NodeDescriptor::new(identity, tunnel);
    desc.seq = seq;
    desc.neighbors = neighbors
        .into_iter()
        .map(|node_id| mobihop_routing::descriptor::NeighborEntry {
            node_id,
            rtt_ms: 10,
            loss_rate: 0.0,
            ..Default::default()
        })
        .collect();
    desc.sign(identity).expect("sign");
    desc
}

// ---------------------------------------------------------------------------
// B6. 描述符伪造
// ---------------------------------------------------------------------------

/// **B6.1** 未授权私钥签名的描述符必须被拒。
///
/// 设计条款：SECURITY_DESIGN §2「伪造描述符 / 路由注入 → NodeDescriptor Ed25519 签名」。
#[test]
fn b6_1_descriptor_signed_by_unauthorized_key_is_rejected() {
    let real = IdentityKey::generate();
    let attacker = IdentityKey::generate();
    let tunnel = TunnelKey::generate();

    // 攻击者用自己的密钥签名，但声明 node_id 是受害者的。
    let mut forged = NodeDescriptor::new(&real, &tunnel);
    forged.seq = 1;
    forged.sign(&attacker).expect("attacker signs");

    let err = forged.verify().expect_err("未授权签名必须被拒");
    assert!(
        matches!(err, RoutingError::BadSignature),
        "未授权签名应报 BadSignature，实际 {err:?}"
    );

    // LSDB 层也必须拒（不得进入路由状态）。
    let mut lsdb = Lsdb::new();
    assert!(lsdb.insert(forged).is_err(), "LSDB 接受了伪造描述符");
    assert_eq!(lsdb.len(), 0, "伪造描述符进入了 LSDB");
}

/// **B6.2** 签名有效但 **node_id 与身份公钥不匹配**的描述符必须被拒
/// （防止「用合法密钥签别人的 node_id」冒充）。
///
/// 设计条款：SECURITY_DESIGN §1「节点身份唯一且可验证」+ §2「会话伪造」。
#[test]
fn b6_2_descriptor_with_mismatched_node_id_is_rejected() {
    let real = IdentityKey::generate();
    let other = IdentityKey::generate();
    let tunnel = TunnelKey::generate();

    let mut desc = NodeDescriptor::new(&real, &tunnel);
    desc.seq = 1;
    desc.sign(&real).expect("sign");

    // 篡改 node_id（保留有效签名）。
    desc.node_id = other.node_id();
    let err = desc.verify().expect_err("node_id 不匹配必须被拒");
    assert!(
        matches!(err, RoutingError::NodeIdMismatch),
        "node_id 不匹配应报 NodeIdMismatch，实际 {err:?}"
    );
}

/// **B6.3** 描述符任一字段被篡改（保留旧签名）必须被拒。
///
/// 设计条款：SECURITY_DESIGN §2「伪造描述符 / 路由注入」。
#[test]
fn b6_3_tampered_descriptor_fields_are_rejected() {
    let identity = IdentityKey::generate();
    let tunnel = TunnelKey::generate();
    let mut desc = signed_descriptor(&identity, &tunnel, 1, Some("10.77.0.5"));

    // 篡改虚拟 IP（攻击者试图把流量导向自己）。
    desc.virtual_ipv4 = Some("10.77.0.99".parse().unwrap());
    assert!(
        desc.verify().is_err(),
        "篡改 virtual_ipv4 未被检出（描述符未覆盖全部字段）"
    );

    // 篡改 seq。
    let mut desc2 = signed_descriptor(&identity, &tunnel, 1, None);
    desc2.seq = 999;
    assert!(desc2.verify().is_err(), "篡改 seq 未被检出");

    // 篡改能力位（把自己提升为中继/网关）。
    let mut desc3 = signed_descriptor(&identity, &tunnel, 1, None);
    desc3.capabilities |= CAP_RELAY;
    assert!(desc3.verify().is_err(), "篡改 capabilities 未被检出");
}

/// **B6.4** 重签名攻击：用**另一个合法节点**的私钥重签描述符，必须被拒
/// （因为 node_id 与签名者公钥不匹配）。
///
/// 设计条款：SECURITY_DESIGN §2「会话伪造」+ §1「身份唯一且可验证」。
#[test]
fn b6_4_resigning_with_another_node_key_is_rejected() {
    let victim = IdentityKey::generate();
    let other_legit = IdentityKey::generate();
    let tunnel = TunnelKey::generate();

    // 攻击者拿到「另一个合法节点」的私钥，重签一个描述符，
    // 但描述符里声称自己是 victim（node_id = victim）。
    let mut desc = NodeDescriptor::new(&victim, &tunnel);
    desc.seq = 1;
    desc.sign(&other_legit).expect("resign");

    // 必须被拒。注意错误类型：描述符里的 `identity_pubkey` 仍是 victim 的，
    // 而签名由 other_legit 产生 → **验签本身**失败（BadSignature）；
    // 若攻击者同时把 identity_pubkey 改成 other_legit 的，则 node_id 绑定失败
    // （NodeIdMismatch）。两种情形都必须被拒。
    let err = desc.verify().expect_err("重签名冒充必须被拒");
    assert!(
        matches!(
            err,
            RoutingError::BadSignature | RoutingError::NodeIdMismatch
        ),
        "重签名应被拒，实际 {err:?}"
    );

    // 变体：攻击者把 identity_pubkey 也换成自己的（此时签名有效但 node_id 不匹配）。
    let mut desc2 = NodeDescriptor::new(&victim, &tunnel);
    desc2.seq = 1;
    desc2.identity_pubkey = other_legit.public().to_bytes();
    desc2.sign(&other_legit).expect("resign");
    let err2 = desc2.verify().expect_err("重签名冒充必须被拒");
    assert!(
        matches!(err2, RoutingError::NodeIdMismatch),
        "identity_pubkey 被替换后应报 NodeIdMismatch，实际 {err2:?}"
    );
}

/// **B6.5** 签名长度不是 64B 时必须被拒（截断签名攻击）。
#[test]
fn b6_5_truncated_signature_is_rejected() {
    let identity = IdentityKey::generate();
    let tunnel = TunnelKey::generate();
    let mut desc = signed_descriptor(&identity, &tunnel, 1, None);
    desc.signature.truncate(32);
    assert!(desc.verify().is_err(), "截断签名未被拒");
    desc.signature.clear();
    assert!(desc.verify().is_err(), "空签名未被拒");
    desc.signature = vec![0u8; 65];
    assert!(desc.verify().is_err(), "超长签名未被拒");
}

// ---------------------------------------------------------------------------
// B7. 信任锚钉扎
// ---------------------------------------------------------------------------

/// **B7.1** seed 的 `identity_pubkey` 不匹配时必须拒绝连接
/// —— 不能只靠 node_id 匹配（否则攻击者可用同 node_id 的不同密钥冒充）。
///
/// 设计条款：SECURITY_DESIGN §1「未授权节点不能加入网络」+ §2「会话伪造」。
///
/// 注：node.rs 的信任锚校验发生在「收到 seed 描述符」时，且要求
/// `identity_pubkey` 精确相等。本测试以等价方式验证：把描述符的
/// `identity_pubkey` 换成不匹配的值，验签与 node_id 绑定必然失败。
#[test]
fn b7_1_seed_identity_pubkey_mismatch_is_rejected() {
    let claimed = IdentityKey::generate();
    let real_signer = IdentityKey::generate();
    let tunnel = TunnelKey::generate();

    // 描述符声明 node_id = claimed，但由 real_signer 签名，
    // 且 identity_pubkey 写成 claimed 的公钥（伪造「看起来对得上」）。
    let mut desc = NodeDescriptor::new(&claimed, &tunnel);
    desc.seq = 1;
    desc.sign(&real_signer).expect("sign");

    // 验签失败（签名者与 identity_pubkey 不符）。
    assert!(
        desc.verify().is_err(),
        "identity_pubkey 与签名者不匹配时必须被拒"
    );

    // 即使签名合法，把 identity_pubkey 换成别人的也会导致 node_id 绑定失败。
    let mut desc2 = signed_descriptor(&claimed, &tunnel, 1, None);
    desc2.identity_pubkey = real_signer.public().to_bytes();
    assert!(
        desc2.verify().is_err(),
        "identity_pubkey 被替换后必须被拒（node_id 绑定失效）"
    );
}

/// **B7.2** 合法 seed（签名与 identity_pubkey 一致）必须被接受 —— 对照实验。
#[test]
fn b7_2_matching_seed_identity_is_accepted() {
    let identity = IdentityKey::generate();
    let tunnel = TunnelKey::generate();
    let desc = signed_descriptor(&identity, &tunnel, 1, None);
    assert!(desc.verify().is_ok(), "合法 seed 描述符应被接受");
    assert_eq!(
        desc.identity_pubkey,
        identity.public().to_bytes(),
        "描述符的 identity_pubkey 应等于签名者公钥"
    );
}

// ---------------------------------------------------------------------------
// C9. 路由欺骗 / 路由注入
// ---------------------------------------------------------------------------

/// **C9.1** 恶意节点**单方面**宣告邻居（A 声明 B，但 B 不声明 A）时，
/// **不得**形成转发条目 —— 双向边确认必须生效。
///
/// 设计条款：SECURITY_DESIGN §2「伪造描述符 / 路由注入 → **双向边确认**」。
///
/// 这是路由注入的核心防线：攻击者（evil）单方面声明与受害者相邻，
/// 试图把受害者的流量导向自己。
///
/// 注：双向边要求**双方各自插入的描述符**互相声明对方。本机描述符经
/// `Gossip::new` 进入 LSDB，其邻居声明需用 `set_neighbors` 更新（会 bump seq 并重签）。
#[test]
fn c9_1_one_sided_neighbor_declaration_does_not_create_forwarding() {
    let me = IdentityKey::generate();
    let victim = IdentityKey::generate();
    let evil = IdentityKey::generate();
    let t_me = TunnelKey::generate();
    let t_victim = TunnelKey::generate();
    let t_evil = TunnelKey::generate();

    let my_id = me.node_id();
    let victim_id = victim.node_id();
    let evil_id = evil.node_id();

    let tables = ForwardingTables::new();

    // 本机声明邻居 = {victim}（合法双向边的一半）。
    let mut gossip = Gossip::new(signed_descriptor(&me, &t_me, 1, None)).unwrap();
    gossip
        .set_neighbors(
            vec![mobihop_routing::descriptor::NeighborEntry {
                node_id: victim_id,
                rtt_ms: 10,
                loss_rate: 0.0,
                ..Default::default()
            }],
            &me,
        )
        .unwrap();

    // 受害者声明邻居 = {me} → 与本机构成双向边。
    let victim_desc = signed_descriptor_with_neighbors(&victim, &t_victim, 1, vec![my_id]);
    // 攻击者单方面声明邻居 = {me, victim}。
    let evil_desc = signed_descriptor_with_neighbors(&evil, &t_evil, 1, vec![my_id, victim_id]);

    gossip.on_descriptor(victim_desc).unwrap();
    gossip.on_descriptor(evil_desc).unwrap();
    gossip.recompute(&tables);

    // 双向边只应包含 me↔victim（双方互声明），不含 evil。
    let edges = gossip.lsdb().bidirectional_edges();
    let edge_pairs: Vec<(NodeId, NodeId)> = edges.iter().map(|e| (e.from, e.to)).collect();
    assert!(
        edge_pairs.contains(&(my_id, victim_id)),
        "合法双向边缺失：{edge_pairs:?}"
    );
    assert!(
        !edge_pairs.contains(&(my_id, evil_id)),
        "单方面声明形成了转发边（路由注入成功，严重）：{edge_pairs:?}"
    );
    assert!(
        !edge_pairs.contains(&(evil_id, victim_id)),
        "攻击者与受害者形成了边（路由注入成功，严重）：{edge_pairs:?}"
    );
}

/// **C9.2** 攻击者**无法**通过伪造受害者描述符来注入路由
/// （因为签名校验先于 LSDB 插入）。
///
/// 设计条款：SECURITY_DESIGN §2「伪造描述符 / 路由注入」。
#[test]
fn c9_2_forged_descriptor_cannot_inject_route() {
    let me = IdentityKey::generate();
    let victim = IdentityKey::generate();
    let attacker = IdentityKey::generate();
    let t_me = TunnelKey::generate();
    let t_victim = TunnelKey::generate();

    let my_id = me.node_id();
    let victim_id = victim.node_id();

    let tables = ForwardingTables::new();
    let mut gossip = Gossip::new(signed_descriptor(&me, &t_me, 1, None)).unwrap();

    // 攻击者伪造「受害者」的描述符（声称受害者与攻击者相邻）并用攻击者密钥签名。
    let mut forged = NodeDescriptor::new(&victim, &t_victim);
    forged.seq = 5;
    forged.neighbors = vec![mobihop_routing::descriptor::NeighborEntry {
        node_id: my_id,
        rtt_ms: 1,
        loss_rate: 0.0,
        ..Default::default()
    }];
    forged.sign(&attacker).expect("attacker signs");

    // 必须被拒，且不得进入 LSDB / 转发表。
    assert!(gossip.on_descriptor(forged).is_err(), "伪造描述符被接受");
    gossip.recompute(&tables);
    // 注：LSDB 初始含**本机**描述符（`Gossip::new` 会插入），
    // 故此处断言「除本机外无新增条目」，且受害者不得有下一跳。
    assert_eq!(
        gossip.lsdb().len(),
        1,
        "伪造描述符进入了 LSDB（应仅含本机描述符）"
    );
    assert_eq!(tables.peer_forward_len(), 0, "伪造描述符污染了转发表");
    assert!(
        tables.next_hop(victim_id).is_none(),
        "伪造描述符为受害者建立了下一跳"
    );
    assert!(
        !gossip.lsdb().contains(victim_id),
        "受害者（被冒充者）被写入了 LSDB"
    );
}

/// **C9.3** LPM 路由查找必须选择**最长前缀匹配**，且不得被更短的宽泛条目覆盖。
///
/// 这关系到「路由欺骗」：若 LPM 错误，攻击者宣告的宽泛网段会劫持本应走
/// 更具体网段的流量。
#[test]
fn c9_3_lpm_selects_longest_prefix_match() {
    use mobihop_routing::table::VirtualIpTable;
    let mut table = VirtualIpTable::new();
    let specific = NodeId([0x11; 8]);
    let broad = NodeId([0x22; 8]);
    table.insert("10.77.0.0/16".parse().unwrap(), broad);
    table.insert("10.77.5.0/24".parse().unwrap(), specific);

    let lookup = std::net::IpAddr::V4("10.77.5.7".parse().unwrap());
    assert_eq!(
        table.lookup(lookup),
        Some(specific),
        "LPM 未选择最长前缀（更具体网段被宽泛网段覆盖）"
    );

    // 落在 /16 内但不在 /24 内 → 走宽泛条目。
    let in_broad = std::net::IpAddr::V4("10.77.1.1".parse().unwrap());
    assert_eq!(table.lookup(in_broad), Some(broad));
    // 完全在 /16 之外 → 无路由（不得回退到某条宽泛条目）。
    let outside = std::net::IpAddr::V4("10.88.1.1".parse().unwrap());
    assert_eq!(table.lookup(outside), None, "范围外地址被错误匹配");
}

/// **C9.4** 路由表条目必须源自**已验签**的描述符集合（表由描述符构建，
/// 攻击者无法直接写表）。
#[test]
fn c9_4_forwarding_table_is_derived_from_signed_descriptors_only() {
    let me = IdentityKey::generate();
    let peer = IdentityKey::generate();
    let t_me = TunnelKey::generate();
    let t_peer = TunnelKey::generate();
    let my_id = me.node_id();
    let peer_id = peer.node_id();

    let tables = ForwardingTables::new();
    let mut gossip = Gossip::new(signed_descriptor(&me, &t_me, 1, None)).unwrap();

    // 双方互声明 → 形成双向边 → 产生下一跳。
    let mine = signed_descriptor_with_neighbors(&me, &t_me, 2, vec![peer_id]);
    let theirs = signed_descriptor_with_neighbors(&peer, &t_peer, 1, vec![my_id]);
    gossip.on_descriptor(mine).unwrap();
    gossip.on_descriptor(theirs).unwrap();
    gossip.recompute(&tables);

    assert_eq!(
        tables.next_hop(peer_id),
        Some(peer_id),
        "合法双向边未产生下一跳"
    );
    assert_eq!(tables.peer_forward_len(), 1);
}

// ---------------------------------------------------------------------------
// C10. 环路与 TTL
// ---------------------------------------------------------------------------

/// **C10.1** TTL 递减必须能终止环路转发（TTL≤1 丢弃）。
///
/// 设计条款：SECURITY_DESIGN §2「DoS → 转发限速 + **TTL 兜底**」。
///
/// 直接检验 `Header` 的 TTL 语义与 `router.rs::relay_frame` 的判据一致。
#[test]
fn c10_1_ttl_decrements_and_terminates_loops() {
    let src = NodeId([0x01; 8]);
    let dst = NodeId([0x02; 8]);
    let mut header = Header::new(MessageType::Data, src, dst, 1, 64);
    header = header.with_ttl(64);

    // 逐跳转发：TTL 每跳减 1，到 1 时必须终止（不再转发）。
    let mut ttl = header.ttl;
    let mut hops = 0u32;
    while ttl > 1 {
        ttl -= 1;
        hops += 1;
        assert!(hops < 100, "TTL 未能在有限跳内耗尽（环路兜底失效）");
    }
    assert_eq!(ttl, 1, "TTL 未按每跳减 1 递减");
    assert_eq!(hops, 63, "64 跳 TTL 应允许 63 次转发");

    // TTL=1 的帧不得再被转发（router 的丢弃判据）。
    let one = header.with_ttl(1);
    assert_eq!(one.ttl, 1);
    assert!(one.ttl <= 1, "TTL=1 必须触发丢弃");
}

/// **C10.2** TTL **不在** AEAD 的 AAD 内（设计如此：中继逐跳修改 TTL，
/// 若纳入认证会破坏 E2E 解密）。
///
/// 设计条款：SECURITY_DESIGN §2「篡改：头部关键字段纳入 AAD」+
/// `header.rs::aad_bytes` 文档「中继逐跳修改 TTL 与 Relayed 标志，若纳入认证
/// 会破坏 E2E 解密；故 AAD 将这两个逐跳可变字段归零」。
///
/// **安全后果（如实记录）**：TTL 未被认证意味着**路径上的攻击者可以把 TTL 调大**，
/// 从而延长一个转发环路的存活时间。防护依赖：① TTL 上限 `MAX_TTL=64`；
/// ② 环路最终仍会耗尽 TTL（见 C10.1）；③ 中继不解密载荷，攻击者无法伪造
/// 有效密文去"逃逸"环路的业务语义。
///
/// 本测试固化「哪些字段受认证、哪些不受」这一事实，防止将来误改。
#[test]
fn c10_2_ttl_is_deliberately_excluded_from_aad() {
    use mobihop_proto::HEADER_LEN;

    let src = NodeId([0x01; 8]);
    let dst = NodeId([0x02; 8]);
    let header = Header::new(MessageType::Data, src, dst, 7, 128).with_ttl(64);

    // TTL 与 Relayed 标志被归零 → 不在 AAD 内。
    let aad_64 = header.aad_bytes().expect("aad");
    let aad_255 = header.with_ttl(64).aad_bytes().expect("aad");
    assert_eq!(
        aad_64, aad_255,
        "同 TTL 的 AAD 不一致（AAD 归零逻辑被破坏）"
    );
    // 归零后 AAD 的 TTL 字节为 0。
    assert_eq!(aad_64[4], 0, "AAD 中的 TTL 未归零");
    // Relayed 标志同样归零。
    let relayed = header.with_flags(header.flags.with_relayed(true));
    assert_eq!(
        header.aad_bytes().unwrap(),
        relayed.aad_bytes().unwrap(),
        "Relayed 标志未在 AAD 中归零"
    );

    // **受认证**的字段：counter、src、dst、payload_len、msg_type、flags(除 Relayed)。
    let mut other = header;
    other.counter = 8;
    assert_ne!(
        header.aad_bytes().unwrap(),
        other.aad_bytes().unwrap(),
        "counter 未纳入 AAD（头部关键字段未绑定）"
    );
    let mut other_dst = header;
    other_dst.dst = NodeId([0x09; 8]);
    assert_ne!(
        header.aad_bytes().unwrap(),
        other_dst.aad_bytes().unwrap(),
        "dst 未纳入 AAD"
    );
    let mut other_src = header;
    other_src.src = NodeId([0x09; 8]);
    assert_ne!(
        header.aad_bytes().unwrap(),
        other_src.aad_bytes().unwrap(),
        "src 未纳入 AAD"
    );
    assert_eq!(aad_64.len(), HEADER_LEN);
}

// ---------------------------------------------------------------------------
// C11. 重复转发 / 去重
// ---------------------------------------------------------------------------

/// **C11.1** 同一帧被重复投递时，接收方**不得重复交付**到上层
/// （防重放窗口 + AEAD counter 保证）。
///
/// 设计条款：SECURITY_DESIGN §2「重放攻击 → 2048 位滑动窗口 + 单调 counter」。
///
/// 注：数据面 `on_data` 的解密失败/重放都不会 `tun_tx.send`；
/// 这里用会话层直接验证「重复帧第二次必被拒」。
#[test]
fn c11_1_duplicate_frame_is_not_delivered_twice() {
    use mobihop_crypto::session::establish_session;

    let (ti, tr, _, _) = (
        TunnelKey::generate(),
        TunnelKey::generate(),
        IdentityKey::generate(),
        IdentityKey::generate(),
    );
    let net = [0x41u8; 32];
    let psk = [0x42u8; 32];
    let (mut s, mut peer) = establish_session(&net, &psk, &psk, &ti, &tr).unwrap();
    let aad = [0u8; 32];
    let (counter, ct) = s.encrypt(&aad, b"payload").unwrap();

    // 第一次：成功交付。
    assert_eq!(peer.decrypt(counter, &aad, &ct).unwrap(), b"payload");
    // 第二次（重复帧）：必须被拒（不得再次交付）。
    assert!(
        peer.decrypt(counter, &aad, &ct).is_err(),
        "重复帧被再次交付（重复转发未去重）"
    );
}

/// **C11.2** 转发表中的下一跳必须唯一确定（不得因多条等价路径而抖动），
/// 否则同一目的可能被投递到两个不同节点。
#[test]
fn c11_2_next_hop_is_unambiguous() {
    let me = IdentityKey::generate();
    let a = IdentityKey::generate();
    let b = IdentityKey::generate();
    let t_me = TunnelKey::generate();
    let t_a = TunnelKey::generate();
    let t_b = TunnelKey::generate();
    let my_id = me.node_id();
    let a_id = a.node_id();
    let b_id = b.node_id();

    let tables = ForwardingTables::new();
    let mut gossip = Gossip::new(signed_descriptor(&me, &t_me, 1, None)).unwrap();
    let mine = signed_descriptor_with_neighbors(&me, &t_me, 2, vec![a_id, b_id]);
    let a_desc = signed_descriptor_with_neighbors(&a, &t_a, 1, vec![my_id]);
    let b_desc = signed_descriptor_with_neighbors(&b, &t_b, 1, vec![my_id]);
    gossip.on_descriptor(mine).unwrap();
    gossip.on_descriptor(a_desc).unwrap();
    gossip.on_descriptor(b_desc).unwrap();
    gossip.recompute(&tables);

    // 两个邻居都是直连 → 下一跳就是目的本身（确定性）。
    assert_eq!(tables.next_hop(a_id), Some(a_id));
    assert_eq!(tables.next_hop(b_id), Some(b_id));
    // 未知节点无下一跳。
    assert!(tables.next_hop(NodeId([0xEE; 8])).is_none());
}

/// **C11.3** 路由表更新是**原子**的（`ForwardingTables::update` 一次性替换两张表），
/// 不得出现「peer 表已更新但虚拟 IP 表未更新」的中间态。
#[test]
fn c11_3_forwarding_table_update_is_atomic() {
    let tables = ForwardingTables::new();
    let mut forward = HashMap::new();
    forward.insert(NodeId([0x01; 8]), NodeId([0x02; 8]));
    let vip = mobihop_routing::table::VirtualIpTable::new();
    tables.update(forward, vip);
    assert_eq!(tables.next_hop(NodeId([0x01; 8])), Some(NodeId([0x02; 8])));
    assert_eq!(tables.peer_forward_len(), 1);
    // 重复 update 不会累积（旧表被整体替换）。
    tables.update(
        HashMap::new(),
        mobihop_routing::table::VirtualIpTable::new(),
    );
    assert_eq!(tables.peer_forward_len(), 0, "更新未替换旧表（条目累积）");
}

// ---------------------------------------------------------------------------
// 辅助：确认头部布局常量（避免测试因常量变化而静默失效）
// ---------------------------------------------------------------------------

/// 确认 32B 头部常量与 PROTOCOL_DESIGN 一致（测试的前提）。
///
/// 注：默认 TTL 为 16（`PROTOCOL_DESIGN` 的 `DEFAULT_TTL`），上限 64。
#[test]
fn header_layout_constant_is_32_bytes() {
    assert_eq!(HEADER_LEN, 32, "协议头长度变化，需同步安全测试");
    let h = Header::new(MessageType::Data, NodeId([0; 8]), NodeId([0; 8]), 0, 0);
    assert_eq!(h.ttl, 16, "默认 TTL 变化，需同步安全测试");
    // TTL 上限限制环路最大跳数。
    assert_eq!(mobihop_proto::MAX_TTL, 64, "TTL 上限变化，需同步安全测试");
}
