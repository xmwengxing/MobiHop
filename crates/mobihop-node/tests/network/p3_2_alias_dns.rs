//! P3.2：DNS 命名 / 记录生成（含别名冲突决胜）与 `node_alias` 配置校验测试。

use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_node::config::Config;
use mobihop_node::dns::{dns_name, dns_records_from_descriptors};
use mobihop_proto::NodeId;
use mobihop_routing::descriptor::{validate_alias, NodeDescriptor};

fn desc(alias: Option<&str>, v4: &str) -> NodeDescriptor {
    let identity = IdentityKey::generate();
    let tunnel = TunnelKey::generate();
    let mut d = NodeDescriptor::new(&identity, &tunnel);
    d.alias = alias.map(String::from);
    d.virtual_ipv4 = Some(v4.parse().unwrap());
    d
}

// ---------------------------------------------------------------------------
// 1. DNS 名字生成（有 / 无别名两条路径）
// ---------------------------------------------------------------------------

#[test]
fn dns_name_uses_alias_when_present() {
    let id = NodeId([0xAB; 8]);
    assert_eq!(
        dns_name(Some("home-box"), id, "test-net"),
        "home-box.mesh.test-net"
    );
    // 空别名等同未设（回退）。
    assert_eq!(
        dns_name(Some(""), id, "test-net"),
        dns_name(None, id, "test-net")
    );
}

#[test]
fn dns_name_falls_back_to_short_node_id() {
    let id = NodeId([0xAB; 8]);
    let expected = format!("{}.mesh.test-net", &id.to_string()[..8]);
    assert_eq!(dns_name(None, id, "test-net"), expected);
}

#[test]
fn dns_records_covers_alias_and_fallback_paths() {
    let with_alias = desc(Some("node-a"), "10.77.0.1");
    let no_alias = desc(None, "10.77.0.2");
    let records = dns_records_from_descriptors(&[with_alias.clone(), no_alias.clone()], "test-net");
    assert_eq!(records.len(), 2);

    let a = records
        .iter()
        .find(|r| r.name == "node-a.mesh.test-net")
        .expect("应有别名记录");
    assert_eq!(a.ipv4, with_alias.virtual_ipv4);

    let short = &no_alias.node_id.to_string()[..8];
    let b = records
        .iter()
        .find(|r| r.name == format!("{short}.mesh.test-net"))
        .expect("应有 node_id 前 8 位回退记录");
    assert_eq!(b.ipv4, no_alias.virtual_ipv4);
}

#[test]
fn descriptors_without_virtual_ip_are_skipped() {
    let mut bare = desc(Some("node-a"), "10.77.0.1");
    bare.virtual_ipv4 = None;
    bare.virtual_ipv6 = None;
    assert!(dns_records_from_descriptors(&[bare], "test-net").is_empty());
}

#[test]
fn dns_records_are_mesh_scoped_and_resolvable() {
    let h = mobihop_node::dns::DnsHandle::new(mobihop_node::dns::DnsConfig {
        listen: "127.0.0.1:15353".parse().unwrap(),
        network_name: "test-net".into(),
        configure_system_dns: false,
        upstream: None,
    });
    let d = desc(Some("node-a"), "10.77.0.1");
    let records = dns_records_from_descriptors(&[d], "test-net");
    h.sync(records);
    // 生成的名字必须能被既有的「仅 mesh 后缀」查询路径命中。
    assert!(h.lookup("node-a.mesh.test-net").is_some());
    assert!(h.lookup("node-a.test-net").is_none());
}

// ---------------------------------------------------------------------------
// 2. 同别名冲突：node_id 字典序小者保留，且与到达顺序无关
// ---------------------------------------------------------------------------

#[test]
fn same_alias_conflict_keeps_lexicographically_smallest_node_id() {
    let a = desc(Some("dup"), "10.77.0.1");
    let b = desc(Some("dup"), "10.77.0.2");
    let winner = if a.node_id.to_string() <= b.node_id.to_string() {
        &a
    } else {
        &b
    };

    let forward = dns_records_from_descriptors(&[a.clone(), b.clone()], "test-net");
    assert_eq!(forward.len(), 1, "同一名字只能保留一条记录");
    assert_eq!(forward[0].name, "dup.mesh.test-net");
    assert_eq!(forward[0].ipv4, winner.virtual_ipv4);

    // 反转到达顺序结果不变（与 Gossip 到达顺序无关）。
    let reverse = dns_records_from_descriptors(&[b, a], "test-net");
    assert_eq!(forward, reverse, "决胜必须与到达顺序无关");
}

// ---------------------------------------------------------------------------
// 3. Config.node_alias 校验 / serde 兼容
// ---------------------------------------------------------------------------

const BASE: &str = r#"
network_name = "test-net"
psk = "test-psk"
listen = "127.0.0.1:51820"
virtual_ipv4 = "10.77.0.1/24"
"#;

fn config_with(extra: &str) -> Config {
    let text = format!("{BASE}\n{extra}\n");
    toml::from_str(&text).expect("TOML 应可解析")
}

#[test]
fn config_without_node_alias_defaults_to_none() {
    let cfg = config_with("");
    assert!(cfg.node_alias.is_none());
    // effective_alias 可能由主机名派生，但必须合法（若非 None）。
    if let Some(a) = cfg.effective_alias() {
        assert!(validate_alias(&a).is_ok(), "派生别名必须合法：{a:?}");
    }
}

#[test]
fn config_accepts_valid_alias() {
    let cfg = config_with("node_alias = \"node-a\"");
    assert_eq!(cfg.effective_alias().as_deref(), Some("node-a"));
    assert!(cfg.validate().is_ok());
}

#[test]
fn config_rejects_illegal_aliases() {
    let bad = [
        "Node-A".to_string(), // 大写
        "node_a".to_string(), // 下划线
        "node.a".to_string(), // 点
        "-node".to_string(),  // 首 -
        "node-".to_string(),  // 尾 -
        "x".repeat(65),       // 超长
    ];
    for alias in bad {
        let cfg = config_with(&format!("node_alias = \"{alias}\""));
        assert!(
            cfg.validate().is_err(),
            "非法 node_alias 应被 validate 拒绝：{alias:?}"
        );
    }
}

#[test]
fn config_alias_is_passed_to_descriptor_constructor_per_instance() {
    let cfg = config_with("node_alias = \"published-box\"");
    cfg.validate().unwrap();
    let identity = IdentityKey::generate();
    let tunnel = TunnelKey::generate();
    let d = NodeDescriptor::new_with_alias(&identity, &tunnel, cfg.effective_alias());
    assert_eq!(
        d.alias.as_deref(),
        Some("published-box"),
        "每个实例必须把自己的 effective_alias 传给描述符"
    );

    // 校验不再写进程级槽：随后构造的另一个描述符不会继承该值。
    let other = NodeDescriptor::new(&identity, &tunnel);
    assert!(other.alias.is_none());
}
