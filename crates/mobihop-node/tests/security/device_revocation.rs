//! ADR-0022 端到端：按设备吊销在真实 `Router` 上的强制执行。
//!
//! 覆盖审查 P0-1 的验收项：
//! ① 单台吊销后该设备无法再建链 / 收帧；② 其余节点不受影响（不需全网轮换）；
//! ③ 被吊销设备持同一邀请链接重新入网被拒（签发者不再签发凭据）；
//! ④ 旧节点 / 混合版本不会被新字段打断（凭据走独立消息类型）。

use std::sync::Arc;

use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_crypto::kdf;
use mobihop_node::device_admission::DeviceAdmission;
use mobihop_proto::{DeviceCredential, NodeId, RevocationList};
use mobihop_routing::Router;

const NET: &str = "revocation-e2e";

fn tmp_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "mh-revocation-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn router_for(identity: IdentityKey) -> Router {
    Router::new(identity, TunnelKey::generate()).unwrap().0
}

/// 验收 ① + ②：吊销单台后它无法建链，其余节点不受影响。
#[tokio::test]
async fn revoked_device_cannot_build_links_and_others_are_unaffected() {
    let dir = tmp_dir("enforce");
    let admission = Arc::new(DeviceAdmission::new_self_issued(&dir, kdf::network_id(NET)).unwrap());

    let victim = IdentityKey::generate();
    let bystander = IdentityKey::generate();
    let router = router_for(IdentityKey::generate());

    // 吊销前：两台都能建链（证明不是「本来就连不上」）。
    admission.enforce_on(&router).await;
    assert!(!router.is_peer_blocked(victim.node_id()));

    admission.revoke(victim.node_id()).unwrap();
    admission.enforce_on(&router).await;

    assert!(
        router.is_peer_blocked(victim.node_id()),
        "被吊销设备必须被 Router 拒绝"
    );
    assert!(
        !router.is_peer_blocked(bystander.node_id()),
        "其余节点不受影响（不需要全网轮换 PSK）"
    );
}

/// 验收 ③：被吊销设备持同一邀请链接重新入网被拒 —— 签发者不再为它签发凭据。
#[tokio::test]
async fn revoked_device_cannot_rejoin_with_the_same_invite() {
    let dir = tmp_dir("rejoin");
    let admission = DeviceAdmission::new_self_issued(&dir, kdf::network_id(NET)).unwrap();
    let device = IdentityKey::generate();

    // 首次入网：拿到凭据。
    let cred = admission.issue(&device.public(), 0).unwrap();
    admission.accept(&cred, device.node_id()).unwrap();

    // 吊销后再拿凭据 ⇒ 必须被拒（同一邀请链接 = 同一个签发者）。
    admission.revoke(device.node_id()).unwrap();
    assert!(
        admission.issue(&device.public(), 0).is_err(),
        "被吊销设备持同一邀请链接重新入网必须被拒"
    );
}

/// 验收：凭据不能被移植到别的设备 / 别的网络 / 别的签发者。
#[tokio::test]
async fn credential_cannot_be_transplanted() {
    let issuer_dir = tmp_dir("transplant-issuer");
    let peer_dir = tmp_dir("transplant-peer");
    let issuer = DeviceAdmission::new_self_issued(&issuer_dir, kdf::network_id(NET)).unwrap();
    let peer =
        DeviceAdmission::new_trusting(&peer_dir, kdf::network_id(NET), issuer.trusted_issuer())
            .unwrap();

    let device = IdentityKey::generate();
    let other = IdentityKey::generate();
    let cred: DeviceCredential = issuer.issue(&device.public(), 0).unwrap();

    // 正常路径可用。
    peer.accept(&cred, device.node_id()).unwrap();
    // 拿去冒充另一台设备 ⇒ 拒绝。
    assert!(peer.accept(&cred, other.node_id()).is_err());
    // 篡改 node_id 后重签也救不回来（node_id 绑定在验签里）。
    let mut forged = cred.clone();
    forged.node_id = other.node_id();
    assert!(peer.accept(&forged, other.node_id()).is_err());
}

/// 验收：吊销列表防回滚 + 跨签发者伪造被拒 + 采纳后强制执行。
#[tokio::test]
async fn revocation_list_is_monotonic_and_issuer_bound() {
    let issuer_dir = tmp_dir("mono-issuer");
    let peer_dir = tmp_dir("mono-peer");
    let issuer = DeviceAdmission::new_self_issued(&issuer_dir, kdf::network_id(NET)).unwrap();
    let peer = Arc::new(
        DeviceAdmission::new_trusting(&peer_dir, kdf::network_id(NET), issuer.trusted_issuer())
            .unwrap(),
    );

    let a = IdentityKey::generate();
    let b = IdentityKey::generate();
    let v1: RevocationList = issuer.revoke(a.node_id()).unwrap();
    let v2: RevocationList = issuer.revoke(b.node_id()).unwrap();
    assert!(v2.version > v1.version, "版本必须单调递增");

    assert!(peer.adopt(&v2).unwrap(), "更高版本必须采纳");
    assert!(peer.is_revoked(a.node_id()) && peer.is_revoked(b.node_id()));

    // 旧列表不得回滚（否则重启/重放即可解除吊销）。
    assert!(!peer.adopt(&v1).unwrap());
    assert!(peer.is_revoked(b.node_id()));

    // 别的签发者签的列表不得采纳。
    let rogue_dir = tmp_dir("mono-rogue");
    let rogue = DeviceAdmission::new_self_issued(&rogue_dir, kdf::network_id(NET)).unwrap();
    let forged = rogue.revoke(a.node_id()).unwrap();
    assert!(peer.adopt(&forged).is_err());
}

/// 验收 ④：旧链接（无签发者公钥）仍可入网 —— 退化为纯 PSK，不因新字段断裂。
#[test]
fn legacy_invite_without_issuer_still_decodes() {
    // 手工构造一个不含 `issuer` 键的旧载荷（与加字段前逐字节同构）。
    let legacy = r#"{"v":1,"network_name":"legacy-net","psk":"legacy-psk",
        "relays":[],"seeds":[{"addr":"127.0.0.1:51820","node_id":"0000000000000001"}]}"#;
    let encoded = legacy.replace(['\n', ' '], "");
    let uri = format!("mobihop://join/v1/{}", base64url(encoded.as_bytes()));
    let link = mobihop_node::decode_join_uri(&uri).expect("旧链接必须仍可解码");
    assert!(
        link.issuer_pubkey.is_none(),
        "旧链接没有签发者公钥 ⇒ 按纯 PSK 处理"
    );
}

fn base64url(input: &[u8]) -> String {
    const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in input.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(B64[(n >> 18) as usize & 63] as char);
        out.push(B64[(n >> 12) as usize & 63] as char);
        if chunk.len() > 1 {
            out.push(B64[(n >> 6) as usize & 63] as char);
        }
        if chunk.len() > 2 {
            out.push(B64[n as usize & 63] as char);
        }
    }
    out
}

/// 吊销在 Router 上的强制执行是幂等的（重复 enforce 不产生副作用）。
#[tokio::test]
async fn enforce_is_idempotent() {
    let dir = tmp_dir("idempotent");
    let admission = DeviceAdmission::new_self_issued(&dir, kdf::network_id(NET)).unwrap();
    let router = router_for(IdentityKey::generate());
    let device: NodeId = IdentityKey::generate().node_id();
    admission.revoke(device).unwrap();
    admission.enforce_on(&router).await;
    admission.enforce_on(&router).await;
    assert!(router.is_peer_blocked(device));
    assert_eq!(router.blocked_peers(), vec![device]);
}
