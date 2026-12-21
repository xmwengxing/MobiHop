//! 身份/隧道密钥测试：签名验签、NodeId 派生、密钥分离、私钥 Debug 脱敏。

use mobihop_crypto::identity::{
    IdentityKey, IdentityPublicKey, Signature, TunnelKey, TunnelPublicKey,
};

#[test]
fn sign_verify_roundtrip() {
    let key = IdentityKey::generate();
    let msg = b"mobihop node descriptor";
    let sig = key.sign(msg);
    key.public().verify(msg, &sig).unwrap();
}

#[test]
fn bad_signature_rejected() {
    let key = IdentityKey::generate();
    let msg = b"payload";
    let mut sig = key.sign(msg);
    sig.0[0] ^= 0x01;
    assert!(key.public().verify(msg, &sig).is_err());
}

#[test]
fn wrong_message_rejected() {
    let key = IdentityKey::generate();
    let sig = key.sign(b"original");
    assert!(key.public().verify(b"tampered", &sig).is_err());
}

#[test]
fn wrong_key_rejected() {
    let signer = IdentityKey::generate();
    let other = IdentityKey::generate();
    let msg = b"payload";
    let sig = signer.sign(msg);
    assert!(other.public().verify(msg, &sig).is_err());
}

#[test]
fn node_id_derivation() {
    let key = IdentityKey::generate();
    let pubkey = key.public().to_bytes();
    let hash = blake3::hash(&pubkey);
    let expected = &hash.as_bytes()[..8];
    assert_eq!(key.node_id().as_bytes(), expected);
    assert_eq!(key.public().node_id(), key.node_id());
}

#[test]
fn node_id_differs_for_different_keys() {
    let a = IdentityKey::generate();
    let b = IdentityKey::generate();
    assert_ne!(a.node_id(), b.node_id());
}

#[test]
fn identity_secret_roundtrip() {
    let key = IdentityKey::generate();
    let secret = key.to_bytes();
    let restored = IdentityKey::from_bytes(&secret);
    assert_eq!(restored.public(), key.public());
    assert_eq!(restored.node_id(), key.node_id());
}

#[test]
fn identity_pubkey_roundtrip() {
    let key = IdentityKey::generate();
    let bytes = key.public().to_bytes();
    let restored = IdentityPublicKey::from_bytes(&bytes).unwrap();
    assert_eq!(restored, key.public());
}

#[test]
fn tunnel_secret_roundtrip() {
    let key = TunnelKey::generate();
    let secret = key.to_bytes();
    let restored = TunnelKey::from_bytes(secret);
    assert_eq!(restored.public(), key.public());
}

#[test]
fn tunnel_pubkey_roundtrip() {
    let key = TunnelKey::generate();
    let bytes = key.public().to_bytes();
    let restored = TunnelPublicKey::from_bytes(bytes);
    assert_eq!(restored, key.public());
}

#[test]
fn identity_and_tunnel_keys_are_distinct() {
    let identity = IdentityKey::generate();
    let tunnel = TunnelKey::generate();
    // 两类密钥独立生成，公钥不应相同（密钥分离原则）。
    assert_ne!(identity.public().to_bytes(), tunnel.public().to_bytes());
}

#[test]
fn signature_debug_does_not_leak_raw() {
    let key = IdentityKey::generate();
    let sig = key.sign(b"x");
    let dbg = format!("{:?}", sig);
    // Debug 输出摘要而非原始 64 字节十六进制。
    assert!(!dbg.contains(&hex_lower(&sig.0)));
}

#[test]
fn private_key_debug_redacted() {
    let identity = IdentityKey::generate();
    let secret_hex = hex_lower(&identity.to_bytes());
    let dbg = format!("{:?}", identity);
    assert!(!dbg.contains(&secret_hex), "身份私钥不得出现在 Debug 输出");

    let tunnel = TunnelKey::generate();
    let secret_hex = hex_lower(&tunnel.to_bytes());
    let dbg = format!("{:?}", tunnel);
    assert!(!dbg.contains(&secret_hex), "隧道私钥不得出现在 Debug 输出");
}

#[test]
fn signature_bytes_roundtrip() {
    let key = IdentityKey::generate();
    let sig = key.sign(b"m");
    let restored = Signature::from_bytes(sig.to_bytes());
    assert_eq!(restored, sig);
    key.public().verify(b"m", &restored).unwrap();
}

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
