//! Noise 会话测试：握手回环、错误 PSK/network_id/远端密钥拒绝、篡改/错误 AAD 拒绝、
//! 会话内重放拒绝、rekey nonce 不复用。

use std::collections::HashSet;

use mobihop_crypto::aead::make_nonce;
use mobihop_crypto::identity::TunnelKey;
use mobihop_crypto::session::{establish_session, HandshakeInitiator, HandshakeResponder};

const PSK: [u8; 32] = *b"0123456789abcdef0123456789abcdef";
const NET: &[u8] = b"mobihop-test-network";

fn tunnels() -> (TunnelKey, TunnelKey) {
    (TunnelKey::generate(), TunnelKey::generate())
}

#[test]
fn session_roundtrip_bidirectional() {
    let (it, rt) = tunnels();
    let (mut a, mut b) = establish_session(NET, &PSK, &PSK, &it, &rt).unwrap();
    assert_eq!(a.epoch_id(), b.epoch_id(), "双方须共享同一 epoch_id");
    let aad = [0xABu8; 32];

    let (c, ct) = a.encrypt(&aad, b"hello from initiator").unwrap();
    assert_eq!(c, 0);
    assert_eq!(b.decrypt(c, &aad, &ct).unwrap(), b"hello from initiator");

    let (c2, ct2) = b.encrypt(&aad, b"hello from responder").unwrap();
    assert_eq!(c2, 0);
    assert_eq!(a.decrypt(c2, &aad, &ct2).unwrap(), b"hello from responder");
}

#[test]
fn handshake_wrong_psk_fails() {
    let (it, rt) = tunnels();
    let wrong = [0xFFu8; 32];
    assert!(establish_session(NET, &PSK, &wrong, &it, &rt).is_err());
    assert!(establish_session(NET, &wrong, &PSK, &it, &rt).is_err());
}

#[test]
fn handshake_wrong_network_id_fails() {
    let (it, rt) = tunnels();
    let mut ini = HandshakeInitiator::new(b"net-A", &PSK, &it, &rt.public()).unwrap();
    let resp = HandshakeResponder::new(b"net-B", &PSK, &rt).unwrap();
    let msg1 = ini.message1().unwrap();
    assert!(
        resp.respond(&msg1).is_err(),
        "prologue(network_id) 不一致须握手失败"
    );
}

#[test]
fn handshake_wrong_remote_key_fails() {
    let (it, rt) = tunnels();
    let stranger = TunnelKey::generate();
    let mut ini = HandshakeInitiator::new(NET, &PSK, &it, &stranger.public()).unwrap();
    let resp = HandshakeResponder::new(NET, &PSK, &rt).unwrap();
    let msg1 = ini.message1().unwrap();
    assert!(
        resp.respond(&msg1).is_err(),
        "IK 远端静态公钥错误须握手失败"
    );
}

#[test]
fn session_tamper_fails() {
    let (it, rt) = tunnels();
    let (mut a, mut b) = establish_session(NET, &PSK, &PSK, &it, &rt).unwrap();
    let aad = [0u8; 32];
    let (c, mut ct) = a.encrypt(&aad, b"secret").unwrap();
    let last = ct.len() - 1;
    ct[last] ^= 0x01;
    assert!(b.decrypt(c, &aad, &ct).is_err());
}

#[test]
fn session_wrong_aad_fails() {
    let (it, rt) = tunnels();
    let (mut a, mut b) = establish_session(NET, &PSK, &PSK, &it, &rt).unwrap();
    let aad = [0x11u8; 32];
    let (c, ct) = a.encrypt(&aad, b"secret").unwrap();
    let mut bad = aad;
    bad[0] ^= 0x01;
    assert!(b.decrypt(c, &bad, &ct).is_err(), "AAD（报文头）篡改须拒绝");
}

#[test]
fn session_replay_rejected() {
    let (it, rt) = tunnels();
    let (mut a, mut b) = establish_session(NET, &PSK, &PSK, &it, &rt).unwrap();
    let aad = [0u8; 32];
    let (c, ct) = a.encrypt(&aad, b"pkt").unwrap();
    assert!(b.decrypt(c, &aad, &ct).is_ok());
    assert!(b.decrypt(c, &aad, &ct).is_err(), "同一密文重放须拒绝");
}

#[test]
fn session_out_of_order_within_window() {
    let (it, rt) = tunnels();
    let (mut a, mut b) = establish_session(NET, &PSK, &PSK, &it, &rt).unwrap();
    let aad = [0u8; 32];
    let mut frames = Vec::new();
    for i in 0..50u64 {
        let (c, ct) = a.encrypt(&aad, format!("packet {i}").as_bytes()).unwrap();
        frames.push((c, ct));
    }
    // 乱序投递（窗口内）全部接受。
    for (c, ct) in frames.iter().rev() {
        assert!(b.decrypt(*c, &aad, ct).is_ok());
    }
    // 重复投递拒绝。
    let (c, ct) = &frames[10];
    assert!(b.decrypt(*c, &aad, ct).is_err());
}

#[test]
fn rekey_nonce_never_reuses() {
    let (it, rt) = tunnels();
    let aad = [0u8; 32];
    let mut nonces: HashSet<[u8; 12]> = HashSet::new();
    let mut epochs: HashSet<u32> = HashSet::new();
    // 模拟多次 rekey：每次重跑握手 → 新 data_key → 新 epoch + counter 归零。
    for _ in 0..5 {
        let (mut a, _b) = establish_session(NET, &PSK, &PSK, &it, &rt).unwrap();
        epochs.insert(a.epoch_id());
        assert!(!a.needs_rekey());
        for _ in 0..100 {
            let (c, _ct) = a.encrypt(&aad, b"data").unwrap();
            let nonce = make_nonce(a.epoch_id(), c);
            assert!(
                nonces.insert(nonce),
                "nonce 复用：epoch={:#010x} counter={c}",
                a.epoch_id()
            );
        }
    }
    assert_eq!(epochs.len(), 5, "每次 rekey 必须产生新 epoch_id");
    assert_eq!(nonces.len(), 500);
}

#[test]
fn rekey_session_still_works() {
    let (it, rt) = tunnels();
    let aad = [0u8; 32];
    let (mut a, mut b) = establish_session(NET, &PSK, &PSK, &it, &rt).unwrap();
    let old_epoch = a.epoch_id();
    let (c, ct) = a.encrypt(&aad, b"before").unwrap();
    assert_eq!(b.decrypt(c, &aad, &ct).unwrap(), b"before");

    let (mut a2, mut b2) = establish_session(NET, &PSK, &PSK, &it, &rt).unwrap();
    assert_ne!(a2.epoch_id(), old_epoch);
    assert_eq!(a2.send_counter(), 0, "rekey 后 counter 归零");
    let (c2, ct2) = a2.encrypt(&aad, b"after").unwrap();
    assert_eq!(c2, 0);
    assert_eq!(b2.decrypt(c2, &aad, &ct2).unwrap(), b"after");
}

#[test]
fn fresh_session_does_not_need_rekey() {
    let (it, rt) = tunnels();
    let (a, _b) = establish_session(NET, &PSK, &PSK, &it, &rt).unwrap();
    assert!(!a.needs_rekey());
    assert_eq!(a.send_counter(), 0);
}
