//! M0 spike A：验证 snow `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s` 握手回环与传输加解密。
//!
//! 运行：`cargo run -p mobihop-crypto --example noise_handshake`
//! 目的：在写 M1 实现前确认 IKpsk2 + PSK(2) + prologue(network_id) 绑定可用，
//! 且错误 PSK / 错误 prologue / 篡改密文均被拒绝（提前覆盖 M1 安全验收要点）。

use snow::{params::NoiseParams, Builder, Keypair, TransportState};

const PSK: &[u8; 32] = b"0123456789abcdef0123456789abcdef";
const PROLOGUE: &[u8] = b"mobihop-network-id-demo";

fn params() -> NoiseParams {
    "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"
        .parse()
        .expect("valid noise params")
}

/// 完成一次 IKpsk2 握手；PSK 与 prologue 按侧分别传入以便构造负向测试。
/// 返回双方传输态与各自的握手哈希（通道绑定值）。
fn handshake(
    init: &Keypair,
    resp: &Keypair,
    init_psk: &[u8; 32],
    resp_psk: &[u8; 32],
    init_prologue: &[u8],
    resp_prologue: &[u8],
) -> Result<(TransportState, TransportState, Vec<u8>, Vec<u8>), snow::Error> {
    // snow 0.10 起 builder 各步骤返回 Result（参数在构造期校验）。
    let mut init = Builder::new(params())
        .local_private_key(&init.private)?
        .remote_public_key(&resp.public)?
        .psk(2, init_psk)?
        .prologue(init_prologue)?
        .build_initiator()?;
    let mut resp = Builder::new(params())
        .local_private_key(&resp.private)?
        .psk(2, resp_psk)?
        .prologue(resp_prologue)?
        .build_responder()?;

    let mut buf = vec![0u8; 65535];
    let mut payload = vec![0u8; 65535];

    // -> e, es, s, ss
    let len = init.write_message(b"init-hello", &mut buf)?;
    let n = resp.read_message(&buf[..len], &mut payload)?;
    assert_eq!(&payload[..n], b"init-hello");

    // <- e, ee, se, psk
    let len = resp.write_message(b"resp-hello", &mut buf)?;
    let n = init.read_message(&buf[..len], &mut payload)?;
    assert_eq!(&payload[..n], b"resp-hello");

    let h_init = init.get_handshake_hash().to_vec();
    let h_resp = resp.get_handshake_hash().to_vec();
    Ok((
        init.into_transport_mode()?,
        resp.into_transport_mode()?,
        h_init,
        h_resp,
    ))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn main() {
    let init = Builder::new(params())
        .generate_keypair()
        .expect("init keypair");
    let resp = Builder::new(params())
        .generate_keypair()
        .expect("resp keypair");

    // 正向：握手 + 通道绑定 + 双向传输。
    let (mut a, mut b, ha, hb) =
        handshake(&init, &resp, PSK, PSK, PROLOGUE, PROLOGUE).expect("handshake");
    assert_eq!(ha, hb, "handshake hash (channel binding) must match");
    println!(
        "[ok] IKpsk2 handshake complete; channel-binding hash = {}",
        hex(&ha)
    );

    let mut buf = vec![0u8; 65535];
    let mut out = vec![0u8; 65535];
    let msg = b"the quick brown fox jumps over the lazy dog";

    let len = a.write_message(msg, &mut buf).unwrap();
    let n = b.read_message(&buf[..len], &mut out).unwrap();
    assert_eq!(&out[..n], msg);
    println!("[ok] initiator -> responder transport verified ({n} bytes plaintext)");

    let len = b.write_message(msg, &mut buf).unwrap();
    let n = a.read_message(&buf[..len], &mut out).unwrap();
    assert_eq!(&out[..n], msg);
    println!("[ok] responder -> initiator transport verified");

    // 负向：篡改密文必须被 AEAD 拒绝。
    let len = a.write_message(msg, &mut buf).unwrap();
    let mut tampered = buf[..len].to_vec();
    tampered[len - 1] ^= 0x01;
    assert!(b.read_message(&tampered, &mut out).is_err());
    println!("[ok] tampered ciphertext rejected (AEAD integrity)");

    // 负向：两侧 PSK 不一致必须握手失败（PSK 在 message 2 混入）。
    let wrong_psk = b"ffffffffffffffffffffffffffffffff";
    assert!(handshake(&init, &resp, PSK, wrong_psk, PROLOGUE, PROLOGUE).is_err());
    println!("[ok] mismatched PSK rejected");

    // 负向：两侧 prologue(network_id) 不一致必须握手失败（作为 AEAD AD 绑定）。
    assert!(handshake(&init, &resp, PSK, PSK, PROLOGUE, b"other-network").is_err());
    println!("[ok] mismatched prologue (network_id) rejected");

    println!("spike A passed: snow Noise_IKpsk2 ready for M1");
}
