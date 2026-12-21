//! AEAD 测试：RFC 8439 §2.8.2 已知答案向量、篡改拒绝、nonce 布局与方向密钥分离。

use mobihop_crypto::aead::{derive_directional_key, make_nonce, Aead, TAG_LEN};

/// RFC 8439 §2.8.2 明文。
const PLAINTEXT: &[u8] = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
/// AAD = 50 51 52 53 c0 c1 c2 c3 c4 c5 c6 c7。
const AAD: [u8; 12] = [
    0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
];
/// nonce = 32-bit fixed-common(07 00 00 00) || IV(40 41 42 43 44 45 46 47)。
const NONCE: [u8; 12] = [
    0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
];
/// 密文（114 字节）。
const CIPHERTEXT: [u8; 114] = [
    0xd3, 0x1a, 0x8d, 0x34, 0x64, 0x8e, 0x60, 0xdb, 0x7b, 0x86, 0xaf, 0xbc, 0x53, 0xef, 0x7e, 0xc2,
    0xa4, 0xad, 0xed, 0x51, 0x29, 0x6e, 0x08, 0xfe, 0xa9, 0xe2, 0xb5, 0xa7, 0x36, 0xee, 0x62, 0xd6,
    0x3d, 0xbe, 0xa4, 0x5e, 0x8c, 0xa9, 0x67, 0x12, 0x82, 0xfa, 0xfb, 0x69, 0xda, 0x92, 0x72, 0x8b,
    0x1a, 0x71, 0xde, 0x0a, 0x9e, 0x06, 0x0b, 0x29, 0x05, 0xd6, 0xa5, 0xb6, 0x7e, 0xcd, 0x3b, 0x36,
    0x92, 0xdd, 0xbd, 0x7f, 0x2d, 0x77, 0x8b, 0x8c, 0x98, 0x03, 0xae, 0xe3, 0x28, 0x09, 0x1b, 0x58,
    0xfa, 0xb3, 0x24, 0xe4, 0xfa, 0xd6, 0x75, 0x94, 0x55, 0x85, 0x80, 0x8b, 0x48, 0x31, 0xd7, 0xbc,
    0x3f, 0xf4, 0xde, 0xf0, 0x8e, 0x4b, 0x7a, 0x9d, 0xe5, 0x76, 0xd2, 0x65, 0x86, 0xce, 0xc6, 0x4b,
    0x61, 0x16,
];
/// Poly1305 标签（16 字节）。
const TAG: [u8; 16] = [
    0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a, 0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60, 0x06, 0x91,
];

fn rfc_key() -> [u8; 32] {
    std::array::from_fn(|i| 0x80 + i as u8)
}

fn rfc_ciphertext_with_tag() -> Vec<u8> {
    let mut v = CIPHERTEXT.to_vec();
    v.extend_from_slice(&TAG);
    v
}

#[test]
fn rfc8439_known_answer() {
    let aead = Aead::new(&rfc_key());
    let sealed = aead.seal_with_nonce(&NONCE, &AAD, PLAINTEXT).unwrap();
    assert_eq!(
        sealed,
        rfc_ciphertext_with_tag(),
        "密文+标签须与 RFC 8439 §2.8.2 逐字节一致"
    );
    let opened = aead.open_with_nonce(&NONCE, &AAD, &sealed).unwrap();
    assert_eq!(opened, PLAINTEXT);
}

#[test]
fn tamper_tag_fails() {
    let aead = Aead::new(&rfc_key());
    let mut sealed = rfc_ciphertext_with_tag();
    let last = sealed.len() - 1;
    sealed[last] ^= 0x01; // 翻转标签最后一位
    assert!(aead.open_with_nonce(&NONCE, &AAD, &sealed).is_err());
}

#[test]
fn tamper_ciphertext_fails() {
    let aead = Aead::new(&rfc_key());
    let mut sealed = rfc_ciphertext_with_tag();
    sealed[0] ^= 0x01; // 翻转密文首位
    assert!(aead.open_with_nonce(&NONCE, &AAD, &sealed).is_err());
}

#[test]
fn wrong_aad_fails() {
    let aead = Aead::new(&rfc_key());
    let sealed = rfc_ciphertext_with_tag();
    let mut bad_aad = AAD;
    bad_aad[0] ^= 0x01;
    assert!(aead.open_with_nonce(&NONCE, &bad_aad, &sealed).is_err());
}

#[test]
fn wrong_key_fails() {
    let sealed = rfc_ciphertext_with_tag();
    let mut bad_key = rfc_key();
    bad_key[0] ^= 0x01;
    let aead = Aead::new(&bad_key);
    assert!(aead.open_with_nonce(&NONCE, &AAD, &sealed).is_err());
}

#[test]
fn nonce_layout_is_epoch_then_counter_be() {
    let nonce = make_nonce(0x0102_0304, 0x0506_0708_090a_0b0c);
    assert_eq!(
        nonce,
        [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c]
    );
}

#[test]
fn epoch_counter_roundtrip() {
    let key = [0x42u8; 32];
    let aead = Aead::new(&key);
    let aad = [0u8; 32]; // 模拟 32B 报文头作为 AAD
    let msg = b"hello mobihop data plane";
    let sealed = aead.seal(7, 123, &aad, msg).unwrap();
    assert_eq!(sealed.len(), msg.len() + TAG_LEN);
    let opened = aead.open(7, 123, &aad, &sealed).unwrap();
    assert_eq!(opened, msg);
    // 不同 epoch 或 counter 无法解密（nonce 不匹配 → 标签校验失败）。
    assert!(aead.open(8, 123, &aad, &sealed).is_err());
    assert!(aead.open(7, 124, &aad, &sealed).is_err());
}

#[test]
fn directional_keys_differ() {
    let data_key = [0x11u8; 32];
    let i2r = derive_directional_key(&data_key, b"mobihop/i2r");
    let r2i = derive_directional_key(&data_key, b"mobihop/r2i");
    assert_ne!(i2r, r2i, "两个方向必须使用不同密钥");
    assert_ne!(i2r, data_key);
}

#[test]
fn in_place_roundtrip() {
    use bytes::BytesMut;
    use mobihop_proto::HEADER_LEN;
    let key = [0x42u8; 32];
    let aead = Aead::new(&key);
    let epoch = 7u32;
    let counter = 123u64;
    let aad = [0u8; 32];
    let msg = b"hello in place";
    let mut buf = BytesMut::with_capacity(HEADER_LEN + msg.len() + TAG_LEN);
    buf.resize(HEADER_LEN, 0);
    buf[..HEADER_LEN].copy_from_slice(&aad);
    buf.extend_from_slice(msg);
    aead.seal_in_place(epoch, counter, &aad, &mut buf).unwrap();
    assert_eq!(buf.len(), HEADER_LEN + msg.len() + TAG_LEN);
    // open 作用于密文+标签部分（不含 32B 头）。
    let ct = buf[HEADER_LEN..].to_vec();
    let mut buf2 = BytesMut::from(&ct[..]);
    let plain_len = aead.open_in_place(epoch, counter, &aad, &mut buf2).unwrap();
    assert_eq!(plain_len, msg.len());
    assert_eq!(&buf2[..], msg);
    assert!(aead
        .open_in_place(epoch, counter + 1, &aad, &mut buf.clone())
        .is_err());
}
