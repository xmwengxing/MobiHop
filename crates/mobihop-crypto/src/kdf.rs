//! 网络标识与 PSK 派生（BLAKE3 KDF，PROTOCOL_DESIGN §3）。
//!
//! - `network_id`：网络名的 BLAKE3 哈希，作 Noise prologue 绑定（防跨网重放）。
//! - `psk`：网络共享密钥经 BLAKE3 `derive_key` 派生为 32B，混入 IKpsk2（ADR-0004）。
//!   派生材料含网络名，确保不同网络的同名 PSK 派生出不同密钥。

/// 由网络名派生 32B network_id（Noise prologue）。
pub fn network_id(network_name: &str) -> [u8; 32] {
    *blake3::hash(network_name.as_bytes()).as_bytes()
}

/// 由网络名与共享密钥派生 32B PSK（混入 Noise_IKpsk2 的 index 2）。
pub fn psk(network_name: &str, secret: &str) -> [u8; 32] {
    let mut material = Vec::with_capacity(network_name.len() + 1 + secret.len());
    material.extend_from_slice(network_name.as_bytes());
    material.push(0);
    material.extend_from_slice(secret.as_bytes());
    blake3::derive_key("mobihop/psk/v1", &material)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_id_deterministic_and_name_bound() {
        assert_eq!(network_id("net-a"), network_id("net-a"));
        assert_ne!(network_id("net-a"), network_id("net-b"));
    }

    #[test]
    fn psk_deterministic_and_network_bound() {
        assert_eq!(psk("net-a", "secret"), psk("net-a", "secret"));
        assert_ne!(psk("net-a", "secret"), psk("net-b", "secret"));
        assert_ne!(psk("net-a", "secret"), psk("net-a", "other"));
    }
}
