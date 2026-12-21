# 测试证书夹具（**一次性、仅测试**）

`localhost.cert.pem` / `localhost.key.pem` 是自签的 **throwaway** 证书对，只为
`tests/wss_inbound.rs` 在本地起一个真实 TLS 握手：

- RSA 2048，`CN=localhost`，SAN = `DNS:localhost, IP:127.0.0.1`，有效期 10 年；
- 私钥为 PKCS#8 **明文**（无口令，故意如此，方便 CI 直接读）；
- 客户端用 `insecure_skip_verify` 连接，**不**校验它。

**绝不可用于任何真实部署**：任何拿到本仓库的人都能用它冒充 `localhost`。
生产证书由运维自备（见 `部署说明` §6.1），中继程序不自动生成证书。

重新生成（Git Bash 下必须加 `MSYS_NO_PATHCONV=1`，否则 `-subj "/CN=localhost"`
会被改写成 Windows 路径）：

```bash
MSYS_NO_PATHCONV=1 openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout localhost.key.pem -out localhost.cert.pem -days 3650 \
  -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
```
