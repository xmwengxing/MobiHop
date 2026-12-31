# Docker 与 NAS

## 适用场景

你想在群晖、威联通、飞牛 fnOS、Unraid 或 TrueNAS SCALE 等 NAS 上，或者一台 Linux 服务器上，用容器或群晖 DSM root 安装包运行一个常驻 MobiHop 节点，并通过浏览器管理它。

## 前置条件

- 容器方式：宿主机支持 Docker / Compose（或对应 NAS 的 Container Manager / Container Station），架构为 `linux/amd64`、`linux/arm64` 或 `linux/arm/v7`。
- 群晖 DSM root 安装包方式：DSM 7.x、SSH 访问、root 权限以及 `/dev/net/tun`，不需要 Docker；详见下文「群晖 DSM root 安装包」。
- 容器需要 `network_mode: host`、`NET_ADMIN` 能力与 `/dev/net/tun` 设备，让节点直接在宿主机网络命名空间创建 `mobihop0` 与路由。
- `19900/tcp` 在 host 网络下对所有网卡可见，请仅在可信局域网使用或通过宿主防火墙限制来源；控制 API 始终要求 Bearer Token。

## 获取镜像

优先使用离线 tar（不依赖外网）：

```sh
docker load -i MobiHop-0.2.0-docker-amd64.tar   # arm64 / armv7 换对应文件
docker tag mobihop/node:0.2.0-amd64 mobihop/node:0.2.0
```

也可以在 Linux / macOS / Git Bash 用 `bash tools/build-docker.sh --platforms linux/amd64` 本地构建并生成离线 tar 与 `SHA256SUMS.txt`。镜像为 **CLI-only 最小构建**：包含组网数据面、`mobihop` 命令与内置 Web 控制台，**不含**桌面托盘、内置插件与智能体执行器。

## 用 Compose 启动

把 `deploy/docker-compose.node.yml` 复制到 NAS 的项目目录并改名为 `docker-compose.yml`，然后：

```sh
cd /path/to/mobihop
docker compose up -d
```

模板设置了 `restart: unless-stopped`、host 网络、`/dev/net/tun`、`NET_ADMIN` 以及命名卷 `mobihop-etc`（`/etc/mobihop`）与 `mobihop-data`（`/var/lib/mobihop`）。首次启动会把默认的未入网 `node.toml.default` 复制为 `/etc/mobihop/node.toml`（0600）。

启动后：

1. `docker ps` 显示 `healthy`（首次约 10–20 秒）。
2. 读取控制 API Token：`docker exec mobihop cat /var/lib/mobihop/mhop-rpc.token`。
3. 浏览器打开 `http://<宿主机IP>:19900/`，在 Web 控制台创建或加入网络（与桌面版相同）。
4. 排查：`docker logs --tail 100 mobihop`、`docker exec mobihop mobihop status --data-dir /var/lib/mobihop`。容器内有 `ip`、`iptables`、`nft`、`ping`。

如果要做 Exit Node / 子网网关，先在宿主机开启 `net.ipv4.ip_forward=1` 并持久化；少数 NAS 内核或 AppArmor 下 `NET_ADMIN` 不足时才考虑改用 `privileged: true`（权限很大，需确认信任镜像）。

## 各 NAS 最短步骤

- **群晖 DSM 7.x**：安装 Container Manager，SSH 导入离线 tar 并 `docker tag`，用「项目 → 新增 → 使用现有 Compose 文件」指向 `docker-compose.yml`。不支持 Container Manager 的低端 armv7 机型改用 DSM root 安装包，完整步骤见下文「群晖 DSM root 安装包」。
- **威联通 QNAP**：在 Container Station 汇入离线 tar，创建应用程序并粘贴 Compose YAML。
- **飞牛 fnOS**：Docker → Compose → 新建项目，粘贴 Compose 全文并创建，等待 healthy 后访问 `http://<NAS-IP>:19900/`。
- **Unraid**：Compose Manager 新建 Stack，粘贴 Compose 全文并启动。
- **TrueNAS SCALE**：Apps → Custom App / Install via YAML，粘贴 Compose；若不允许命名卷，改为宿主机数据集路径挂载。

容器配置可参考 `deploy/` 下的 Docker Compose 文件。

## 群晖 DSM root 安装包

群晖 DSM 7.x 对未签名第三方 `.spk` 要求以非 root 套件账号运行，而 MobiHop 需要 root 创建 TUN、配置路由与防火墙规则，因此在不支持 Container Manager 的机型（常见于 armv7 低端机型）上使用 root 安装包（`tar.gz`）。安装包按架构区分（`armv7` / `arm64` / `amd64`），请确认与 DSM 机型架构一致。

### 安装步骤

1. 从发行页下载 `MobiHop-<版本>-dsm-<架构>.tar.gz` 及校验文件，并在 SSH 登录 NAS 后核对 SHA-256。
2. 将压缩包上传到 NAS 有足够空间的目录（File Station 或 `scp` 均可），解压并执行安装脚本：

   ```sh
   tar xzf MobiHop-<版本>-dsm-<架构>.tar.gz
   cd MobiHop-<版本>-dsm-<架构>
   sudo sh install.sh
   ```

   DSM 的 `/tmp` 可能以 `noexec` 挂载，不要直接从 `/tmp` 运行包内二进制；`install.sh` 会把程序安装到 `/volume1/mobihop/`，解压目录只用于执行脚本。
3. 安装脚本会注册 `/usr/local/etc/rc.d/mobihop.sh` 并启动服务；首次安装生成默认未入网配置，已有 `node.toml` 会保留。

安装后的默认路径：

| 项目 | 路径 / 地址 |
| --- | --- |
| 二进制 | `/volume1/mobihop/bin/mobihop`，并链接到 `/usr/local/bin/mobihop` |
| 配置 | `/volume1/mobihop/node.toml`（0600） |
| 数据目录 | `/volume1/mobihop/data/`（身份密钥、`mhop-rpc.token`、日志等） |
| 服务脚本 | `/usr/local/etc/rc.d/mobihop.sh` |
| Web 控制台 | `http://<NAS-IP>:19900/` |
| 控制 API Token | `/volume1/mobihop/data/mhop-rpc.token` |

服务控制、升级与卸载：

```sh
sudo sh /usr/local/etc/rc.d/mobihop.sh status
sudo sh /usr/local/etc/rc.d/mobihop.sh restart

# 升级：解压新版安装包后再次执行 install.sh，会保留 node.toml 与 data/
sudo sh install.sh

# 卸载：默认保留配置与数据；加 --purge 一并删除
sudo sh uninstall.sh
sudo sh uninstall.sh --purge
```

> rc.d 脚本只负责开机启动一次，进程异常退出后不会自动拉起；需要手工执行 `start` 或配置额外监控。

### 配置组网

安装完成后节点默认未入网，可用以下两种方式配置：

- **Web 控制台（推荐）**：打开 `http://<NAS-IP>:19900/`，输入 `/volume1/mobihop/data/mhop-rpc.token` 作为 Bearer Token，然后按页面提示创建或加入网络。控制台会写回配置并重启节点。请勿把 19900 暴露到公网，必要时用 DSM 防火墙限制来源。
- **编辑配置文件**：以 root 编辑 `/volume1/mobihop/node.toml`，然后执行 `sudo sh /usr/local/etc/rc.d/mobihop.sh restart`。

需要与同一网络中的其它节点保持一致的字段：

- `network_name` 与 `psk`：所有节点必须相同；不要把真实 PSK 提交到仓库或公开聊天。
- `virtual_ipv4`：NAS 在该网络中的唯一虚拟 IPv4/CIDR，不能与其它节点冲突。
- `mtu`：与同网络节点一致（DSM 推荐 `1380`，也可按网络统一配置如 `1384`）。
- `listen = "0.0.0.0:52018"`、`interface_name = "mobihop0"`；默认 `tcp_listen_enabled = true`，TCP 监听复用 `52018`（也可显式写 `tcp_listen = "0.0.0.0:52018"`）。
- `local_api_listen = "0.0.0.0:19900"`：便于局域网浏览器访问控制台；只允许可信来源访问。

示例（值需替换为实际网络参数）：

```toml
network_name = "my-mesh"
psk = "change-me"
listen = "0.0.0.0:52018"
virtual_ipv4 = "10.77.0.10/24"
interface_name = "mobihop0"
data_dir = "/volume1/mobihop/data"
mtu = 1380
local_api_listen = "0.0.0.0:19900"
tcp_listen = "0.0.0.0:52018"
tcp_listen_enabled = true
```

至少需要一个可达的到达点：

- **以 NAS 作为 Seed / TCP 到达点**：其它节点在本机配置中添加 NAS 的可达地址与节点 ID：

  ```toml
  [[seeds]]
  addr = "<NAS 可达的 IP 或域名>:52018"
  node_id = "<NAS 节点 ID>"
  tcp = true
  ```

  `addr` 使用其它节点实际能访问的地址（同一局域网地址、公网地址或 Tailscale/VPN 地址）；`node_id` 可在 NAS 上执行 `sudo mobihop status --data-dir /volume1/mobihop/data` 查看。DSM 上 Tailscale 只通 TCP 时，优先使用这种 TCP Seed 方式；NAS 自身无需配置 `[[seeds]]`。若双方 UDP 可达，可省略 `tcp = true` 使用默认 UDP。

- **WSS 回退（UDP/TCP 直连受限时）**：NAS 侧启用 `[[ws_listen]]`，证书与私钥由管理员自备（自签即可，私钥权限 0600）：

  ```toml
  # 顶层超时项必须写在任何表头（[edge] / [[ws_listen]]）之前
  ws_auth_timeout_ms = 20000
  ws_ping_interval_ms = 10000
  ws_ping_timeout_ms = 40000
  liveness_timeout_ms = 30000

  [[ws_listen]]
  addr = "0.0.0.0:8443"
  cert = "/volume1/mobihop/tls/nas.crt"
  key = "/volume1/mobihop/tls/nas.key"
  ```

  其它节点配置 `ws_only` Seed，并用叶证书 DER 的 SHA-256 做证书指纹固定：

  ```toml
  [[seeds]]
  addr = "<NAS 可达的 IP 或域名>:52018"
  node_id = "<NAS 节点 ID>"
  ws = "wss://nas.example.internal:8443/mesh"
  ws_only = true
  ws_fingerprint = "sha256:<叶证书 DER 的 SHA-256>"
  # 若主机名无法解析，可指定实际 TCP 连接 IP：
  # ws_connect_ip = "<NAS 可达 IP>"
  ```

  指纹可用 `sudo openssl x509 -in /volume1/mobihop/tls/nas.crt -outform der | sha256sum` 计算。`wss://` URL 中使用带点主机名，不要直接使用裸 IP 或单段主机名；主机名无法解析时通过 `ws_connect_ip` 指定实际地址。高延迟/丢包网络请同时调大两端的 `ws_auth_timeout_ms` / `liveness_timeout_ms`。

- **边缘房间（可选）**：需要沿用云端边缘中转时，可按现有 `[edge]` 配置填写；若已通过 TCP/WSS Seed 直连且发现边缘房间链路与直连路径互相抢占，可删除整个 `[edge]` 段关闭边缘房间。

修改配置后重启服务，并用另一端节点验证：

```sh
# 在 NAS 上查看节点 ID、虚拟 IP、流量与链路状态
sudo mobihop status --data-dir /volume1/mobihop/data
sudo mobihop peers --data-dir /volume1/mobihop/data

# 在另一节点上验证（替换为 NAS 虚拟 IP）
ping <NAS 虚拟 IP>
```

重启后仍能自动重连并双向 `ping` 通，说明配置已持久化。排障时先查看 `/volume1/mobihop/data/mobihop.log`，并确认 `/dev/net/tun` 存在、`52018`（TCP/UDP）或 `8443`（WSS）未被 DSM 防火墙拦截。

## 升级、备份与卸载

```sh
# 升级：加载新版本 tar、tag 新版本并重建容器；命名卷保留
docker compose up -d

# 停止并移除容器（保留命名卷）
docker compose down
# 连命名卷一起删除（会删身份密钥与配置，谨慎）
docker compose down -v
```

用 SIGTERM 正常停止（`docker stop -t 10 mobihop`），节点会注销入网并清理 `mobihop0`、路由与规则；不要用 `SIGKILL` 强杀。

## 预期结果与验证

- 容器状态为 `healthy`，宿主机出现 `mobihop0`，Web 控制台可通过 `http://<宿主机IP>:19900/` 打开。
- 在控制台创建/加入网络后，另一节点能 `ping` 到容器节点的虚拟 IP。
- 升级后命名卷中的配置、身份与 Token 保持不变。

## 常见问题与安全提示

- **NAS 设备未逐一验证**：仓库记录显示 amd64 完整验证，arm64/armv7 主要验证构建与启动；真实 NAS 上请先小范围试运行并保留回滚。
- **容器不含插件 / 智能体**：需要这些能力请使用桌面或完整安装包。
- **不要暴露控制台**：host 网络下 19900 对所有网卡开放，务必用防火墙限制来源，并保护 Token 与数据卷。

---

**上一篇：** [服务与升级](services-and-upgrade.md) · **返回：** [文档首页](../README.md) · **下一篇：** [性能调优](performance-tuning.md)