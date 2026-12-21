# Docker 与 NAS

## 适用场景

你想在群晖、威联通、飞牛 fnOS、Unraid 或 TrueNAS SCALE 等 NAS 上，或者一台 Linux 服务器上，用容器运行一个常驻 MobiHop 节点，并通过浏览器管理它。

## 前置条件

- 宿主机支持 Docker / Compose（或对应 NAS 的 Container Manager / Container Station），架构为 `linux/amd64`、`linux/arm64` 或 `linux/arm/v7`。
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

- **群晖 DSM 7.x**：安装 Container Manager，SSH 导入离线 tar 并 `docker tag`，用「项目 → 新增 → 使用现有 Compose 文件」指向 `docker-compose.yml`。不支持 Container Manager 的低端 armv7 机型改用 DSM root 安装包。
- **威联通 QNAP**：在 Container Station 汇入离线 tar，创建应用程序并粘贴 Compose YAML。
- **飞牛 fnOS**：Docker → Compose → 新建项目，粘贴 Compose 全文并创建，等待 healthy 后访问 `http://<NAS-IP>:19900/`。
- **Unraid**：Compose Manager 新建 Stack，粘贴 Compose 全文并启动。
- **TrueNAS SCALE**：Apps → Custom App / Install via YAML，粘贴 Compose；若不允许命名卷，改为宿主机数据集路径挂载。

容器配置可参考 `deploy/` 下的 Docker Compose 文件。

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