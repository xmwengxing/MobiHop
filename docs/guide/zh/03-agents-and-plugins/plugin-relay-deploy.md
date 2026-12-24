# 中继部署插件

## 适用场景

你想给跨 NAT 网络部署或切换一个到达点：在引导式界面中创建 Cloudflare 盲中继、在 VPS 上安装自建中继、粘贴已有部署输出回填本机、执行受确认的云端回滚/删除/监测密码重置，或按验证目标域名与端口隔离地管理边缘优选连接 IP。

「中继部署」（`com.mobihop.relay-deploy`）是随安装包分发的**官方原生 Companion 插件**，只在「安装包内置插件」目录提供，不走外部市场索引分发（客户端列表与 `install-from-index` 接口均拦截来自外部索引的同名包）。它的工具**不向智能体/MCP 桥暴露**（Manifest 声明 `expose_to_agent = false`，`mcp-bridge` 不会为它拉起 Companion 或把部署工具注册给 LLM），所有云端写操作只经用户可见的插件界面与宿主原生确认执行。

## 前置条件

- 安装包已内置「中继部署」（`com.mobihop.relay-deploy`，版本 `0.2.x`）。在「插件 → 获取插件 → 安装包内置插件」安装并审阅权限启用；启用权限包括 `native_rpc`、`native_data_dir`、`relay_apply`、`network_read`、`device_read`。
- 插件自带独立的 Companion 进程，由宿主统一拉起与管理。**重型 CLI 子命令（`cloudflare` / `rollback` / `instances` / `self-hosted`）需要本地节点正在运行且本插件已启用**（CLI 通过本地控制 API 的 Bearer 作业代理连接同一个 Companion，不会自行另起进程）；唯一完全离线的是 `parse` 子命令。
- Cloudflare 路径需要一个有 Workers Scripts Edit、D1 Edit、Zone Read、DNS Edit 权限的 API Token（`cfut_` 用户令牌或 `cfat_` 账户令牌）与一个状态为 Active 的托管域名；账号自动识别还需可选的 Account Settings Read。若托管域名尚未添加，先在 Cloudflare 侧完成接入。
- 自建 VPS 路径需要一台 Linux + systemd 公网服务器。安装脚本由你复制到服务器执行，节点**不接触也不保存**服务器 SSH 凭据。

## 分步操作（图形界面）

打开插件界面后，界面会根据宿主表面自动选择形态：

- **完整 WebUI / 独立窗口**提供「我的中继」「添加中继」「优选连接 IP」三个主入口，以及收纳低频高级项的「账号与高级设置」折叠抽屉。
- **快速面板（GUI）**只显示紧凑的只读状态摘要、已有中继下拉切换与「在完整控制台添加/管理」跳转按钮；GUI 页面 DOM 中**不渲染** Token、D1 或压测表单。

![插件中心 · 获取插件](../../../assets/screenshots/zh/17-plugins-market.webp)

### 我的中继概览与撤销上次变更

- 查看当前到达点、已保存中继与正在运行的后台作业；点击「应用为当前到达点」后，宿主原生确认框会明确说明是**替换当前 WSS 边缘到达点**（若当前已有自建边缘域名会说明将替换并清空原固定 IP）还是**追加/更新 UDP 中继**，以及是否开启云监测上报，并如实展示 `warnings` 与 `requiresRestart`。
- 写入成功后宿主保存一份**纯非秘密快照**。点击宿主面板顶部或插件概览中的「撤销上次到达点变更」，确认后会经 Core 唯一配置写路径（带 `revision` 乐观锁）恢复上次写入前的非秘密字段；云监测令牌（`monitoring_token`）在本次未改动时**保持原值不变**。撤销快照只保留最近一次应用前的状态。

### 三步添加中继（CF / VPS / 粘贴已有）

1. **第 1 步（来源与凭据）**：选择 Cloudflare 盲中继、VPS 自建中继或粘贴已有输出。Cloudflare 可直接下拉已保存账号（0 个手填）或输入新 Token（1 个手填）；VPS 只填公网地址（1 个手填）；粘贴路径只粘贴输出文本（1 个手填）。
2. **第 2 步（目标与选项，已预填）**：域名从账号下托管 zone 候选中选择/预填，Worker 默认 `mobihop-edge-relay` 并带候选下拉；纯信令模式（保留云监测台）默认开启。D1 名称、监测密码/Token、保存账号与显式改绑开关收在折叠高级选项中。粘贴路径可先在本地纯内存解析预览。
3. **第 3 步（执行与回填）**：点击「预检并确认部署」后走 **计划（plan）确认闭环**：
   - Companion 先执行只读预检（`cf_plan`），把锁定的目标账号、Worker、域名、回滚版本与非秘密变更摘要保存在内存计划中（默认 10 分钟过期，秘密参数只在内存保管并在用后/过期/作废时覆写清除）。
   - 宿主拉取权威 `plan_get` 非秘密摘要弹出**一次**原生确认；确认后由宿主经 Bearer 审批端点换取单次 `approvalId` 票据执行。插件 iframe 自填 `confirm: true` 或伪造票据无效（服务端 `/ui/rpc` 强制校验票据并盖章 `confirm`）。
   - 非只读计划原子单次消费；队列满（4 并发 + 16 排队）时拒绝为 `busy`（HTTP 429，`code: "busy"`）或退回待执行，不会无界并发。按目标资源加锁互斥，合作式取消在安全点执行补偿，未恢复差异如实写入 `partialChanges`。
4. **回填与密码安全**：
   - CF 回填写 `edge_url`（WSS 边缘房间，默认切回 `autoDns` 清空旧固定 IP），非盲令牌回填走只写 `relay_token`（`relayToken`，修改需重启节点并提示 `requiresRestart`）；VPS 自建回填写 `[[relays]]`（UDP/TCP）。
   - 新生成或重置的监测密码**不会**出现在插件页面或作业结果正文中，只返回短时一次性 `secretHandle`（默认 2 分钟有效、单次消费）。点击「在宿主安全窗口查看密码」后由**宿主顶层弹窗**展示明文并提供复制按钮（`relay.secret.reveal` 或 Bearer `secrets/reveal` 端点），密码绝不回传到 iframe DOM。
5. **粘贴已有输出**：用共享 `toml` 解析器解析 `MOBIHOP_RELAY_*`、JSON 行或 `[[relays]]` 片段（IPv6 自动方括号规范化；占位 Token 或非盲缺 Token 判为不可回填，解析结果含 `ok` 与原因）。

### 云端回滚、删除与监测密码重置（高级抽屉）

- **回滚**（`cf_rollback`）与**删除**（`cf_worker_delete`）同样经计划确认：预检强制校验目标 Worker 确为 MobiHop 中继（防误删同账号其它业务 Worker）并锁定精确目标版本号；回滚后重读线上生效版本，并明确警告 D1 schema、自定义域绑定与本机秘密不随代码版本回滚。删除只清理指定 `(account, worker)` 的本机台账与对应域名秘密，不会自动改动其它域配置。
- **重置监测台密码**（`cf_password_reset`）：在 Worker 上临时写入一次性 `MONITOR_SETUP_TOKEN` secret → 调用 Worker `/auth/reset`（仅对 429/5xx/网络错误有限重试，401 不重试以避免触发限流）→ 更新本机受限秘密库并保留原 `MONITOR_TOKEN` → **无论成功、失败或取消都清理 Worker 上的临时 secret**。未生效的候选密码绝不落盘。
- 每次计划执行的非秘密步骤会记入 `deployment-runs.json` 执行日志（`deployment_runs` 工具只读查询），Companion 重启后会将中断的执行标记为 `interrupted`。作业元数据（不含结果密码与 Token）落盘在受限目录，重启后历史可查、未完成项显示为 `interrupted`；损坏历史文件会被隔离重命名而不是静默覆盖。

### 边缘优选连接 IP

- **按验证目标隔离**：优选清单以 `(targetDomain, port)` 为分区独立合并与按上限裁剪，单条以 `(targetDomain, port, ip)` 区分。为域 A 探测不会覆盖或挤掉域 B 的优选 IP；删除某分区的一条 IP 也不会误删其它分区的同 IP。旧版未标注目标域名的条目保留在「未绑定目标」独立分区（下次写入自动保留原文件 `.bak`），不提供一键固定直到按目标验证。
- **来源与隐私**：打开页面自动加载内置源元数据（本地内嵌资产，不联网）并按实际源数显示；默认只勾选 3 个低噪声推荐源（可一键恢复推荐或手动勾选其它源），支持按运营商与关键词筛选及按类型折叠。页面明示「外部源可看到你的公网 IP；多流压测消耗下行流量」，压测默认关闭且参数收在高级折叠里。
- **SSRF 防护**：外部源 URL 只允许 HTTPS 且不含凭据；解析出的**所有** IP 必须都是公网（防 DNS rebinding 混入内网）；连接固定到已验证公网 IP（`.resolve` 绑定，TLS SNI 仍用域名），重定向逐跳只允许 HTTPS 公网目标、禁止 `https -> http` 降级并限制跳转次数与响应体大小。公共公网 IP 判断复用全项目唯一共享实现（不误杀 `192.0.0.0/16` 整段，拒绝私网、CGNAT、回环、保留与特殊用途段）。
- **探测真实性**：阶段二 `/health` 核对 `service == "mobihop-edge-relay"` 与合理 `apiVersion`（标 `verified`）；老版本缺 `service` 字段兼容记 `unknown` 并汇总提示，明确返回其它服务标识的 HTTP 服务直接淘汰。吞吐字段统一为 **MiB/s**（`steadyMiBPerSec`）。
- **应用安全约束**：点击「设为固定连接 IP」时，Host 与 Core 双层核对条目验证时的 `targetDomain`、`port` 与当前 `custom` 边缘目标一致（Core 接口 `POST /api/v1/relay/edge-ips/apply` 仅允许 Bearer 调用方，拒绝跨域/跨端口误套和非公网 IP）。不一致时不会静默套用，而是提供「先切换目标域名再应用」的显式确认流程。插件提供的窄只读 Host API `relay.edge_config.get`（需 `network.read`）仅在 `custom` 模式返回自建 `edgeUrl` 与固定 IP，其它模式下不返回任何边缘域名或固定 IP。

### VPS 自包含安装脚本

「VPS 自建中继」生成的 bash 脚本（Linux + systemd）在编译期内嵌仓库 `deploy/mobihop-relay.service` 原文，服务器上**无需克隆仓库或存在 `deploy/` 目录**。脚本行为：

1. 默认从当前目录 `./mobihop-relay` 或环境变量 `MOBIHOP_RELAY_BIN` 指定的路径读取匹配服务器架构的二进制（从 Releases 下载或自行构建；脚本不会猜测下载地址）。
2. 如果服务器上已装 Rust 工具链，也可显式设置 `MOBIHOP_RELAY_BUILD_FROM_SOURCE=1` 让它在本地缺二进制时从公开仓库克隆并执行 `cargo build --release -p mobihop-relay`。
3. 自动执行 `mobihop-relay --init`、写入受限 `/etc/default/mobihop-relay` 与 systemd unit、启用并重启服务，末尾打印 `MOBIHOP_RELAY_NODE_ID`、`MOBIHOP_RELAY_ADDR` 与机器可读 `MOBIHOP_RELAY_RESULT_JSON` 行。非盲模式下结果行附带 `token`，供解析器单独提取到只写 `relay_token` 回填路径（不会写进 `[[relays]] token=` 或回显到日志片段）。

## 命令行路径

以下命令用控制 API Bearer Token（位于 `--data-dir` 指定的数据目录，默认 `~/.mobihop`）访问本机回环 API（默认 `http://127.0.0.1:19900`）。`--yes` 是 CLI 非交互显式确认（等价 `confirm=true`）；本地 API 路径由服务端内部审批票据盖章 `confirm`，与插件界面的原生确认票据路径分层一致。

```bash
# Cloudflare 一键部署（需本地节点与插件运行；必须 --yes；令牌走环境变量）
MH_CLOUDFLARE_TOKEN='<token>' MH_CLOUDFLARE_ACCOUNT_ID='<32位账号ID>' \
  mobihop relay-deploy cloudflare --domain relay.example.com --yes

# 可选：纯信令模式（保留云监测台）、指定 Worker / D1 名与 JSON 输出（进度写 stderr，stdout 只输出 JSON）
mobihop relay-deploy cloudflare --domain relay.example.com --signaling-only --json --yes

# 生成 VPS 自建安装脚本（经节点内 Companion 执行，需节点与插件已启用；不访问 Cloudflare）
mobihop relay-deploy self-hosted --public-addr 203.0.113.10:52018 --blind

# 把执行输出粘贴回来解析：唯一完全离线的子命令（无需节点运行、无需 Token 文件、无需安装插件）
mobihop relay-deploy parse --output "$(cat relay-init.txt)" --json
# 也可从 stdin 管道输入：
# cat relay-init.txt | mobihop relay-deploy parse --json

# 应用为当前到达点（走 Core 唯一写路径 POST /api/v1/relay/deploy/apply；必须 --yes）
mobihop relay-deploy apply --kind selfHosted --addr 203.0.113.10:52018 --blind --yes
mobihop relay-deploy apply --kind cloudflareEdgeRoom --addr relay.example.com --yes

# 核对已有实例（需节点与插件运行；纯只读）
mobihop relay-deploy instances

# 部署出错时回滚（需节点与插件运行；必须 --yes；可用 --version-number 指定历史版本号）
mobihop relay-deploy rollback --worker-name mobihop-edge-relay --yes
```

说明：

- CLI **不会**自行拉起 Companion。节点未启动、插件未安装/未启用或未授予所需权限时会明确报错并给出启动/安装提示；节点未启动时 `parse` 与 `apply` 之外的命令会提示「请先启动节点」。
- 队列饱和（`busy`）时本地 API 返回 HTTP 429（`code: "busy"`），CLI 以非零退出码结束并提示稍后重试，不会无限并发提交。
- 非盲自建中继的准入令牌通过只写 `relayToken` 字段写入配置（界面与 Core `apply` API 均支持 `relayToken`；CLI `apply` 子命令参数为 `kind` / `addr` / `node-id` / `blind`）。写入后快照只返回 `relayTokenConfigured: true`，不回显明文。

## 预期结果与验证

- 计划执行完成后，插件结果卡显示到达点与部署后核验结果 `verification`（`/health` 服务标识与模式 `healthOk` / `modeMatched`、WebSocket 升级 `wss101Ok`）。若核验未全过会如实给出警告，不伪造成功。
- 纯信令模式可在结果 `signalingOnly` 与 `/health` 的 `features.signalingOnly` 中核对，且 D1 云监测台与面板保留。
- `apply` 成功后「网络管理 → 网络配置档案」对应配置可见更新：CF 写 `edgeUrl`（`[edge].url`），VPS 自建写 `relays`（`[[relays]]`）；非盲准入令牌与监测密码等秘密只写不回显。
- 重启 Companion 或节点后，`deployment_runs` 与作业历史中的非秘密状态可恢复查看；上次未完成作业显示 `interrupted`。

## 常见问题与安全提示

- **Cloudflare 令牌与监测秘密安全**：令牌只进不回，保存于数据目录 `relay-secrets/` 下受限权限文件（Unix `0600`、Windows 受限 ACL，跨进程 OS 文件锁与原子写保护，只给合法 JSON 保留 `.bak` 备份，损坏文件拒绝被空数据覆盖）。`MONITOR_SETUP_TOKEN` 临时密钥不长期保存在本机或 Worker。
- **智能体不可直接调用部署工具**：由于 `expose_to_agent = false`，MCP / LLM 工具桥不会暴露 `relay-deploy` 的部署、删除或账号写工具，必须经人类用户在宿主界面确认。
- **不要误删业务 Worker**：回滚与删除只接受本机台账或 `/health` 服务标识确认的 MobiHop 中继；普通网站或其它业务 Worker 会被拒绝。
- **WSS 与 UDP 位置不同**：Cloudflare 走 `[edge]`（WSS 边缘房间），自建 UDP/TCP 中继走 `[[relays]]`；非盲中继全局准入令牌是顶层 `relay_token`（见[配置参考](../05-security-and-reference/config-reference.md)）。
- 更多手工步骤见 [自建中继](../04-self-hosting-and-ops/self-hosted-relay.md)、[Docker 与 NAS](../04-self-hosting-and-ops/docker-and-nas.md) 与 [CLI 参考](../05-security-and-reference/cli-reference.md)。

---

**上一篇：** [文件传输插件](plugin-file-transfer.md) · **返回：** [文档首页](../README.md) · **下一篇：** [远程桌面插件](plugin-remote-desktop.md)
