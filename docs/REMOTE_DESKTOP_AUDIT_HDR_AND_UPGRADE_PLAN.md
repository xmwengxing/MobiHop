# MobiHop 远程桌面插件代码审计修复、HDR 重构与 Sunshine 特性对标执行方案

> **文档状态**：**已定稿（决策已全部确认）**。按约定临时存放于 `docs/` 目录，实施完成或归档时迁至仓库外私有文档区；当前阶段**只读代码，未修改任何现有源码**，待用户指令后按 Phase 0 起分阶段实施。
>
> **覆盖范围**：内置远程桌面插件全部模块（`plugins/remote-desktop/companion/src/**`、`plugins/remote-desktop/companion/assets/{viewer.html,host_panel.html}`、`plugins/remote-desktop/plugin/{mhop-plugin.toml,ui/index.html,ui/app.js}`）及宿主插件集成边界（`crates/mhop-plugin-runtime/src/native.rs`、`crates/mhop-rpc/src/plugin_ui.rs`、`ui/src/components/PluginConfigDialog.tsx`、`ui/src/views/gui/GuiPluginConfig.tsx`）。

***

## 目录

1. [文档目标、许可合规与架构约束](#1-文档目标许可合规与架构约束)
2. [远程桌面插件全景代码审计报告（P0 / P1 / P2 全量核实）](#2-远程桌面插件全景代码审计报告p0--p1--p2-全量核实)
3. [HDR 失效根因诊断与端到端重构方案（开启黑屏 / 不开一片发白）](#3-hdr-失效根因诊断与端到端重构方案开启黑屏--不开一片发白)
4. [foundation-sunshine 功能亮点全景对标与可实现性评估](#4-foundation-sunshine-功能亮点全景对标与可实现性评估)
5. [分 Phase 实施路线图与验证门禁计划](#5-分-phase-实施路线图与验证门禁计划)
6. [已确认的架构与产品决策（Finalized Decisions）](#6-已确认的架构与产品决策finalized-decisions)

***

## 1. 文档目标、许可合规与架构约束

本次改造围绕三项核心诉求展开，严格遵守 **「先审计清债、再闭环修 HDR、最后按分级路线吸收高级特性」** 的工程顺序：

1. **全景代码审计与安全/稳定性加固（前置必须项）**：排查并修复 `plugins/remote-desktop`（及宿主集成层）中的安全漏洞、FFI/Unsafe 必崩缺陷、线程与资源泄漏、传输/ABR/FEC 逻辑缺陷、UI 状态漂移与跨平台后端问题。
2. **彻底修复 HDR 画质链路**：根治当前在 HDR 主机显示器上「开启 HDR 远程画面黑屏、不开启 HDR 远程画面一片发白」的双重故障，并同步解决 Windows 11 自动色彩管理（ACM）下的色彩发暗/过曝问题。
3. **对标** **`foundation-sunshine`** **并理性选型**：系统拆解该项目的全部功能亮点与核心实现路径，逐项评估在 MobiHop 远程桌面插件中的可实现性、依赖代价与产品契合度，产出可直接指导编码的分阶段方案。

### 1.1 不可违背的硬约束

| 约束维度                   | 具体要求                                                                                                                                                                                                                                                                                                                                                                                 | 来源依据                                                                             |
| ---------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | -------------------------------------------------------------------------------- |
| **许可证与 Clean-Room 策略** | MobiHop 与 `mobihop-rd-companion` 为 `AGPL-3.0-only`；`plugins/remote-desktop/deny.toml` 明确禁止引入 `GPL` / `LGPL` / `MPL` / `SSPL` 依赖 crate 且禁止随包分发受限编解码器二进制。`foundation-sunshine` 为 `GPL-3.0`。**严禁直接复制粘贴其 C++/HLSL 源码**；仅借鉴其公开架构设计、Win32/DXGI/DisplayConfig/ITU-R/SMPTE 标准算法与驱动公开 IOCTL 契约，以 Rust + 自研 HLSL Clean-Room 实现；硬件编码器（`nvEncodeAPI64.dll`、`amfrt64.dll` 等）仅通过运行时动态加载调用系统驱动 DLL。 | `plugins/remote-desktop/deny.toml`、`plugins/remote-desktop/companion/Cargo.toml` |
| **Session 0 延迟加载纪律**   | `mobihop-rd-host.exe` 可能先在 Windows Session 0 服务会话拉起再跳入交互会话，新增任何 D3D11/D3DCompiler/Direct2D/User32/Shell/Audio/Pointer DLL 依赖必须遵守 `/DELAYLOAD` 或运行时 `LoadLibraryW` / `GetProcAddress`，防止 Session 0 启动即失败。                                                                                                                                                                             | `plugins/remote-desktop/companion/build.rs`                                      |
| **零默认内核驱动捆绑**          | MobiHop 安装包默认不强装第三方内核驱动（虚拟显示器、虚拟手柄、虚拟鼠标、usbip-win2 等）；可选驱动生态仅作**只读探测 + 外部组件引导 + 按需适配**，未安装时必须有干净的纯用户态降级路径。                                                                                                                                                                                                                                                                           | `plugins/remote-desktop/companion/src/peripherals.rs`                            |
| **产品交互「简单优先」**         | 不向 MobiHop 快速面板 `/gui` 倾倒复杂编码/色彩参数；高级项收口在远程桌面插件设置或查看器画质菜单中；禁止多处双写同一配置项；热生效与需重启项如实标注；不支持的能力必须禁用并诚实提示，绝不留假开关。                                                                                                                                                                                                                                                                          | `AGENTS.md`                                                                      |

***

## 2. 远程桌面插件全景代码审计报告（P0 / P1 / P2 全量核实）

以下缺陷均经逐行核对源码并交叉验证调用链路确认（已去重归并），共确认 **P0 级 13 项**、**P1 级 22 项**、**P2 级 11 项** 及 **产品原则违背 3 项**。

> 注：HDR 专属的 7 项链路缺陷单列于 [第 3 章](#3-hdr-失效根因诊断与端到端重构方案开启黑屏--不开一片发白)，不与本章重复计数。

### 2.1 P0 级 — 致命安全漏洞 / 必现崩溃 / 宿主机锁死 / 核心流程阻断（13 项）

| 编号        | 所属子域                  | 精确代码位置                                                                                                                                                                                                                                              | 缺陷机理与影响                                                                                                                                                                                                                                                                                                                                                                                                                                           | 修复要点                                                                                                                                                                                                                            |
| --------- | --------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **P0-1**  | 安全 / 任意文件写入           | `plugins/remote-desktop/companion/src/viewer.rs:1389-1438`                                                                                                                                                                                          | **原生查看器接收** **`FileDownloadChunk`** **存在任意路径写入（Path Traversal / 绝对路径覆写 / 未请求推送）**：注释误信「文件名已在 Host 侧校验」，未调用 `sanitize_filename`，直接执行 `dir.join(&name)`（Rust `Path::join` 遇到 `C:\...` 或 UNC 路径直接丢弃 `dir`，`..\..\` 直接穿越至启动目录）；且不核对 `transfer_id` 是否由本地发起、不限 `offset`/大小、忽略 `sha256`、`eof` 后直接写入系统剪贴板。恶意/失陷被控端可静默向主控端任意路径落盘文件。                                                                                                                        | 接收端强制调用 `sanitize_filename` + `canonicalize` 校验父目录严格等于 `download_dir()`；仅接收本地登记的 `active_downloads`（或受控授权的剪贴板同步，且 `watch_only` 禁落盘）；限制 `offset`/总大小，先写 `.part`、强制校验 `sha256` 后原子重命名，磁盘 I/O 移入 `spawn_blocking`。                 |
| **P0-2**  | 安全 / 权限隔离失效           | `plugins/remote-desktop/companion/src/host.rs:1846-1937, 1943-1960, 2422-2442, 2512-2521, 2570-2662, 2666-2749`                                                                                                                                     | **`watch_only`** **/ 仅观看会话越权窃取宿主机剪贴板与收件箱，撤权后仍可完成上传**：`clip_poll.tick()`（L1846-1937）完全未检查 `session_control`，每 600ms 将宿主机复制的文本（含密码）与 ≤50 MiB 文件整份自动推送给仅观看端（包括桌面墙缩略图）；`ClipboardRequest`、`FileListRequest`、`FileDownloadRequest` 同样漏检 `session_control`；`FileUploadChunk`/`Finish` 未复检 `session_control` 且收回控制权时未取消进行中上传，撤权后仍可落盘并改写宿主机剪贴板。                                                                                                           | 对剪贴板自动推送/拉取、文件列表/下载/上传分块与收尾统一强校验 `session_control`（或拆出独立开关且 `watch_only` 硬禁）；收回控制权时立即取消所有活跃上传与下载任务并清理 `.part`。                                                                                                                  |
| **P0-3**  | 安全 / 符号链接逃逸与本地提权      | `plugins/remote-desktop/companion/src/file_transfer.rs:77-101, 184-206, 302-317, 321-352`<br>`plugins/remote-desktop/companion/src/win/session.rs:236-243, 296-297`                                                                                 | **文件传输跟随符号链接/目录联接 +** **`Public\Downloads`** **共享目录叠加 High Integrity 提权**：`open_download` / `begin_upload` / `stage_clipboard_files` 均未拒绝符号链接/NTFS Reparse Point 且未校验 `canonicalize` 在 `root` 内；服务重拉起时 `win/session.rs` 未加载用户环境块导致继承 `systemprofile`，`default_inbox_dir()` 回退至全体用户可写的 `%PUBLIC%\Downloads\MobiHop-Inbox`（非 Windows 回退 `/tmp/MobiHop-Inbox`），而子进程被 `win/session.rs:241` 提为 High Integrity——本地低权用户预置 Junction/Symlink 即可诱发高权读写任意文件。 | 校验 `root` 与目标均非符号链接/Reparse Point（Unix `O_NOFOLLOW`，Windows `FILE_FLAG_OPEN_REPARSE_POINT` + 句柄路径校验）；`win/session.rs` 使用 `CreateEnvironmentBlock` 恢复真实用户环境，禁止在公共目录以固定名建共享收件箱。                                                   |
| **P0-4**  | 安全 / 本地控制劫持           | `plugins/remote-desktop/companion/src/viewer.rs:1922-1994, 2005-2299, 2568-2594`                                                                                                                                                                    | **Web 查看器本地服务仅凭 URL Query 撤防 CSP 与 Origin + 缺失** **`Host`** **校验（DNS Rebinding + 沙箱** **`Origin: null`** **劫持完整控制会话）**：`GET /` 不验 `Host` 头即下发 `LOCAL_TOKEN`；`page_csp` 仅看 `?embed=1` 即撤掉 `frame-ancestors 'none'`；`ws_origin_allowed` 仅看 `?preview=1` 即放行 `Origin: null`，完全未绑定服务端真实 `preview`/`watch_only` 标志，认证后 `read_task` 仍放行全部输入/系统动作。                                                                                                       | 将服务端权威 `preview: bool` / `watch_only: bool` 传入 `run_local_server`；仅真预览会话允许省略 `frame-ancestors` 与 `Origin: null` 且服务端硬拒控制类消息；所有本地 HTTP/WS 路由严格校 `Host == 127.0.0.1:<port>`。                                                      |
| **P0-5**  | 宿主机锁死 / Windows 隐私锁   | `plugins/remote-desktop/companion/src/win/privacy.rs:708-729`<br>`plugins/remote-desktop/companion/src/host.rs:1958, 2274, 2286, 3156`                                                                                                              | **`BlockInput(TRUE)`** **在 Tokio 多线程池上调用，跨线程解锁静默失败导致被控机键鼠永久锁死**：Windows `NtUserBlockInput` 强制要求同线程解锁；经过 `.await` 后取消锁定/收回权限/断线析构大概率调度到另一工作线程，调用 `BlockInput(0)` 返回失败 `0`，而 `win/privacy.rs:721-722` 直接 `return Ok(())` 吞错；工作线程不退出导致系统不自动解锁，被控机键鼠彻底锁死。                                                                                                                                                                                             | 为输入锁建立专属 OS 线程（或并入隐私屏窗口消息线程），保证加锁与解锁严格同线程执行，Drop 时终止该线程以触发系统自动解锁兜底；解锁返回 `0` 必须记录错误。                                                                                                                                             |
| **P0-6**  | 宿主机锁死 / 紧急逃生失效        | `plugins/remote-desktop/companion/src/win/privacy.rs:581-600, 708-729`                                                                                                                                                                              | **隐私屏本地紧急热键** **`Ctrl+Alt+Shift+P`** **被** **`BlockInput(TRUE)`** **完全拦截且状态失同步**：同时开启隐私屏与锁定键鼠时，`BlockInput` 阻断物理键盘，`WM_HOTKEY` 永不触发；且 `RegisterHotKey` 失败未检查返回值；仅通过热键退出黑屏时未联动解除键鼠锁，也未通知 `host.rs` 上报 `PrivacyState`。                                                                                                                                                                                                                              | 禁止在 `BlockInput(TRUE)` 开启时宣称热键逃生；改用带紧急组合键白名单的低级钩子（配合会话心跳看门狗自动释放）或在 `Ctrl+Alt+Del` / 桌面切换时联动关闭隐私屏并推送 `PrivacyState`。                                                                                                             |
| **P0-7**  | 必现崩溃 / Windows 手柄 FFI | `plugins/remote-desktop/companion/src/gamepad.rs:198-212, 239-248, 300-352, 377-389`<br>`plugins/remote-desktop/companion/src/host.rs:1814`                                                                                                         | **Windows** **`ViGEmClient.dll`** **FFI 原型全部错误 + 错误码判定反转，装有 ViGEmBus 的主机任意查看器连入即** **`0xC0000005`** **崩溃**：漏调 `vigem_alloc`，把 `vigem_connect(client)` 写成 `(1, &mut client)` 解引用 `0x1`；把 4 参回调 `vigem_target_x360_register_notification` 误当 2 参 `auto_submit(target, true)` 调用导致随机地址跳转；`vigem_target_x360_update` 漏传 `client` 并展开 7 个标量；`vigem_target_add` 多传 1 参；错误判断 `rc < 0x20000000` 与 ViGEm 失败码 `0xE000xxxx` 完全反转。                            | 严格对照 `ViGEm/Client.h` 重写全部原型（`vigem_alloc`/`vigem_free`、`#[repr(C)] XusbReport`、移除误用的 `register_notification`、`rc != VIGEM_ERROR_NONE`）；改为收到 `GamepadInput` 且有控制权时按需惰性初始化。                                                      |
| **P0-8**  | 必现崩溃 / Linux 手柄 ABI   | `plugins/remote-desktop/companion/src/gamepad.rs:493-572, 584-754`                                                                                                                                                                                  | **Linux** **`uinput`** **结构体尺寸错位、位移溢出 Panic（`1u16 << 240`）与按键全错乱**：`BTN_DPAD_UP - BTN_SOUTH = 240` 对 `u16` 左移在 debug 必 panic、release 错映射到 ABXY；`input_event` 写成 20 字节（64 位 Linux 应为 24 字节，`write` 必报 `EINVAL`）；`UI_DEV_SETUP` 忽略旧 `absmax/absmin` 且漏注册 `ABS_HAT0X/Y`；`OpenOptions` 拼出非法 `O_WRONLY \| O_RDWR = 3`；`release()` 不归零摇杆与 HAT。                                                                                                          | 改用标准 24 字节 `libc::input_event`、`.read(true).write(true)` 与 `UI_ABS_SETUP`；`bits_from_u32` 与 `set_keys` 统一连续索引；`release()` 复位全部摇杆与 HAT 轴。                                                                                        |
| **P0-9**  | 必现崩溃 / macOS 认证 FFI   | `plugins/remote-desktop/companion/src/macos/device_account.rs:27-52, 105-107, 159-272`                                                                                                                                                              | **macOS OpenDirectory 认证调用虚构符号、参数错位、丢弃用户名并** **`free()`** **Rust 内存与只读常量**：不存在 `ODSessionVerifyPassword` 符号；`ODSessionCreate`（实为 3 参）被声明为 6 参并把只读 `CFString` 传作输出 `CFErrorRef*`；`user_cf` 创建后从未传入；把 `NULL`（实为 `kCFAllocatorDefault`）误当 `kCFAllocatorNull` 传给 `CFStringCreateWithBytesNoCopy` 致 `CFRelease` 对 Rust `Vec`/切片/`.rodata` 调用 `free()` 双重释放崩溃；`"PasswordAuth"` 长度写死 11（实为 12）。                                                          | 按 Apple `CFOpenDirectory.h` 重写为 `ODSessionCreate` → `ODNodeCreateWithNodeType` → `ODNodeCopyRecord` → `ODRecordVerifyPassword`；`dlsym` 取真实 `kCFAllocatorNull` 或改用拷贝式 `CFStringCreateWithBytes`；正确 `CFRelease` 所有 CF/OD 对象与错误指针。 |
| **P0-10** | 认证失效与绕过 / Linux PAM   | `plugins/remote-desktop/companion/src/linux/device_account.rs:39-81, 145-209`                                                                                                                                                                       | **Linux PAM 违规调用** **`pam_set_item(PAM_AUTHTOK)`** **致恒败，缺** **`pam_acct_mgmt`** **放行过期/禁用账号，且缺 NUL 检查**：Linux-PAM 禁止应用层写 `PAM_AUTHTOK`（返回 `PAM_BAD_ITEM`），且 `no_conversation` 拒绝 `pam_unix` 口令对话；跳过 `pam_acct_mgmt` 会放行已过期/锁定/被禁登录的系统账号；`PamResponse` 缺 `resp_retcode` 字段；未拒 `\0` 存在空口令截断风险。                                                                                                                                                     | 补全 `PamResponse` 字段，通过 `PamConv.conv` 响应 `PAM_PROMPT_ECHO_OFF`（`calloc`/`strdup` 移交 libpam）并删除应用层 `pam_set_item`；`pam_authenticate` 后强制调用 `pam_acct_mgmt`；拒绝含 `\0` 的账号与口令。                                                      |
| **P0-11** | 堆越界与死流 / macOS 采屏与音频  | `plugins/remote-desktop/companion/src/macos/screen.rs:152-173, 205-252, 302-329`<br>`plugins/remote-desktop/companion/src/macos/audio.rs:80-153, 170-267`                                                                                           | **macOS** **`grab_display_cg`** **行步幅越界读 + Retina 2× 区域每帧翻倍；`AudioQueue`** **0 字节预入队死流 + 数据竞争**：`grab_display_cg` 只判 `len < iw*ih*4` 未按 `bpr` 与负长度校验，且将 Retina 2× 像素尺寸回填作下一帧逻辑点尺寸致每帧倍增；`AudioQueue` 预入队 `audio_data_byte_size = 0` 失败致全程无声，并在注册回调后并发修改 `PlayerState` 构成数据竞争。                                                                                                                                                                      | `grab_display_cg` 严格校验 `raw_len >= 0`、`bpr >= iw*4`、`(ih-1)*bpr + iw*4 <= len` 及像素格式，分离点/像素尺寸；`AudioQueue` 预填静音 4800B 入队，用 `VecDeque` 消除回调分配与数据竞争，主线程同步返回初始化结果。                                                                 |
| **P0-12** | 前端阻断 / 鉴权回退失效         | `plugins/remote-desktop/plugin/ui/app.js:518-558`                                                                                                                                                                                                   | **`openPeerViewer`** **`catch`** **块引用** **`try`** **内块级变量** **`const cred`** **必抛** **`ReferenceError`**：任何建连失败（超时、`mesh_trust_rejected`、密码错、忙线）在 L551 访问 `cred` 直接抛未捕获异常——页面永久停在「正在连接…」，错误原因全被吞掉，且 `state.credFor = ip` 永不执行，**密码/系统账号回退凭据框彻底失效**。                                                                                                                                                                                              | 将 `const cred` 提升至 `try` 之前；在置 `state.busyKey` 后立即 `renderDevices()` 以便「取消连接」按钮即时可见。                                                                                                                                            |
| **P0-13** | 策略漂移与强制重启 / 设置与巡检     | `plugins/remote-desktop/plugin/ui/index.html:299-300`<br>`plugins/remote-desktop/plugin/ui/app.js:287-291, 413-419, 1280-1283, 1527-1560`<br>`plugins/remote-desktop/companion/src/host.rs:561-592`<br>`crates/mhop-rpc/src/plugin_ui.rs:1514-1698` | **设置页伪热更新 + 宿主 15s 巡检强拉已手动停止的被控 + 中继节点被纳入免密白名单**：① 文案宣称鉴权热更新，实际 `restrict_direct`/`auth_password`/`auth_account` 从未更新到运行中 Host（切限制直控后既无密码又不提示重启、恢复免密后仍拒连），且活跃会话守卫禁用了「保存设置」使可改的画质预设也无法保存；② `mhop-rpc` 每 15s 巡检见 `!host_running` 就强行 `desktop_host_start` 覆盖用户手动停止，且漏传 `auth_password` 与 `prevent_sleep`；③ `plugin_ui.rs:1556` 与 `app.js:287` 的 `trustedPeerVips` 均未过滤中继节点（`is_relay`），且双端因离线/双栈口径不同每 8s/15s 互相覆写。                                  | Companion 支持鉴权参数热更新（或在需重启项变更时显式弹出「重启被控生效」按钮）；活跃会话期允许单独保存 `default_preset`；引入 `manuallyStopped` 状态使 15s 巡检不覆盖手动停机；补齐 `auth_password` / `prevent_sleep`；双端统一过滤 `!is_self && !is_relay` 并对齐 `trustedPeerVips` 口径。                  |

***

### 2.2 P1 级 — 高危安全边界 / 崩溃 Panic / 严重状态漂移与资源泄漏（22 项）

| 编号        | 所属子域                                        | 精确代码位置                                                                                                                                                                                                                                                                                                                                                        | 缺陷与影响                                                                                                                                                                                                                                                                                                                                                                                                                                         | 修复要点                                                                                                                                                                                                                             |
| --------- | ------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **P1-1**  | 安全 / ConsentPanel 与本地 HTTP DoS              | `plugins/remote-desktop/companion/src/consent.rs:83-168, 211-253`<br>`plugins/remote-desktop/companion/src/viewer.rs:1911-1921, 2415-2457`                                                                                                                                                                                                                    | `ConsentPanel` 缺失 `Host` 头与 `/api/state` 同源校验（DNS Rebinding 可窃取邀请串）；`ConsentPanel` 与 Viewer 本地 HTTP 均为单任务串行接受且请求头循环无超时/无行长上限，发半条请求即永久冻死同意面板与查看器服务或致 OOM。                                                                                                                                                                                                                                                                                      | 严格校验 `Host == 127.0.0.1:<port>` 与 Fetch Metadata；全请求头读取加统一 3s 超时与 8 KiB 行/32 KiB 总头上限；`ConsentPanel` 用带并发上限的 `tokio::spawn` 处理请求。                                                                                                |
| **P1-2**  | 安全 / 直连 TOFU MITM                           | `plugins/remote-desktop/companion/src/viewer.rs:618-670, 804-808`<br>`plugins/remote-desktop/companion/src/transport.rs:115-132, 367-438`<br>`plugins/remote-desktop/companion/src/host.rs:807`                                                                                                                                                               | 直连模式无条件信任任意自签证书（Host 每次重启重建临时证书，无持久化指纹与首次确认），`Hello` 立即明文发出访问密码或系统账号口令，且不限制目标必须为 Mesh VIP，在非 Mesh 路径易遭主动 MITM 窃取 OS 密码。                                                                                                                                                                                                                                                                                                                       | 常驻直连 Host 持久化身份证书（或锚定 MobiHop 节点公钥），Viewer 持久化 known-hosts SPKI Pin，指纹突变前拒绝发送凭据；非 Mesh VIP 目标强警告或禁发 OS 账号。                                                                                                                       |
| **P1-3**  | 安全 / 认证前踢人与串行阻塞                             | `plugins/remote-desktop/companion/src/host.rs:756, 1014-1049, 1077-1101, 1142-1148, 1271-1272`<br>`plugins/remote-desktop/companion/src/transport.rs:271-291`                                                                                                                                                                                                 | **认证前即按源 IP 踢断活跃会话**（未认证连接可 DoS 同 IP 合法会话）；主 accept 循环串行等 `Hello`(5s)、错密退避(1.5s)及同步阻塞 OS 登录（`LogonUserW`/PAM），堵死全站接入；QUIC 入站握手任务无并发上限且鉴权前即启 5 个泵任务。                                                                                                                                                                                                                                                                                           | 同 IP 抢占移至 `Hello` 认证通过后；握手/退避/`spawn_blocking` 鉴权移入带 `Semaphore` 并发上限与短超时的独立任务，鉴权通过后再启泵占位。                                                                                                                                       |
| **P1-4**  | 安全 / iframe `postMessage` 与 `/stop` 令牌      | `plugins/remote-desktop/plugin/ui/app.js:116-118, 460-464, 1719-1746`<br>`plugins/remote-desktop/companion/assets/viewer.html:1319-1323`<br>`plugins/remote-desktop/companion/src/viewer.rs:1994, 2304-2348`                                                                                                                                                  | `app.js` 用 `postMessage(..., "*")` 发送明文密码/账号/协助码且不校验父窗 `event.origin`；`viewer.html` 将 `LOCAL_TOKEN` 放在 `/stop?token=` 查询串中，且 WS 认证后 `local_token` 立即被清零并阻塞 accept 循环，导致 `/stop` 永远不可达（或恒 403）。                                                                                                                                                                                                                                                | 握手时校验并锁定父窗回环/Tauri Origin 后定向 `postMessage`；`/stop` 使用独立 `stop_token` 通过 POST Body 传递并验 `Origin`，并与 WS 并发响应。                                                                                                                     |
| **P1-5**  | 崩溃 / FEC 恢复越界 Panic                         | `plugins/remote-desktop/companion/src/frag.rs:445-519`（L452/463/494）<br>`plugins/remote-desktop/companion/src/transport.rs:786`                                                                                                                                                                                                                               | `frag.rs` 在恢复 1/2 片丢失时直接裸下标 `rec[j] ^= *b` / `acc[j]` / `p1[j]`，未校验校验片与数据片长度一致。对端发送 1 片短校验数据报即可触发数组越界 panic 杀死 QUIC datagram 接收任务。                                                                                                                                                                                                                                                                                                            | 恢复前验证 `p0`/`p1` 长度 `>=` 组内最大数据片且 `p0.len() == p1.len()`，或统一改安全切片访问。                                                                                                                                                              |
| **P1-6**  | 崩溃 / UTF-8 切片 Panic                         | `plugins/remote-desktop/companion/src/audit.rs:118-128`（L124）<br>`plugins/remote-desktop/companion/src/host.rs:2363, 2402, 2980, 3179`                                                                                                                                                                                                                        | `sanitize_text` 直接 `&trimmed[..256]` 切片，遇到超 256 字节的中文错误或远端 `Stop { reason }` 有 2/3 概率触发 UTF-8 边界 panic——若在会话中途触发，将跳过 `release_all()` 与 `active_viewer = false` 清理，Host 永久锁死在 `session_busy`。                                                                                                                                                                                                                                                  | 改用 `floor_char_boundary(256)`（或按 `char_indices` 截断）。                                                                                                                                                                             |
| **P1-7**  | 崩溃 / 开机 60s 内时间下溢 Panic                     | `plugins/remote-desktop/companion/src/abr.rs:64-65, 642-643, 680-681`<br>`plugins/remote-desktop/companion/src/host.rs:1771`                                                                                                                                                                                                                                  | 系统刚开机 60 秒内（服务自启常见场景），单调时钟 `Instant::now() - Duration::from_secs(60)` 触发下溢 panic 直接崩掉会话/进程。                                                                                                                                                                                                                                                                                                                                                   | 改为 `Option<Instant>` 初始 `None` 或 `checked_sub`。                                                                                                                                                                                  |
| **P1-8**  | 传输 / TCP 握手被 250ms 取消 & 视频背压死锁              | `plugins/remote-desktop/companion/src/transport.rs:338-351, 636-640, 702-768, 806-854, 1020-1111`<br>`plugins/remote-desktop/companion/src/host.rs:996-999`                                                                                                                                                                                                   | ① `Listener::Tcp::accept` 将 TLS 握手放在 `accept()` 内，被 Host 250ms `select!` 反复取消打断；② `SingleUniStream` 写超时弃流未 `reset(0)`、未置 `awaiting_keyframe` 且丢弃同批剩余帧不计错；③ QUIC 单向流接收串行无超时读，抵消 `PerFrameCancelableStream` 且可被 4 MiB 假头卡死；④ TCP 接收端对 `video_in_tx` 阻塞 `.send().await`，视频慢消费直接死锁同一 TCP 上的 `CHAN_CONTROL` 心跳与输入。                                                                                                                                 | `Listener::Tcp` 改后台常驻 `accept_loop` + 超时握手池；`SingleUniStream` 失败显式 `reset(0)` + 置 `awaiting_keyframe` + 校验 `MAX_VIDEO_FRAME_BYTES`；QUIC 单向流并发有界带超时读取；TCP 视频接收改非阻塞 `try_send` + 丢帧请求 IDR。                                         |
| **P1-9**  | 传输与死锁 / 哨兵值与 WS 泵阻塞与停止泄漏                    | `plugins/remote-desktop/companion/src/host.rs:1888, 2694`<br>`plugins/remote-desktop/companion/src/viewer.rs:423-433, 1558, 1744-1768, 2005-2328`                                                                                                                                                                                                             | ① Host 文件下载/剪贴板推送写 `qdelay >= 80` 漏排除 `QUEUE_DELAY_UNSET (u32::MAX)`，首帧发出前或锁屏期永久死等；② Viewer `pump` 在 `FileDownloadChunk` 上阻塞 `ws_stat_tx.send().await`（容量仅 8），浏览器未连 WS 即死锁整个远端连接；③ `ViewerHandle::stop()` 直接 `task.abort()` 跳过清理，致 WS `read_task` 泄漏并持有 `ctrl_tx`，Host 滞留僵尸会话 45 秒。                                                                                                                                                           | 补 `qd != QUEUE_DELAY_UNSET`；`FileDownloadChunk` 走独立有界非阻塞通道或监听 `stop`；`read_task`/`pump` 用 RAII Drop Guard 取消且 `ws_read_frame` `select!` 监听 `stop`，`stop()` 优雅发 `ReleaseAll`+`Stop`。                                              |
| **P1-10** | 流控 / ABR 算法多处缺陷                             | `plugins/remote-desktop/companion/src/abr.rs:626-631, 912-935, 956-962, 1091-1101`<br>`plugins/remote-desktop/companion/src/host.rs:2964-2966, 3026`                                                                                                                                                                                                          | ① `retry_backoff` 方向写反（`up >= idx` 应为 `up <= idx`），导致高档位绕过冷却泵振而低档位恢复被锁死；② 2s 上报的 `viewer_rtt_ms` 被每 250ms 重复喂入 8 次，单次抖动 1.75s 内连降 4 档暴跌至 0.41× 且永不过期；③ `for_target_with_source` 只比 `W*H*FPS` 不限单维度，1080p 源选 `2k30` 会被降成 `720p120`；④ `fps_cap` 无 `queue_delay_ms` 时降帧后永不恢复。                                                                                                                                                                    | 修正 `up <= idx` 与 `last_tier_change`；仅消费新/有效期内 RTT 样本；选档同时约束 `p.width <= w && p.height <= h && p.fps <= fps`；允许稳定低 RTT 时同步恢复 `fps_cap`。                                                                                           |
| **P1-11** | 状态漂移 / 持久化回滚与原生开关假态                         | `plugins/remote-desktop/companion/src/lib.rs:211-231, 1326-1343`<br>`plugins/remote-desktop/companion/src/win/viewer.rs:2168-2270, 3778, 4635, 4848-4888, 5453-5481`<br>`plugins/remote-desktop/companion/src/viewer.rs:1314-1347, 1503`                                                                                                                      | ① `desktop_host_settings_update` 漏持久化 `allowAssist`/`allowPowerActions`/`trustedPeerVips`，重启后已撤销策略复活（且 `persist_host_autostart_to` 误查不存在的 `authMode`）；② 原生会话吞掉 `PrivacyState` / `ActionResult`、不回写 `abr`/`pixel_format`/`display`；③ 失焦/释放键鼠时悄悄杀掉麦克风采集线程却不复位 `mic_en` 也不通知 Host；④ 全局 `PLAYER_MUTED`/`PLAYER_VOLUME_PERCENT` 跨会话污染且启动不应用保存音量；⑤ 原生菜单分辨率跟随与固定档位勾选冲突。                                                                              | 热更新全字段同步落盘并修正 `allowMeshTrust` 判断；所有控制回执全量同步至 `NativeViewerMetrics` 并驱动 UI；失焦不静默杀麦（或同步状态与发 `MicControl`）；音量/静音改为按会话实例持有；分辨率跟随与固定档位互斥勾选。                                                                                          |
| **P1-12** | 输入 / 原生相对鼠标失效 & 键盘钩子多窗冲突                    | `plugins/remote-desktop/companion/src/win/viewer.rs:108-164, 2292-2299, 2546, 3940-3948, 4090-4098, 4364-4414, 4464-4474`                                                                                                                                                                                                                                     | ① **相对鼠标（游戏模式）必败**：`RegisterRawInputDevices` 传 `RIDEV_CAPTUREMOUSE` 却缺 `RIDEV_NOLEGACY`，Win32 直接返回 `ERROR_INVALID_PARAMETER` 被吞错，本地光标已隐藏且绝对移动已屏蔽致鼠标彻底失灵；「Esc 退出」未实现且按钮按下仍发绝对坐标瞬移；② **`WH_KEYBOARD_LL`** **全局单槽静态量**：多窗口时互相覆盖/双倍注入，关闭窗 1 清空窗 2；撤权不更新钩子致本机与远端快捷键双失效；无 RAII Drop 守卫，panic 后全局钩子卡死系统按键。                                                                                                                                           | 移除非法 `RIDEV_CAPTUREMOUSE`（改 `dwFlags: 0` + `ClipCursor`），检查返回值并实现 `Esc`/失焦/关窗退出，相对模式按钮按下不发绝对坐标；改进程级单钩子 + `HWND` 状态表 + RAII Drop 守卫 + 权限变更同步 + 已按 `vk` 配对跟踪。                                                                      |
| **P1-13** | 文件与剪贴板 / 磁盘耗尽、并发竞态与阻塞                       | `plugins/remote-desktop/companion/src/file_transfer.rs:32-74, 111-393`<br>`plugins/remote-desktop/companion/src/win/viewer.rs:4478-4550, 5256-5279`<br>`plugins/remote-desktop/companion/assets/viewer.html:1791-1939, 2401-2449`                                                                                                                             | ① `FileTransferManager` 无 `Drop`（断线残留 `.part`）、复用 `transfer_id` 绕过并发上限、同名并发踩踏同一 `{safe_name}.part`、漏拒尾部 `.`、999 重名后静默覆写、无总容量配额且同步 512 MiB SHA-256 阻塞 2 线程 Tokio；② 原生上传先整文件 `fs::read` 进内存再检 512 MiB 易 OOM，多文件拖拽争抢单槽 `upload_ack` 且 `FileUploadFinish` 用 `try_send` 静默丢失；③ Web 查看器 `keydown` 漏豁免 `TEXTAREA` 致剪贴板文本框无法打字且 `preventDefault` 阻断 `Ctrl+V` 粘贴传文件，画布拖拽未拦截致浏览器跳转断连，下载未校验 `sha256`；④ 原生 `clip_poll` 在只读模式外泄主控文本剪贴板且后台窗口静默上传 50 MiB 文件。 | `FileTransferManager` 实现 `Drop`、隔离 `.part` 命名、总容量配额与 `spawn_blocking`；原生上传先 `metadata` 检大小、流式分块、串行队列与 `blocking_send`；Web 豁免 `TEXTAREA`、协调 `Ctrl+V`/画布拖放并校验下载 `sha256`；原生剪贴板同步校验 `allow_control` 与前台策略。                          |
| **P1-14** | 音频 / WASAPI 断流与格式爆音                         | `plugins/remote-desktop/companion/src/win/audio.rs:39-48, 73-88, 224-269, 275-392, 441-636`                                                                                                                                                                                                                                                                   | ① 设备热插拔/切换默认设备后吞掉 `AUDCLNT_E_DEVICE_INVALIDATED` 永久死流；② `ComInitGuard` 遇 `RPC_E_CHANGED_MODE` 仍调 `CoUninitialize` 破坏调用方 STA；③ `WAVE_FORMAT_EXTENSIBLE` 不查 `SubFormat` GUID，将 32-bit 整型当浮点解码产生爆音、丢弃 24-bit；④ `spawn_mic_capture` 不查 `AUDCLNT_BUFFERFLAGS_SILENT` 发送噪声；⑤ 播放端 `while let Ok` 贪婪扔包且截断半帧产生咔哒爆音；⑥ 远程麦直出默认扬声器与回环采集啸叫、受主控静音串扰；启动超时未置 `stop` 泄漏线程。                                                                                     | 修正 `ComInitGuard` 条件释放；捕获 `DEVICE_INVALIDATED` 自动重连；解析 `SubFormat` 支持 24/32-bit PCM；检查静音标志；用 `VecDeque` 替换贪婪丢包；解耦麦克风播放状态并支持选择虚拟音频设备（如 VB-Cable）。                                                                                 |
| **P1-15** | Windows 认证 / 枚举、绕过锁定与 UPN 失败                | `plugins/remote-desktop/companion/src/win/device_account.rs:70-135`<br>`plugins/remote-desktop/companion/src/device_account.rs:60-119`<br>`plugins/remote-desktop/companion/src/host.rs:721-787`                                                                                                                                                              | `map_win32_error` 遗漏 `1909`（锁定）/`1793`（过期）/`1327`/`1328`/`1329`/`1385` 归为 `Backend` 造成账号枚举并绕过失败计数（且 `1219` 写错）；未拒 `\0` 截断；UPN `user@domain` 被拆错致微软账号/Entra ID 登录失败；固定 60s 锁定无指数退避且全 IP 共享计数可 DoS，全程无脱敏暴力审计。                                                                                                                                                                                                                                   | 统一上述错误码为 `InvalidCredentials`、修 `1311`；拒 `\0`；UPN 传完整 `user@domain` + `lpszDomain = NULL`；按源 IP + 全局指数退避 + `spawn_blocking` + 脱敏失败审计。                                                                                            |
| **P1-16** | Windows 会话 / UB、提权与句柄泄漏                     | `plugins/remote-desktop/companion/src/win/session.rs:69-100, 109-203, 232-382`                                                                                                                                                                                                                                                                                | `enable_all_token_groups` 存在 1 字节对齐 `Vec<u8>` 强转 UB、硬编码偏移 `.add(8)` 32 位越界；`raise_token_integrity_high` 无条件把普通用户提为 High Integrity、`Attributes=0`、长度漏加 `GetLengthSid` 且泄漏 `PSID`；`find_interactive_session` 空指针 `from_raw_parts` UB；`relaunch_in_interactive_session` 用 `File::from_raw_handle(GetStdHandle)` 误关父进程标准句柄、泄漏令牌/管道/桌面句柄且未用 `CreateEnvironmentBlock`。                                                                              | 用对齐缓冲 + 边界校验 + RAII 句柄 + `LocalFree`；改用 `CreateEnvironmentBlock`；标准句柄用 `BorrowedHandle`；提权改为受控 UIAccess / `TokenLinkedToken` 而非强改普通用户完整性。                                                                                        |
| **P1-17** | 宿主边界 / 环境变量白名单过严                            | `crates/mhop-plugin-runtime/src/native.rs:269-285`<br>`plugins/remote-desktop/companion/src/viewer.rs:106-143, 1090-1109`<br>`plugins/remote-desktop/companion/src/file_transfer.rs:77-101`                                                                                                                                                                   | `direct_companion_command` 在 Windows `env_clear()` 后仅留 5 个变量，清除了 `USERPROFILE`/`PUBLIC`/`ProgramFiles`/`ProgramFiles(x86)`/`PATH`，导致下载/截图/收件箱静默落入 `%TEMP%`（与 UI 文案「下载\MobiHop」不符），且 Edge/Chrome `--app` 查找全部失败。                                                                                                                                                                                                                               | Windows 最小白名单补入 `USERPROFILE`、`PUBLIC`、`ProgramFiles`、`ProgramFiles(x86)`、`ProgramData`（并辅以 Win32 `SHGetKnownFolderPath`）。                                                                                                       |
| **P1-18** | UI 与 DPI / 多屏缩放错位与 IPv6 断裂                  | `plugins/remote-desktop/companion/src/win/viewer.rs:3595, 5302-5317`<br>`plugins/remote-desktop/companion/src/win/viewer_ui.rs:380-393`<br>`plugins/remote-desktop/companion/src/win/viewer_status.rs:231-255`<br>`plugins/remote-desktop/plugin/ui/app.js:300, 602-621, 1078, 1173, 1323, 1755`                                                              | ① `WM_DPICHANGED` 不更新 `panel_scale`/`toolbar_h_px`/D2D DPI，跨缩放屏拖动后菜单点击错位；渲染线程尺寸变更重置 `scale_mode=0, zoom=100`；状态窗高 DPI 下固定 `640×300` 物理像素致重叠截断；Web 查看器换分辨率未调 `applyZoom()`；② `app.js` 用 `.startsWith(ip + ":")` / `.split(":")[0]` 处理地址致 IPv6 全线错乱；设备页电源动作写死 `mesh_trusted` 无密码回退；收藏失败无回滚；`pagehide` 异步关墙预览易泄漏。                                                                                                                                | `WM_DPICHANGED` 同步刷新 DPI 与 D2D；`RenderShared` 保留缩放模式；状态窗按 DPI 缩放；统一 `[ipv6]:port` 解析器、电源动作复用凭据回退、保存失败回滚与预览会话随 WS 断开自动回收。                                                                                                         |
| **P1-19** | 诊断工具 / 生产 RPC 篡改令牌与 UB                      | `plugins/remote-desktop/companion/src/lib.rs:1591-1962`<br>`plugins/remote-desktop/companion/src/host.rs:240-268`                                                                                                                                                                                                                                             | 生产暴露的 `desktop_token_probe` 会调用 `AdjustTokenGroups` 永久篡改进程令牌并强制移动鼠标，且存在未对齐 `Vec<u8>` 强转 UB、硬编码偏移与 `LocalFree` 泄漏；`desktop_input_selftest` 拉起双 PowerShell 进程写硬编码 `%ProgramData%\MobiHop\...`（符号链接风险）并阻塞 >9s 超出 5s RPC 超时。                                                                                                                                                                                                                      | 移除生产环境的令牌修改与 PowerShell 子进程拉起（仅保留安全只读诊断或调试编译开关），用对齐 `Vec<u64>` + 边界检查 + `LocalFree` 修复所有 `GetTokenInformation` unsafe。                                                                                                           |
| **P1-20** | Windows 剪贴板与输入 / 句柄泄漏与阻塞                    | `plugins/remote-desktop/companion/src/clipboard.rs:391-408, 452-465`<br>`plugins/remote-desktop/companion/src/win/input.rs:144-190, 283-295, 567-670, 697-700`                                                                                                                                                                                                | `clipboard.rs` `OpenInputDesktop` 泄漏 `HDESK`、锁屏期误绑 `Winlogon` 桌面永不恢复、缺 `GlobalSize` 存在越界读；`win/input.rs` `THREAD_DESKTOP` 线程退出泄漏 `HDESK`、过度请求 `DESKTOP_ALL_ACCESS`、每 2s 在异步主循环中同步跑完整 DXGI COM 枚举阻塞心跳与音频，`shutdown.exe` 依赖被清空的 `SystemRoot`。                                                                                                                                                                                                   | 统一 RAII `ThreadDesktopGuard`（最小桌面权限 + 仅附着 `Default`）；剪贴板加 `GlobalSize` 上界；定期 DXGI 刷新迁至后台线程；用 `GetSystemDirectoryW` 定位 `shutdown.exe`。                                                                                            |
| **P1-21** | Linux 后端 / X11 杀进程、GStreamer 错帧与 `parec` 挂死 | `plugins/remote-desktop/companion/src/linux/x11.rs:384-426`<br>`plugins/remote-desktop/companion/src/linux/encode.rs:110-156, 201-235, 290-332, 406-423, 563-581`<br>`plugins/remote-desktop/companion/src/linux/audio.rs:16-188`<br>`plugins/remote-desktop/companion/src/linux/input.rs:124-144`<br>`plugins/remote-desktop/companion/src/power.rs:161-205` | ① X11 `XGetImage` 无 `XSetErrorHandler`，切分辨率/热插拔 `BadMatch` 直接 `exit(1)` 杀进程；② GStreamer `Yuv444` 传 `nv12` 解析器却喂 `3*W*H`（2× 错帧）、`P010` caps 名错（应为 `P010_10LE`）、`scanned` 不扣减致切片越界 panic、`PPS` 永远为 `None`；③ `parec` 静音挂起时 `read_exact` 永不响应 `stop` 致进程泄漏，麦克风启动错被吞；④ X11 输入不跟随多屏切换；⑤ `systemd-inhibit` 异常退出后孤儿化致永不休眠；⑥ Linux/macOS 剪贴板子进程无超时阻塞 Tokio 且 `file://remotehost` 误转本地路径。                                                               | 装 `XSetErrorHandler` 转 `AccessLost`；修 GStreamer `y444`/`p010-10le`、`scanned` 扣减与 `sps+pps` 传递；`parec` 停止时主动 `kill()`；多屏输入共享 `active`；`pre_exec(PR_SET_PDEATHSIG)` 或 D-Bus Inhibit fd；剪贴板加超时 + `spawn_blocking` + 仅认本地 `file://`。 |
| **P1-22** | macOS 后端 / VideoToolbox UB、CGEvent 缺陷与防休眠孤儿 | `plugins/remote-desktop/companion/src/macos/encode.rs:184-284, 317-431, 466-520`<br>`plugins/remote-desktop/companion/src/macos/input.rs:23-24, 196-296`<br>`plugins/remote-desktop/companion/src/macos/screen.rs:101-121, 293-301`<br>`plugins/remote-desktop/companion/src/clipboard.rs:767-892`<br>`plugins/remote-desktop/companion/src/power.rs:215-249` | ① VideoToolbox 回调与 `&mut VtEncoder` 构成别名 UB、`CVPixelBufferUnlockBaseAddress` 晚于送编、完全忽略码率/帧率/GOP 且全帧 `pts=0`；② `CGEventInputBackend` 拖拽全失效（总发 `MouseMoved`）、滚轮单位错为 1px 且丢水平滚轮、侧键错映中键、缺修饰键 flags、不跟多屏切换且未知键泄漏 `CGEventSourceRef`；③ `ScreenCapturer::new` 缺 SkyLight 回退、`dlopen` 泄漏、`CGDisplayCreateImageForRect` 在 macOS 15 废弃；④ macOS 读剪贴板 `set the clipboard` 破坏用户剪贴板内容、单文件失效且脚本拼接有语法风险；⑤ `caffeinate` 漏 `-w <pid>` 崩溃后孤儿化。                   | 抽离 `Arc<CallbackShared>` 消 UB、先 Unlock 再送编并配置码率/GOP/真实 PTS；修拖拽/Line 滚轮/侧键/修饰键/RAII `CFRelease`/多屏跟随；`caffeinate` 加 `-w <pid>`；macOS 剪贴板移除写操作并改 `osascript -- argv` 传参；规划迁移 ScreenCaptureKit。                                     |

***

### 2.3 P2 级缺陷（11 项）与 `AGENTS.md` 产品原则核查（3 项）

| 编号        | 位置                                                                                                                                                                                                    | 缺陷概要与修复要点                                                                                                                                                                                                                                                                                                                                |
| --------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **P2-1**  | `plugins/remote-desktop/companion/src/host.rs:2854-2871`                                                                                                                                              | `mrd-mic-bridge` 把有界 `sync_channel(16)` 桥接到无界 `mpsc::channel()` 致限流失效/OOM；播放器应直接消费有界通道。                                                                                                                                                                                                                                                  |
| **P2-2**  | `plugins/remote-desktop/companion/src/transport.rs:161-172, 1010-1080`<br>`plugins/remote-desktop/companion/src/viewer.rs:568`                                                                        | TCP 控制帧接收与 QUIC/TCP 发送序列化缓冲未 `zeroize()`；`DirectAuth` 派生 `#[derive(Debug)]` 有日志泄露口令风险（应手写脱敏 `Debug`）。                                                                                                                                                                                                                                    |
| **P2-3**  | `plugins/remote-desktop/companion/src/frag.rs:253-281, 347-355, 547-606`                                                                                                                              | `push_at` 单次仅吐 1 帧致乱序恢复后静止帧滞留；`ready` 未计入内存预算；`parse()` 未校验 `<= MAX_DATAGRAM` 与校验片 `index % FEC_BLOCK == 0`。                                                                                                                                                                                                                             |
| **P2-4**  | `plugins/remote-desktop/companion/src/host.rs:609-636, 1399, 2013-2077, 2757-2780`<br>`plugins/remote-desktop/companion/src/input.rs:158-224, 266`                                                    | `HostHandle::stop()` 不等推流会话收尾；`InputTracker` 缺 `Drop` 且 `held_keys` 无上限可被恶意键名 DoS；`ShiftRight` 误标 `KEYEVENTF_EXTENDEDKEY`；`SwitchDisplay` 不刷新 ABR 源分辨率与新连接 `Welcome.display`；多处审计记全局权限而非会话权限；音频采集异常退出后 `audio_stop` 未清致无法重启。                                                                                                             |
| **P2-5**  | `plugins/remote-desktop/companion/src/lib.rs:122-140, 349-362, 387, 945-974, 1475-1486, 2076-2095, 2346`<br>`plugins/remote-desktop/companion/src/main.rs:15-49, 104`                                 | IPv6 裸地址 `ip_key` 解析失败；`resolve_mesh_trust_bind` 未拒 `0.0.0.0`/`::`；`power_action_tool` 仅 `sleep(400ms)` 恒返 `ok: true` 吞掉被控拒绝；`open_viewer_tool` 晚于消耗 token 才判重；`admit_viewer_with_role` 误将无控制前台归入预览；`desktop_viewer_connect` schema `required: password` 与 `mesh_trusted` 冲突；`stdin.lines()` 无界读、日志双写且轮转失同步；多处 `.lock().unwrap()` 无毒化恢复。 |
| **P2-6**  | `plugins/remote-desktop/companion/src/audio.rs:97-124, 153-223`<br>`plugins/remote-desktop/companion/src/win/audio.rs:394-435`                                                                        | IMA-ADPCM 每 20ms 复位 `step_index=0` 引发 50Hz 失真；重采样实为最近邻截断且丢小数帧与多声道；`HostMuteGuard` 切换默认设备后原扬声器永久静音（应按 `IMMDevice::GetId` 精确恢复）。                                                                                                                                                                                                           |
| **P2-7**  | `plugins/remote-desktop/companion/src/win/privacy.rs:63-66, 527-579, 638-706`<br>`plugins/remote-desktop/companion/src/privacy.rs:104-181`<br>`plugins/remote-desktop/companion/src/power.rs:128-134` | 隐私屏先 `WS_VISIBLE` 后设 `WDA_EXCLUDEFROMCAPTURE` 致首帧黑闪、`CLASS_REGISTERED` 与 `ACTIVE_MODE` 全局竞态；`SmartYieldBanner` 未接渲染与 `tick()`；`SetThreadExecutionState` 返回 `0` 实为失败被误判成功。                                                                                                                                                                |
| **P2-8**  | `plugins/remote-desktop/companion/src/win/viewer.rs:1463-1518`                                                                                                                                        | 原生 D3D11 截屏拷贝 DXVA 纹理数组描述未复位 `ArraySize = 1` / `MipLevels = 1`，单次 4K 截屏申请 16–32 倍超大 Staging 显存，且截屏用 BT.601 矩阵与渲染 BT.709 不一致。                                                                                                                                                                                                             |
| **P2-9**  | `plugins/remote-desktop/companion/assets/viewer.html:231, 609, 2500-2510`                                                                                                                             | CSS `.touch-bar` 笔误（应为 `#touch-bar`）致触控设备桌面墙缩略图露出虚拟键盘条；断连/撤权未停录屏、未清 `gamepadTimer`/`moveTimer`、未释放指针锁与键盘锁。                                                                                                                                                                                                                               |
| **P2-10** | `plugins/remote-desktop/companion/src/win/viewer.rs:1763-1843, 3768-3889, 4359-4414`                                                                                                                  | 残留大量已弃用的旧 7 页签 GDI 面板死代码字段；原生查看器黑边区域点击未按 `in_dst` 拦截会误点远端屏幕边缘；与 Web 查看器部分工具能力存在不对称（收件箱列表/下载、编码策略选择等）。                                                                                                                                                                                                                                    |
| **P2-11** | `plugins/remote-desktop/plugin/ui/app.js:504-512, 1527-1705`<br>`plugins/remote-desktop/companion/assets/host_panel.html:109-120`<br>`plugins/remote-desktop/companion/src/linux/encode.rs:601-604`   | `app.js` 多处按钮缺 `busyKey` 防重入且协助码输入框发请求前即清空；`host_panel.html` `poll()` 静默吞错无断连反馈；Linux `GstEncoder::request_keyframe` 为空实现且 X11 缺小键盘映射与多格滚轮。                                                                                                                                                                                              |

**对照** **`AGENTS.md`** **产品原则核查（需同步收口）**：

1. **违背「原则 5：禁止双写入口」**：同一组远程桌面配置当前在 WebUI `PluginConfigDialog`、快速面板 `GuiPluginConfig`、插件独立设置页 `app.js` **三处均可写**，前两处绕过热更新与会话守卫，且 `mhop-plugin.toml:74-80` 将内部 JSON 字段 `wall_favorites` 裸露为用户可编辑输入框。应在配置 Schema 支持 `hidden = true`，并在服务端 `PUT /api/v1/plugins/{id}/config` 统一路由热更新或将通用弹窗收敛为「打开插件设置页」。
2. **违背「原则 7：仍需重启的字段写明」与诚实降级**：消除假热更新文案、假 4:4:4/HDR10 开关、假「Esc 退出」提示与错误目录提示。
3. **Web 查看器交互过载**：`viewer.html` 同屏堆叠 3 处全屏按钮、2 处断开、2 处 HUD 开关与 18 预设 + 重复 FPS/码率项，应在整理 HDR 选项时同步合并冗余控件。

***

## 3. HDR 失效根因诊断与端到端重构方案（开启黑屏 / 不开一片发白）

### 3.1 现象背后的 7 大叠加根因（逐行实证）

经过对采集、像素格式转换、硬件编码、会话协商、原生/Web 解码与 D3D11 呈现全链路的逐行审计，当前在开启 Windows HDR 的被控端上出现 **「不开启 HDR → 远程画面一片发白；开启 HDR → 远程画面彻底黑屏」** 并非单一 Bug，而是 **7 处链路断裂叠加** 的必然结果：

#### 现象一：为何「不开启 HDR」时远程画面一片发白 / 过曝？

1. **根因 1 — 采集接口用旧版** **`DuplicateOutput`，强行将 DWM 线性 scRGB FP16 截断进 8-bit BGRA（发白真源）**

   - 位置：`plugins/remote-desktop/companion/src/win/dxgi.rs:639-643`

   - 事实：代码调用旧版 `IDXGIOutput1::DuplicateOutput(&device)` 而非 `IDXGIOutput5::DuplicateOutput1`（传入 `[DXGI_FORMAT_R16G16B16A16_FLOAT, DXGI_FORMAT_B8G8R8A8_UNORM]`）。当 Windows HDR 开启时，DWM 在线性 scRGB FP16 空间合成桌面（`1.0 = 80 nits`，Windows 桌面 SDR 白点按系统「SDR 内容亮度」滑块放缩，如 240–400 nits → 线性值 `3.0–5.0`）。旧版 `DuplicateOutput` 对 FP16 桌面直接截断钳位输出 8-bit `B8G8R8A8_UNORM`，所有大于 `1.0`（80 nits）的常规桌面白色与高亮瞬间冲顶饱和，导致**画面整体泛白、发灰过曝**。
2. **根因 2 —** **`pipeline.rs`** **与** **`gpu.rs`** **绕过色调映射，直接将截断发白的纹理按 SDR BT.709 送编**

   - 位置：`plugins/remote-desktop/companion/src/pipeline.rs:664-671, 744-785, 951, 1041`、`plugins/remote-desktop/companion/src/win/gpu.rs:53-63`

   - 事实：不开启 HDR（`PixelFormat::Nv12`）时，`capture_loop` 打开 `source.gpu_mode(true)`，于是 `dxgi.rs:748` 走 `save_texture` 拿到发白的 `B8G8R8A8_UNORM` 纹理而 `frame10` 为全零。`pipeline.rs:752` 因 `hdr10.is_some()` 误判 `gpu = false`，先在 CPU 白白对全零 `frame10` 做了一次色调映射写入 `frame.data`，**却在 L783 仍把** **`texture: Some(...)`** **塞进** **`Nv12Frame`**；随后的 `encode_loop`（L951/1041）无视 `frame.data` 直接把 `frame.texture` 喂给 `gpu.rs::Converter`（L54-62 硬编码 `RGB_FULL_G22_P709 → YCBCR_STUDIO_G22_P709`，零色调映射、零 SDR 白点归一），最终稳定输出**一片发白的过曝画面**。
3. **根因 3 — 漏判 Windows 11 自动色彩管理（ACM）与系统 SDR 内容白点滑块**

   - 位置：`plugins/remote-desktop/companion/src/win/dxgi.rs:514-530`、`plugins/remote-desktop/companion/src/video.rs:71-73`

   - 事实：`video.rs:71-73` 使用 `(bits_per_color >= 10 && max_luminance > 100.0)` 判定 HDR，**会把普通 10-bit SDR 显示器误判为 HDR**（使其掉入全零 `frame10` 黑屏陷阱）；反过来在 Windows 11 开启 SDR ACM 时，`IDXGIOutput6` 仍报告 `G22_P709` 但 DWM 实际按线性 scRGB FP16 合成（必须通过 `QueryDisplayConfig` 查询 `DISPLAYCONFIG_DEVICE_INFO_GET_ADVANCED_COLOR_INFO` 与 `DISPLAYCONFIG_DEVICE_INFO_GET_SDR_WHITE_LEVEL`，如 `foundation-sunshine` `display_base.cpp:53-98` 与 commit `dca16daf` 所证实）。

#### 现象二：为何「开启 HDR」后远程画面彻底黑屏？

4. **根因 4 —** **`gpu_mode(false)`** **切回 CPU 路径后，`frame10`** **永远未被写入，向编码器输送 100% 全零黑帧（黑屏首要真源）**

   - 位置：`plugins/remote-desktop/companion/src/win/dxgi.rs:643, 672, 1071-1120`、`plugins/remote-desktop/companion/src/pipeline.rs:668, 766`

   - 事实：开启 HDR（`PixelFormat::P010`）时 `capture_loop` 设 `gpu_mode(false)` 进入 `copy_to_cpu`。在构造阶段（`dxgi.rs:672`），只要显示器判定为 HDR，就预分配了一块**全零**的 `self.frame10 = Some(Rgba10Frame::new(...))`。但由于仍使用旧版 `DuplicateOutput`，`desc.Format` 永远是 `B8G8R8A8_UNORM`，`is_10bit_source`（L1071）为 `false`，**`self.frame10`** **从始至终一字节也没写过**！接着 `pipeline.rs:766` 优先读取 `source.frame10()`，将这块**全零内存**送去编码 → **输出 100% 纯黑画面**！此外，即便未来采到 `R16G16B16A16_FLOAT`，L1073 也按 4 字节/像素错算（FP16 实为 8 字节/像素）且 L1116 根本不解包 FP16。
5. **根因 5 — 编解码器与协议协商彻底颠倒：硬走硬件几乎不支持的 H.264 High 10，却把 HEVC Main10 封死**

   - 位置：`plugins/remote-desktop/companion/src/win/mf.rs:95-110, 205-210, 386-391, 503-517`、`plugins/remote-desktop/companion/src/session.rs:948-996`、`plugins/remote-desktop/companion/src/host.rs:1387-1391`、`plugins/remote-desktop/companion/src/win/mf_dec.rs:342`

   - 事实：

     - HEVC 默认被环境变量 `MRD_ENABLE_HEVC=1` 禁用（`mf.rs:206`、`mf_dec.rs:342`）；

     - `mf.rs:101-104` 枚举编码器 MFT 时写死输入 `MFVideoFormat_NV12`，从未按 `MFVideoFormat_P010` 枚举；

     - `mf.rs:386-391` 与 `session.rs:990` 把 HDR10 透传绑在 **H.264 High 10（`eAVEncH264VProfile_High10`** **+** **`P010`）** 上——而几乎所有主流 GPU 硬件编解码器（NVENC/AMF/QSV/DXVA）与浏览器 WebCodecs 均**不支持 H.264 10-bit**；

     - 更反常的是，`session.rs:964` 在协商选中 HEVC 时反而硬编码 `hdr_passthrough: false`，只在回退 H.264 时才允许 `hdr_passthrough: true`！
6. **根因 6 — 接收端解码、渲染与异步回落竞态全线未打通**

   - 位置：`plugins/remote-desktop/companion/src/win/mf_dec.rs:435, 512`、`plugins/remote-desktop/companion/src/win/viewer.rs:1177, 1296-1306, 4871-4888`、`plugins/remote-desktop/companion/src/host.rs:2135-2212`、`plugins/remote-desktop/companion/assets/viewer.html:1360-1370, 2063-2088`

   - 事实：

     - **Windows 原生查看器**：`mf_dec.rs:435, 512` 写死输出 `MFVideoFormat_NV12`（不支持 `P010`）；`D3dPresenter` SwapChain 写死 `DXGI_FORMAT_B8G8R8A8_UNORM`（未建 `R10G10B10A2_UNORM`、未调 `IDXGISwapChain3::SetColorSpace1(G2084_P2020)`、未调 `IDXGISwapChain4::SetHDRMetaData`）；`D3D11VideoProcessor` 写死 `BT.709 SDR`；点击 `ID_HDR10` 既不探测本机显示器是否支持 HDR，也不重建解码器与 SwapChain。

     - **Host 异步竞态**：`host.rs:2135-2212` 收到 `pixel_format: "p010"` 后立刻写原子并回发 `StreamConfigApplied { pixel_format: "p010" }`，不等 `encode_loop` 实际重开编码器；随后编码器打开失败回落 `Nv12`，但 Host 永不补发更新。浏览器/原生端按 10-bit 配置解码器却收到 8-bit 码流（或反之）→ 解码器崩溃/黑屏。

     - **浏览器查看器**：`viewer.html:1360` 仅探测 `avc1.6e0033`（H.264 High10），且 2D Canvas 默认 8-bit sRGB，无法向显示器直出真 10-bit HDR10 PQ。
7. **根因 7 — 色彩矩阵与色调映射数学本身错误**

   - 位置：`plugins/remote-desktop/companion/src/video.rs:610-983, 992-1020, 1145-1148`

   - 事实：① `rgba10_to_p010_bt2020`（L1145-1148）的 U/V 系数错用了类似 BT.601 的数值（`-0.1471/-0.2889/+0.4360`）还额外 `/ 2`，导致色度大幅偏绿/欠饱和（正确应为 ITU-R BT.2020 NCL 公式 `Cb = (B-Y)/1.8814`, `Cr = (R-Y)/1.4746` 映射到 `512 ± 448`）；② CPU NV12 转换用 BT.601 矩阵，而 MF VUI 与渲染端声明 BT.709，CPU 回退时必然偏色；③ `pq10_to_sdr8` 采用逐通道 Reinhard（无色域压缩、无 SDR 白点对齐，高光色偏）。

***

### 3.2 现状故障链路 vs 重构后真 GPU 全链路架构

```mermaid
flowchart TD
    subgraph Old["现状故障链路 (开启黑屏 / 不开一片发白)"]
        O1["Windows HDR 桌面 (DWM 线性 scRGB FP16)"]
        O2["旧 IDXGIOutput1::DuplicateOutput\n(强制截断至 8-bit BGRA, 高光全冲白)"]
        O3["未开 HDR: gpu_mode=true\n绕过色调映射 → gpu.rs BT.709 NV12"]
        O4["结果 A: 画面一片发白过曝"]
        O5["开启 HDR: gpu_mode=false\nframe10 未写入保持全零 + H.264 High10 编码失败"]
        O6["Host 抢先回执 p010 + Viewer 写死 NV12/8-bit SwapChain"]
        O7["结果 B: 彻底黑屏 / 解码崩溃"]
        O1 --> O2
        O2 --> O3 --> O4
        O2 --> O5 --> O6 --> O7
    end

    subgraph New["重构目标链路 (真 GPU 零拷贝 HDR10 + 高保真 SDR 映射)"]
        N1["Windows 桌面\n(DisplayConfig 探测 HDR / Win11 ACM / SDR_WHITE_LEVEL)"]
        N2["IDXGIOutput5::DuplicateOutput1\n优先 DXGI_FORMAT_R16G16B16A16_FLOAT (scRGB)"]
        N3{"会话协商目标\n(Host HDR状态 ∩ 编码器 ∩ Viewer 显示能力)"}
        N4["路径 1: HDR10 / HLG 透传\nD3D11 Compute Shader:\nscRGB FP16 → BT.2020 PQ / HLG → P010 纹理"]
        N5["路径 2: HDR/ACM → SDR 高保真映射\nD3D11 Compute Shader:\n按 SDR_WHITE_LEVEL 归一 + BT.2446 Method B + ICtCp 色域映射 → BT.709 NV12 纹理"]
        N6["路径 3: 标准 SDR 源\nGPU Shader / VP → BT.709 NV12 (或 YUV444)"]
        N7["HEVC Main10 / AV1 10-bit 硬件编码\n(带静态 Mastering/MaxCLL VUI+SEI, 同步确认生效再回执)"]
        N8["H.264 / HEVC Main8 硬件编码\n(统一 BT.709 VUI)"]
        N9["Windows 原生查看器\nMF DXVA P010 硬解 → R10G10B10A2 SwapChain\nSetColorSpace1(G2084_P2020) + SetHDRMetaData"]
        N10["原生 SDR / 浏览器 WebCodecs 查看器\n接收已由 Host GPU 精确色调映射的 BT.709 SDR 流"]

        N1 --> N2 --> N3
        N3 -->|"原生 HDR 屏 + 用户开启"| N4 --> N7 --> N9
        N3 -->|"SDR 屏 / 浏览器 / 用户关闭"| N5 --> N8 --> N10
        N3 -->|"源为常规 SDR"| N6 --> N8 --> N10
    end
```

***

### 3.3 端到端重构详细设计

#### (1) 显示器色彩状态与能力精准探测（`win/dxgi.rs` & `video.rs`）

- **修正 HDR 判定逻辑**：移除 `video.rs:72-73` 中误伤 10-bit SDR 屏的 `(bits_per_color >= 10 && max_luminance > 100.0)`；严格按 `IDXGIOutput6::GetDesc1()` 的 `ColorSpace`（`DXGI_COLOR_SPACE_RGB_FULL_G2084_NONE_P2020` / HLG）判定真 HDR，并读取完整 `MinLuminance`、`MaxLuminance`、`MaxFullFrameLuminance` 与 `RedPrimary/GreenPrimary/BluePrimary/WhitePoint`（SMPTE ST 2086 Mastering Display Metadata）。

- **新增 Win32 DisplayConfig 探测**（参考 `foundation-sunshine` `display_base.cpp:53-98`）：

  - 调用 `QueryDisplayConfig(QDC_ONLY_ACTIVE_PATHS)` + `DisplayConfigGetDeviceInfo` 读取：

    - `DISPLAYCONFIG_DEVICE_INFO_GET_ADVANCED_COLOR_INFO`：识别 **Win11 SDR ACM**（`advancedColorEnabled == true` 但非 `G2084_P2020` 时同样处于线性 scRGB FP16 合成！）；

    - `DISPLAYCONFIG_DEVICE_INFO_GET_SDR_WHITE_LEVEL`：读取用户系统设置的 SDR 内容亮度（`SDRWhiteLevel * 80 / 1000` nits，如 240 nits → 线性归一化因子 `80.0 / sdr_white_nits`）。

- **升级采集接口至** **`IDXGIOutput5::DuplicateOutput1`**：

  - 按 `hdr || advanced_color_enabled` 请求格式优先级列表 `[DXGI_FORMAT_R16G16B16A16_FLOAT, DXGI_FORMAT_B8G8R8A8_UNORM]`（参考 `display_vram.cpp:4925-4947`，绝不请求 `R10G10B10A2_UNORM` 承接 DWM scRGB，因为 DWM 会截断高光）；普通 SDR 屏保持 `[DXGI_FORMAT_B8G8R8A8_UNORM]` 以最小化显存带宽；旧系统不支持 `IDXGIOutput5` 时再回退 `IDXGIOutput1::DuplicateOutput`。

  - 监听显示器色彩模式变化（`DXGI_ERROR_ACCESS_LOST` 或定期 DisplayConfig 核验），在 Windows `Win+Alt+B` 运行时开关 HDR 时自动触发采集与着色器管线无缝重建。

#### (2) D3D11 Compute Shader 统一 GPU 色彩与格式转换引擎（替换/升级 `win/gpu.rs`）

- **彻底告别 HDR 走 CPU 读回 +** **`D3D11VideoProcessor`** **黑盒转换**，引入轻量级 D3D11 Compute Shader（构建期或运行时通过 `D3DCompile` 编译，或预编译 DXBC 字节码零运行时依赖，Clean-Room 自研 HLSL）：

  - **管线 A（FP16 scRGB → 10-bit P010 BT.2020 PQ / HLG）**：

    1. 输入线性 scRGB FP16（`1.0 = 80 nits`，Rec.709 原色）；
    2. 按色域矩阵转换 `Linear Rec.709 → Linear Rec.2020`（精确 3×3 ITU-R BT.2020 原色矩阵），钳位非负；
    3. 按目标传递函数编码：ST.2084 PQ OETF（归一化 `nits / 10000.0`）或 ARIB STD-B67 HLG OETF；
    4. 按标准 **ITU-R BT.2020 NCL Limited Range** 矩阵写出 `P010`（Y 平面 `R16_UNORM` `[64..940] << 6`，2×2 色度均值 UV 平面 `R16G16_UNORM` `[64..960] << 6`）。

  - **管线 B（FP16 scRGB → 8-bit NV12 BT.709 高保真 SDR 色调映射，彻底终结「一片发白」）**：

    1. **Win11 SDR ACM 模式**（非 HDR，仅 ACM 线性 scRGB）：直接按 `1.0`（或 `80.0 / sdr_white_nits` 视系统合成规则）精确缩放回 `[0, 1]` 后套用 sRGB OETF → BT.709 NV12（避免发暗与过曝）；
    2. **真 HDR 桌面 → SDR 输出**：先以 `sdr_white_nits` 归一化，使常规桌面白色精确落在 SDR 参考白（`1.0`），对超过 SDR 白点的高光（游戏/HDR 视频）采用 **ITU-R BT.2446 Method B / 亮度保持色调映射 + 色度去饱和保护**（保证桌面文字与网页 1:1 接近本机观感，同时 HDR 高光不泛白、不偏色）→ sRGB OETF → BT.709 Limited NV12。

  - **管线 C（8-bit BGRA → BT.709 NV12 / YUV444）**：统一全 GPU 链路与 CPU 兜底均采用 **ITU-R BT.709 Limited**（同步修正 `video.rs` 中 CPU 的 BT.601 矩阵，消除硬件/软件回退色偏），同时支持显卡上直出双线性/Lanczos 缩放。

  - 同步在 `pipeline.rs` 移除「`hdr10.is_some()` 时把全零 `frame.data` 与旧 `texture` 混装」的缺陷逻辑，**HDR/SDR/ACM 全走 GPU 纹理零拷贝直通**（仅软件编码回退时才 `CopyResource` 到 staging 读回，并支持真实 FP16 CPU 兜底）。

#### (3) 编码器与编解码协商重构（默认解禁安全 HEVC Main10，摒弃 H.264 High 10）

- **解除** **`MRD_ENABLE_HEVC=1`** **隐藏门禁**：

  - 将 HEVC 硬件编码/解码改为**运行时安全探测 + 进程内缓存**（保留 `MRD_DISABLE_HEVC=1` 紧急逃生开关）；

  - 枚举 MF 硬件编码器 MFT 时，当请求 `P010` 时明确使用 `MFVideoFormat_P010` 作为输入类型枚举（而非写死 `MFVideoFormat_NV12`）；

  - **HDR10 强制绑定 HEVC Main10（`eAVEncH265VProfile_Main_420_10`）或 AV1 Main 10-bit**，彻底移除无效的 H.264 High10 P010 分支；

  - 编码输出 `IMFMediaType` 写入完整 VUI 属性：`MF_MT_VIDEO_PRIMARIES = BT2020`、`MF_MT_TRANSFER_FUNCTION = 2084 (PQ)`（或 `HLG`）、`MF_MT_YUV_MATRIX = BT2020_10`、`MF_MT_VIDEO_NOMINAL_RANGE = 16_235`，并在关键帧（IDR）注入 SMPTE ST 2086 Mastering Display Color Volume SEI 与 MaxCLL/MaxFALL Content Light Level SEI（Annex-B 层可无损插入 HEVC Prefix SEI `NAL_UNIT_PREFIX_SEI = 39`）。

- **修正** **`session.rs`** **协商逻辑**：

  - 在 `HostCapabilities` / `ViewerCapabilities` 中新增独立的 `hdr_formats: Vec<String>`（如 `["hdr10_pq"]`）与 `display_hdr_supported: bool` + `display_max_nits: u32`；

  - 只有同时满足 **① 被控端当前显示器为真 HDR + ② 双端具备 HEVC Main10（或 AV1 10-bit）硬编硬解 + ③ 查看器当前所在本地显示器支持 HDR** 时，才允许开启真 HDR10 透传；否则自动安全走 Host GPU BT.2446 色调映射 SDR（画面清晰自然，绝不发白也不黑屏）。

- **消除** **`UpdateStreamConfig`** **异步竞态**：

  - Host 收到 `UpdateStreamConfig { pixel_format / hdr_mode }` 后，通过一次性的 `oneshot` / 状态版本号等待 `encode_loop` 完成真实编码器重建与首帧验证（限时如 1.5s），再将**真实生效的** **`(codec, pixel_format, color_space, hdr_active, fallback_reason)`** 通过 `StreamConfigApplied` 回传给 Viewer；

  - `SwitchDisplay` 切屏时重新探测目标屏 HDR/ACM 状态：从 HDR 屏切到 SDR 屏时自动关闭 `hdr_active` 并回切 NV12 通知 Viewer；反之在用户偏好「自动 HDR」时可自动升档。

#### (4) 接收端真 10-bit HDR10 解码与 SwapChain 呈现（`win/mf_dec.rs` & `win/viewer.rs` & `viewer.html`）

- **Windows 原生查看器（真 HDR10 闭环）**：

  - `mf_dec.rs` 支持按协商格式初始化 `MFVideoFormat_HEVC` → `MFVideoFormat_P010` D3D11 DXVA 硬解，并输出 `DecodedSurface { pixel_format: Nv12 | P010, color_space }`；支持运行时因 `StreamConfigApplied` 无缝重配解码器（H.264 ↔ HEVC、NV12 ↔ P010）。

  - `D3dPresenter`：

    - 探测窗口所在本地显示器是否开启 Windows HDR（`MonitorFromWindow` → 对应 `IDXGIOutput6::GetDesc1().ColorSpace == G2084_P2020`），响应 `WM_DISPLAYCHANGE` / 跨屏拖动刷新；

    - 开启 HDR10 呈现时，重建 SwapChain 为 `DXGI_FORMAT_R10G10B10A2_UNORM`，调用 `IDXGISwapChain3::SetColorSpace1(DXGI_COLOR_SPACE_RGB_FULL_G2084_NONE_P2020)` 与 `IDXGISwapChain4::SetHDRMetaData(DXGI_HDR_METADATA_TYPE_HDR10, &st2086_meta)`；

    - 渲染管线改用轻量 D3D11 Pixel Shader（或支持 BT.2020 PQ P010 的 `ID3D11VideoProcessor`）将解码后的 `P010` 纹理（`DXGI_COLOR_SPACE_YCBCR_STUDIO_G2084_LEFT_P2020`）直接转换为 `R10G10B10A2_UNORM`（`G2084_P2020`）呈现，并在退出 HDR 时还原为 `B8G8R8A8_UNORM` + `G22_P709`（D2D 覆盖层子窗口继续使用独立 SDR HWND，不受主视频 HDR SwapChain 干扰）。

  - UI 诚实反馈：在画质菜单中将「HDR10 透传」升级为清晰三态/提示：若本地屏或被控屏未开启 HDR，禁用透传开关并显示明确原因（如「本机显示器未开启 Windows HDR，已自动启用高精度 SDR 色调映射」）。

- **浏览器 Web 查看器（`viewer.html`）**：

  - 修正 `decoderSupports10bit()` 按 `activeCodec` 探测（HEVC 时探测 `hev1.2.4.*` 而非 `avc1.6e0033`）；

  - 鉴于普通浏览器 2D Canvas 仍以 8-bit sRGB 为主、跨浏览器 HDR Canvas 兼容性参差不齐，**默认策略为浏览器查看器由 Host GPU 执行 BT.2446 色调映射输出 BT.709 SDR**（彻底消除发白与黑屏）；仅在未来若需浏览器真 HDR 时再评估 WebGPU `toneMapping: { mode: "extended" }` + `rgba16float`（见第 6 章决策点）。

***

## 4. `foundation-sunshine` 功能亮点全景对标与可实现性评估

### 4.1 核心结论：是否可以全部在 MobiHop 远程桌面插件中实现？

**直接结论：技术上约 75% 的核心亮点可以在 MobiHop 远程桌面插件中通过纯用户态 Rust Clean-Room 完整实现；另有约 15% 依赖第三方内核/UMDF 驱动或专有 SDK，应以「可选外部组件适配」方式支持而不强制捆绑；其余约 10% 与 MobiHop 架构定位冲突或违背安全原则，明确不建议移植。**

将其划分为三层分级，避免盲目全量搬运导致插件臃肿、维护失控或破坏安全/合规红线：

- **Tier A — 纯用户态、零内核驱动、高投入产出比（强烈建议直接自研纳入路线图）**：HDR/ACM/BT.2446 GPU 管线、原生动态加载 NVENC/AMF 硬件编码器、WGC 捕获与单窗捕获、VRR + 输入动态加速 + 静态帧节奏、动态 RS FEC + 码率预算协调、Opus 低延迟多声道音频 + PLC/静音保活、延迟拉取式剪贴板文件/文件夹与图片同步、精密触控板与原生笔/触控注入（Win10/11 用户态 API）、自定义图片隐私遮罩、Away Mode 与 UIAccess 安全服务启动、串流中动态分辨率跟随、可选多客户端共享与 DSU 体感服务器。

- **Tier B — 依赖外部驱动或专有 SDK（可行，但仅作「宿主机可选扩展适配」，不默认随安装包强装）**：`ZakoDisplay` 基地虚拟显示器（IddCx 驱动）与 Zako Direct 零拷贝捕获、硬件级虚拟鼠标驱动（UMDF HID）、原生虚拟 USB 麦克风与 USB/IP 外设转发（`usbip-win2` 驱动）、原生 DualSense（PS5）仿真与百项调校、NVIDIA RTX Video HDR / DLSS NR（RTX 专有 SDK）、实验性 MAT 全景声空间音频。

- **Tier C — 与 MobiHop 定位冲突或存在安全/生态硬伤（明确不建议实现）**：

  1. **WGC UAC 提权绕过**（通过修改注册表 `ConsentPromptBehaviorAdmin=0` 降级系统 UAC 安全策略）——严重安全反模式，**坚决拒绝**；
  2. **独立 Tauri 桌面控制面板 / 游戏库扫描器 / 游戏启动画面 / 内置 EasyTier / AI 日志诊断 / LLM 驱动 ABR**——MobiHop 本身已具备端到端加密 P2P 组网、完整 WebUI/GUI 桌面壳与独立智能体协同体系，重复建设会严重违反「简单优先」；
  3. **Moonlight 私有 RTSP/ENet/GameStream 协议、iPad USB 有线串流（Apple Mobile Device Service + VoidLink）、PyroWave 实验小波编码、Dolby Vision Profile 8.1/8.4**——高度绑定 Moonlight 生态或闭源商业解码器，对 MobiHop 自有查看器收益极低（是否需要可选 Moonlight 兼容入口列为第 6 章待决策项）。

***

### 4.2 `foundation-sunshine` 全量功能亮点对标矩阵（21 项）

| 序号     | Sunshine 功能亮点                                                      | Sunshine 参考模块                                                                                                                                             | 依赖条件                                                                          | MobiHop 可实现性               | 推荐分级                      | Clean-Room 实现路径与说明                                                                                                                            |
| ------ | ------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------- | -------------------------- | ------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------- |
| **1**  | **HDR10 (PQ/HLG) + Win11 ACM 修复 + 高精度 SDR 色调映射**                   | `src/platform/windows/display_base.cpp`<br>`src/platform/windows/display_vram.cpp`<br>`src_assets/windows/assets/shaders/directx/convert_*.hlsl`          | 纯用户态 D3D11 + DXGI 1.5 + DisplayConfig                                         | **完全可实现**                  | **Tier A (Phase 1)**      | `DuplicateOutput1` (FP16) + `SDR_WHITE_LEVEL` + 自研 D3D11 Compute Shader（BT.2446 Method B / ST.2084 PQ / HLG）+ HEVC Main10 + 原生 HDR SwapChain。 |
| **2**  | **逐帧场景亮度分析 + 动态 HDR（HDR10+ ST 2094-40 / HDR Vivid）+ 按设备亮度目标**      | `src/hdr/{session_target,dynamic_hdr_selection,calibration,client_display_capabilities}.h`<br>`src/video_hdr_metadata.h`<br>`hdr_analysis_histogram.hlsl` | 纯用户态 D3D11 直方图 CS + 原生 NVENC/AMF SEI 注入                                       | **完全可实现**（Dolby Vision 除外） | **Tier A-进阶 (Phase 2/3)** | GPU 直方图计算帧级 MaxCLL/AvgL，通过原生 NVENC/AMF 或 Annex-B 插入 ST 2094-40 / HDR Vivid SEI；按对端上报峰值亮度设置会话目标。Dolby Vision 需客户端商业授权解码器，不建议。                  |
| **3**  | **原生硬件编码器（NVENC / AMF / QSV）与真 4:4:4 / AV1 10-bit**                | `src/nvenc/win/impl/nvenc_d3d11_native.cpp`<br>`src/amf/amf_d3d11.cpp`                                                                                    | 运行时动态加载显卡驱动 DLL（`nvEncodeAPI64.dll` / `amfrt64.dll`）                          | **完全可实现**                  | **Tier A (Phase 2)**      | 绕开 Windows MF MFT 黑盒限制：真正支持 HEVC Main10、AV1 10-bit、真 YUV 4:4:4、零重建动态改码率、RFI 参考帧失效与精准 SEI 注入；无驱动时回退 MF。                                        |
| **4**  | **Windows Graphics Capture (WGC) 备选捕获与单窗口捕获**                      | `src/platform/windows/display_wgc.cpp`                                                                                                                    | 纯用户态 WinRT Graphics Capture（Win10 1903+）                                      | **完全可实现**（不含 UAC 注册表绕过）    | **Tier A (Phase 2)**      | 作为 DXGI Duplication 失败/异构 GPU 时的备选路径，并解锁「仅共享单个应用窗口」；明确拒绝修改系统 UAC 注册表。                                                                         |
| **5**  | **VRR 可变刷新率 + 输入动态加速 + 静态帧节奏修复**                                   | `src/streaming/client_framerate.h`<br>（提交 `42c0bbf7` 静态帧节奏修复）                                                                                             | 纯用户态采集/编码调度                                                                   | **完全可实现**                  | **Tier A (Phase 2)**      | 静止桌面降到低保活帧率节省带宽与 GPU，键鼠输入到达时 150ms 窗口立即拉满目标帧率（60/120fps），修复静态画面卡顿与闪烁。                                                                         |
| **6**  | **动态 RS FEC + 客户端丢包反馈 + 统一码率预算耦合**                                 | `src/streaming/fec.*`<br>`docs/dynamic-fec.zh-CN.md`                                                                                                      | 纯用户态传输层（MobiHop 已有 `frag.rs` GF(256)）                                         | **完全可实现**                  | **Tier A (Phase 2)**      | 升级当前 `frag.rs`：引入接收端 1s 分片缺失汇总、10s 最高桶估计、指数退避释放（10s→160s）、二项尾概率目标 0.1%，且严格按 `编码码率 = 视频预算 × 100 / (100 + F)` 联动编码器。                            |
| **7**  | **Opus 低延迟音频（立体声 / 5.1 / 7.1）+ 静音保活 + 丢包隐藏（PLC）**                  | `src/audio.cpp`<br>`src/platform/windows/audio.cpp`                                                                                                       | BSD-3-Clause `libopus`（静态/绑定，完全符合 `deny.toml`）                                | **完全可实现**                  | **Tier A (Phase 2)**      | 替换当前 384 kbps 且每 20ms 复位的 IMA-ADPCM：带宽降 3–4 倍（96–128 kbps 音质大幅提升），自带 PLC 抗丢包与静音保活防唤醒爆音，支持浏览器 WebCodecs `AudioDecoder("opus")` 与 WASAPI。       |
| **8**  | **延迟拉取式剪贴板文件/文件夹复制粘贴 + 图片剪贴板 + 受控共享目录**                            | `src/file_transfer/file_transfer.h`<br>`src/platform/windows/clipboard*`                                                                                  | 纯用户态（Windows `CF_HDROP` / 虚拟延迟渲染 `IStream` / `CF_DIB`）                        | **完全可实现**                  | **Tier A (Phase 3)**      | 替换当前「一复制就抢跑拷贝 50MB 进 Inbox」的低效高风险模式：复制时仅发元数据清单，真正粘贴时才按块拉取内容（支持文件夹与截图图片）；共享目录按设备显式授权。                                                          |
| **9**  | **精密触控板（多指手势）+ 原生笔/触控输入 + 高精度滚轮**                                  | `src/platform/windows/input.cpp`                                                                                                                          | 纯用户态 Win10/11 `CreateSyntheticPointerDevice2` / `InjectSyntheticPointerInput` | **完全可实现**                  | **Tier A (Phase 3)**      | 零驱动将客户端触控板手势、压感手写笔与多点触控作为原生 Windows 指针事件注入，同时补齐高精度平滑滚轮（不截断为 ±120）。                                                                            |
| **10** | **串流中动态分辨率跟随 + 显示布局自动恢复（含锁屏恢复）**                                   | `src/display_device/session.h`<br>`src/display_device/color_profile.h`<br>（提交 `93fbc895`）                                                                 | 纯用户态 `ChangeDisplaySettingsEx` / `SetDisplayConfig`                           | **完全可实现**                  | **Tier A (Phase 3)**      | 被控端分辨率/缩放变化时编码器无缝重建并通知查看器适配；可选按查看器分辨率临时切被控端分辨率、断开或崩溃重启后自动恢复原布局与 ICC 配置。                                                                       |
| **11** | **隐私遮罩亮屏自定义图片 + 输入隔离优化**                                           | `src/platform/windows/privacy_screen.cpp`                                                                                                                 | 纯用户态 Win10 2004+ `WDA_EXCLUDEFROMCAPTURE` + 自绘遮罩                              | **完全可实现**                  | **Tier A (Phase 3)**      | 在修复 P0-5/P0-6 的基础上，为现有防窥遮罩支持自定义本地海报/纯色/文字，结合独立安全桌面/钩子白名单确保机主可随时 `Ctrl+Alt+Del` 接管。                                                            |
| **12** | **Away Mode 离开模式 + UIAccess 安全服务启动**                               | `src/platform/windows/misc.cpp`<br>（提交 `23bd9a04` UIAccess）                                                                                               | 纯用户态 Win32 `ES_AWAYMODE_REQUIRED` / 签名+UIAccess 令牌                            | **完全可实现**                  | **Tier A (Phase 3)**      | 远程休眠仅熄屏保持系统常驻待命、下次连接瞬间唤醒；用规范的 UIAccess 令牌（需有效签名与 Program Files 安装路径）取代当前 `win/session.rs` 暴力的 High Integrity 提权，安全穿透 UAC/任务管理器窗口。             |
| **13** | **多客户端同时串流（共享同一桌面）**                                               | `src/stream.cpp`                                                                                                                                          | 纯用户态（采集共享 + 多编码/多分发）                                                          | **完全可实现**                  | **Tier A-可选 (Phase 3)**   | 当前 Host 强单会话互斥；可按需演进为「1 控 + 多观摩」共享采集纹理架构（用于远程协作/教学，安全策略需显式开启）。                                                                                |
| **14** | **DSU（Cemuhook）体感服务器**                                             | `src/platform/windows/dsu_server.h`                                                                                                                       | 纯用户态 UDP 26760 协议                                                             | **完全可实现**                  | **Tier A-低优 (Phase 4)**   | 零驱动把客户端陀螺仪/加速度计数据转发给本机模拟器，体量极小（<400 行 Rust），适合游戏玩家按需开启。                                                                                       |
| **15** | **基地虚拟显示器** **`ZakoDisplay`（IddCx VDD）+ Zako Direct 零拷贝捕获 + 息屏串流** | `src/display_device/vdd_control_ioctl.h`<br>`src/platform/windows/display_vram.cpp`                                                                       | **需用户额外安装已签名 Windows IddCx 驱动**                                               | **支持适配对接（不强捆）**            | **Tier B (Phase 4)**      | MobiHop 已有只读虚拟屏探测（`peripherals.rs`）；可升级为直接通过公开 IOCTL 契约控制用户已安装的 ZakoVDD，实现无头机动态建屏、竖屏/自定义分辨率、真物理屏熄屏串流与零拷贝帧交接。                                  |
| **16** | **低延迟硬件虚拟鼠标（Raw Input 透传）**                                        | `src/platform/windows/virtual_mouse.h`                                                                                                                    | **需用户安装 UMDF HID 虚拟鼠标驱动**                                                     | **支持适配对接（不强捆）**            | **Tier B (Phase 4)**      | 先修好纯用户态相对鼠标（P1-12）与 `SendInput`；检测到已装虚拟鼠标驱动时再开放驱动级注入以服务 FPS Raw Input 场景。                                                                     |
| **17** | **原生虚拟 USB 麦克风 & USB/IP 外设转发**                                     | `src/platform/windows/virtual_microphone.h`<br>`src/remote_usb/remote_usb_host_controller.h`                                                              | **需用户安装** **`usbip-win2`** **内核驱动**                                           | **支持适配对接（不强捆）**            | **Tier B (Phase 4)**      | 当前远程麦克风依赖 VB-Cable 很脆弱；短期（Phase 2）先支持直选 VB-Cable 端点防啸叫，长期（Phase 4）可对接 `usbip-win2` 实现免配置虚拟 USB 麦克风与外设透传。                                      |
| **18** | **原生 DualSense (PS5) 仿真 + 107 项手柄调校**                              | `src/platform/windows/ds5/*`                                                                                                                              | **需外部虚拟 HID / DS5 驱动组件**                                                      | **部分可行（高成本）**              | **Tier B (Phase 4)**      | 优先在 Phase 0 修好现有 ViGEmBus X360 与 Linux uinput（P0-7/P0-8），补全 DS4；PS5 自适应扳机/音频触觉与百项调校投入极大，仅当明确面向主机级云游戏才做。                                       |
| **19** | **NVIDIA RTX Video HDR / DLSS NR & AMD VPE**                       | `src/image_enhancement/README.md`                                                                                                                         | **NVIDIA RTX 专有 SDK/DLL 或特定 AMD VPE 硬件**                                      | **可选运行时挂载**                | **Tier B (远期)**           | 受限特定显卡且闭源组件体积庞大，对通用远程桌面价值有限，可预留 GPU 编码前滤镜 Hook 而不强绑定。                                                                                         |
| **20** | **MAT 全景声空间音频（实验）**                                                | `src/spatial_audio/mat_auto_source.h`                                                                                                                     | 需独立提权采集进程 + 支持 MAT 解码的客户端                                                     | **投入产出比低**                 | **Tier B/C**              | 桌面远程场景以立体声/5.1 Opus 为绝对主流，暂不建议投入。                                                                                                             |
| **21** | **游戏库/启动画面/独立桌面 GUI/iPad USB 有线/PyroWave/LLM ABR/Moonlight 协议**    | `src_assets/common/sunshine-control-panel`<br>`src/pyrowave/`、`src/streaming/abr.h`                                                                       | 生态绑定或与 MobiHop 现有能力重复                                                         | **不建议照搬**                  | **Tier C (剔除)**           | MobiHop 已有统一桌面壳、P2P 组网与 AI 智能体；PyroWave 仅限特制客户端；LLM 调 ABR 在实时流控中延迟过高且依赖外部 API；WGC UAC 绕过明确禁止。                                                 |

***

### 4.3 重点可借鉴模块的技术落地细节（少走弯路指南）

1. **原生动态加载 NVENC / AMF 编码器（为何不能长期只靠 Windows Media Foundation）**：

   - 现有 `win/mf.rs` 已经踩遍了 MF MFT 的坑（注释亲自记录了 NVIDIA/Windows H.264 MFT 接受 I444 却静默输出 4:2:0、P010 支持极差、动态改码率常需重建产生黑闪、无法注入动态 HDR SEI、无法做参考帧失效 RFI）。

   - 参考 `foundation-sunshine` 的 `nvenc_d3d11_native.cpp` 与 `amf_d3d11.cpp` 设计思路：在 Rust 中仅定义标准的 C ABI 结构体与函数指针，运行时 `LoadLibraryW("nvEncodeAPI64.dll")` / `LoadLibraryW("amfrt64.dll")`，直接传入 D3D11 `ID3D11Texture2D`（`NV12` / `P010` / `AYUV` 或 `YUV444`），零拷贝直出 Annex-B HEVC Main10 / AV1 10-bit / H.264 4:4:4 码流，并支持 `NvEncReconfigureEncoder` 无缝热调码率与逐帧 `NV_ENC_SEI_PAYLOAD` 注入。找不到或非 N/A 卡（如 Intel 核显或软编）时无缝回退至修复后的 MF 后端（同样支持 Intel QSV MFT HEVC Main10）。
2. **动态 RS FEC + 码率预算耦合（直接补强当前** **`frag.rs`** **+** **`transport.rs`** **的断层）**：

   - 审计发现当前 `transport.rs:682-693` 虽已调用 `frag::decide_fec()`，但拿的是本地 `send_datagram` 报错率而非远端真实丢包率，且把算出的 `media_bitrate_bps` 直接丢弃。

   - 借鉴 `foundation-sunshine` `docs/dynamic-fec.zh-CN.md` 的极简高效模型：接收端每 1 秒在既有控制通道发一条 12 字节 `FecSummary { seq, data_shards, missing_shards }`；Host 用 10 个 1 秒桶记录历史、取最高桶缺失率、用二项尾概率求满足 `P(帧不可恢复) <= 0.1%` 的最低冗余比例 `F`（受上限约束）、退避释放（10s→20s→…→160s）；发送前必须由编码器按 `视频预算 × 100 / (100 + F)` 同步扣减净编码码率，从根源杜绝弱网开 FEC 引发队列雪崩。
3. **延迟拉取式剪贴板文件（彻底根治 P0-2/P1-13 与磁盘膨胀）**：

   - 当前实现每 600ms 轮询 `CF_HDROP`，用户只要在本机按一次 `Ctrl+C` 复制大文件，不管是不是要粘到远程，立刻把最多 50 MiB 复制进 `MobiHop-Inbox` 并直接推给对端。

   - 借鉴 `foundation-sunshine` 的 `file_transfer` 思路：剪贴板变化时仅通过控制通道广播轻量级元数据 `ClipboardFileOffer { offer_id, entries: [{ rel_path, size, is_dir }] }`；远端注册延迟渲染剪贴板对象（Windows `CFSTR_FILEDESCRIPTORW` + `CFSTR_FILECONTENTS` `IStream` / 或点击「粘贴」时触发按需分块拉取），**不粘贴则零字节传输、零磁盘占用**，同时天然支持文件夹与图片（`CF_DIB` / PNG）。
4. **VRR + 输入动态加速（面向办公与游戏双赢）**：

   - 现有 `pipeline.rs` 在静止画面时依赖重复帧或固定节拍，容易浪费中继流量或引发首操作拖滞；引入 Sunshine 的「静止低帧保活 + 收到任意键鼠输入即进入 150ms 高帧率突发窗口」机制，兼顾办公低带宽与鼠标拖拽/游戏瞬时跟手。

***

## 5. 分 Phase 实施路线图与验证门禁计划

每个 Phase 严格按 `AGENTS.md` 执行完整交付闭环（实现 → 单测/集成测试 → Phase Gate → 真机验证），禁止碎片化交付。

### Phase 0：安全、崩溃与核心缺陷清零（审计修复优先）

- **目标**：彻底清除所有 P0 漏洞/必崩与高危 P1 缺陷，把远程桌面底座打稳后再动渲染与编码重构。

- **核心交付项**：

  1. **安全红线闭环**：修复 P0-1（Viewer `FileDownloadChunk` 路径校验 + 请求归属 + SHA-256）、P0-2（`watch_only` 越权剪贴板/收件箱隔离 + 撤权取消上传）、P0-3（`file_transfer.rs` 防符号链接/Reparse Point + 消除 `Public\Downloads` 风险）、P0-4 & P1-1 & P1-4（Viewer/ConsentPanel `Host`/Origin/会话角色强校验 + HTTP 头超时有界 + `app.js` `postMessage` Origin 锁定 + `/stop` 独立令牌）、P1-2（直连持久化证书 + known-hosts Pin）、P1-3（认证后再同 IP 抢占 + 并发限流握手 + `spawn_blocking` 鉴权）、P1-15（Windows 登录错误码补全防枚举 + UPN 修复 + 指数退避与脱敏审计）。
  2. **致命崩溃与锁死清零**：修复 P0-5 & P0-6（`BlockInput` 专属同线程 + 紧急热键逃生闭环）、P0-7 & P0-8（重写 ViGEmBus FFI 与 Linux uinput ABI）、P0-9 & P0-10 & P0-11（修复 macOS OpenDirectory / Linux PAM / macOS 采屏与 AudioQueue）、P1-5（`frag.rs` FEC 边界检查）、P1-6（`audit.rs` UTF-8 截断）、P1-7（`Instant` 开机下溢）。
  3. **前端/宿主边界与控制体验修复**：修复 P0-12（`app.js` `const cred` 作用域 Bug）、P0-13（设置页真热更新/明确重启提示 + 15s 巡检尊重手动停止 + 过滤中继节点 + 补齐 `auth_password`/`prevent_sleep`）、P1-11 & P1-12（原生查看器相对鼠标 RawInput 修复 + `WH_KEYBOARD_LL` 多窗与 RAII 守卫 + 全控制状态回执同步 + 麦克风与音量会话隔离）、P1-13（文件上传流式化与 `FileTransferManager::Drop` + Web `TEXTAREA`/`Ctrl+V`/拖放修复）、P1-16 & P1-17 & P1-18 & P1-19（`win/session.rs` UB 与环境块、`native.rs` Windows 环境白名单、`WM_DPICHANGED` 与 IPv6 修复、清理生产危险探针）。
  4. **传输/ABR/音频基础加固**：修复 P1-8（TCP 后台 accept + QUIC/TCP 背压与恢复）、P1-9（哨兵值 `QUEUE_DELAY_UNSET` + WS 泵非阻塞 + `ViewerHandle::stop` 清理）、P1-10（ABR 冷却方向、RTT 去重、选档单维约束）、P1-14（WASAPI 设备热切重连 + `ComInitGuard` + `SubFormat` + 播放缓冲）、P1-20/21/22（Windows 桌面句柄与跨平台后端修复）。

- **验证计划**：

  - Phase Gate：`cargo fmt --all -- --check`、`cargo check -j 2 --workspace`、针对 `mobihop-rd-companion` / `mhop-plugin-runtime` / `mhop-rpc` 跑 `cargo clippy --all-targets -- -D warnings` 与全套单元/集成测试（新增路径穿越、watch_only 越权、FEC 畸形包、UTF-8 审计截断、ABR 方向与 RTT 去重、ViGEm/uinput 结构体布局、HTTP 慢头 DoS、`app.js` 回退逻辑单测）。

  - 真机回归：Windows 双机验证限制直控密码/账号回退、手动停止不被 15s 拉起、隐私屏+锁定输入热键恢复、相对鼠标游戏模式、多屏 DPI 拖动与文件拖拽上传下载。

***

### Phase 1：HDR 端到端闭环重构（根治开启黑屏与不开一片发白）

- **目标**：在 HDR / SDR / Win11 ACM 任意组合下，实现「默认画面色彩准确不发白，开启 HDR10 透传清晰稳定不黑屏，不支持时诚实无缝回落」。

- **核心交付项**：

  1. **捕获与探测重构**：`win/dxgi.rs` 升级 `IDXGIOutput5::DuplicateOutput1`（FP16 scRGB）+ `QueryDisplayConfig`（HDR / Win11 ACM / `SDR_WHITE_LEVEL` + ST 2086 Mastering 元数据），修正 `HdrDisplayInfo::from_dxgi` 误判 10-bit SDR。
  2. **GPU 色彩转换着色器**：`win/gpu.rs` 引入自研 D3D11 Compute Shader（预编译 DXBC 或延迟加载编译）：

     - `scRGB FP16 → BT.2020 PQ/HLG P010`；

     - `scRGB FP16 → SDR_WHITE_LEVEL 归一 + BT.2446 Method B → BT.709 NV12`；

     - `BGRA → BT.709 NV12`（并同步把 `video.rs` CPU 路径统一到 BT.709 与正确 BT.2020 NCL 公式）。
  3. **HEVC Main10 编码与协商闭环**：解除 `MRD_ENABLE_HEVC=1` 隐藏门禁改为安全运行时探测；枚举并开启 `MFVideoFormat_P010` + `eAVEncH265VProfile_Main_420_10`（移除 H.264 High10）；补齐 VUI 与 ST 2086 / MaxCLL Annex-B SEI 注入；改造 `UpdateStreamConfig` 为同步确认真实生效结果再回发 `StreamConfigApplied`；`SwitchDisplay` 切至 SDR 屏自动复位。
  4. **Windows 原生查看器真 HDR10 呈现**：`win/mf_dec.rs` 支持 HEVC `P010` 硬解输出；`win/viewer.rs` `D3dPresenter` 支持探测本地显示器 HDR 能力、动态切换 `DXGI_FORMAT_R10G10B10A2_UNORM` + `SetColorSpace1(G2084_P2020)` + `SetHDRMetaData` + P010 着色器渲染；本地屏不支持 HDR 时禁用透传并诚实提示「已启用高精度 SDR 色调映射」。
  5. **Web 查看器适配**：修正 `viewer.html` 10-bit 探测逻辑，在浏览器路径默认由 Host GPU 输出 BT.2446 色调映射 SDR（确保零发白、零黑屏）。

- **真机验收矩阵（Phase 1 必须覆盖）**：

  - 被控 HDR 屏（开 Windows HDR）→ 主控 SDR 屏（原生 & 浏览器）：**画面亮度/色彩正常，不发白、不过曝**；

  - 被控 HDR 屏（开 Windows HDR）→ 主控 HDR 屏（原生查看器开启 HDR10）：**进入真 10-bit PQ HDR 呈现，不黑屏，高光与暗部层次正常，切回关闭后平滑恢复 SDR**；

  - 被控 SDR 屏开启 Win11 ACM → 主控 SDR 屏：**画面不发暗、不发白**；

  - 被控 10-bit SDR 屏（未开 HDR）→ 主控：**不再误判 HDR 黑屏**；

  - 串流中途在被控端按 `Win+Alt+B` 切换 HDR 或多屏热切（HDR 屏 ⇄ SDR 屏）：**自动重建恢复，无冻帧黑屏**。

***

### Phase 2：画质与低延迟核心引擎升级（吸收 Sunshine 核心性能架构）

- **目标**：突破 Media Foundation 瓶颈，全面升级画质、帧率节奏、弱网抗丢包与音频体验。

- **核心交付项**：

  1. **原生动态硬件编码器**：实现运行时动态加载 `nvEncodeAPI64.dll`（NVENC D3D11）与 `amfrt64.dll`（AMF D3D11），支持 HEVC Main10、AV1 10-bit、真 YUV 4:4:4、无重建热改码率与自定义 SEI 注入（Intel / 其他 GPU 回退 MF）。
  2. **动态 HDR 元数据（按决策确认范围）**：D3D11 直方图 Compute Shader 逐帧计算场景峰值/均值亮度，在原生 NVENC/AMF 路径支持按客户端亮度目标自适应与 HDR10+ (ST 2094-40) / HDR Vivid SEI 注入。
  3. **WGC 捕获后端与单窗口共享**：基于 WinRT Graphics Capture 实现可选采集后端与「仅共享指定窗口」（不含任何 UAC 绕过）。
  4. **VRR + 输入动态加速 + 静态帧节奏**：静止画面自动降帧省流，键鼠活动 150ms 瞬时拉满目标帧率。
  5. **动态 RS FEC + 统一码率预算**：新增 1s 接收端分片缺失反馈、10s 最高桶与指数退避控制器，并与编码器净码率严格耦合。
  6. **音频升级至 Opus**：替换 IMA-ADPCM，引入 BSD-3-Clause Opus（兼容 `deny.toml`）+ PLC + 静音保活 + 多声道可选，并为远程麦克风提供显式输出设备选择（防与扬声器回环啸叫）。

- **落地状态（2026-12-23）**：动态 FEC、VRR/输入加速、GPU 直方图与动态 HDR10+/HDR Vivid SEI、Opus 编解码/转码/PLC/静音保活、Windows 远程麦显式输出设备已落地；NVENC 运行时动态加载（H.264/HEVC Main10，CPU 与 D3D11 纹理直输双路径）、AMF 原生编码主路径、WGC 单窗口捕获后端与 Host `windowTitle` 参数均已接入；GPU 直方图改用结构化 UAV 缓冲修复 R32 缓冲创建失败。真机验证：NVIDIA RTX 2070 SUPER HDR 机器合成 FP16 纹理→Compute P010→NVENC HEVC Main10→HDR10+/HDR Vivid SEI 3/3 帧通过，本地 SDR/HDR 合成纹理直输均通过；WGC 模块与接线本地编译/单测通过，当前自动化会话受桌面/窗口站限制未取得帧，需在真实交互式 Host 进程验收。AV1 10-bit 协议/协商/解码链路已接入：`VideoCodec::Av1`、低开销 OBU 检查、NVENC AV1（P010/Main10、BT.2020/PQ sequence header）、Host/Viewer 双端能力门禁、MF AV1 解码（NV12/P010）、WebCodecs AV1 候选与运行时探测；旧卡（RTX 20/30 系）会优雅拒绝 AV1 并回退 HEVC/H.264，正向 AV1 硬件编码需 RTX 40 系及以上机器验收（当前测试机 RTX 2070 SUPER 仅完成拒绝对照）。AV1 动态 HDR 已补齐：将 HDR10+/HDR Vivid T.35 负载转换为 AV1 metadata OBU（metadata_type 1/4），在 temporal delimiter/sequence header 之后、frame OBU 之前插入并覆盖 CPU/GPU 两条输出路径。跨平台门禁已补齐：macOS 通过 fmt/clippy 与 241 项单测，Linux（WSL）通过 fmt/clippy 与 244 项单测；`cargo deny --offline check` 在 Windows 通过（macOS/Linux 未安装 deny 子命令）。WGC 真机验收仍受当前桌面会话断开/非交互限制阻塞，需用户登录真实桌面后使用单窗口 Host 目视验收；YUV 4:4:4 原生 NVENC 已接入 CPU 平面输入：本地补丁 `rusty_nvenc` 扩展 `PixelFormat::Yuv444`、三平面帧校验/上传与 4:4:4 profile/chromaFormat（H.264 High 4:4:4 / HEVC RExt，AV1 明确拒绝），`open_native` 优先 NVENC、AMF 不支持时回退 MF，GPU 模式继续走 CPU 转换；RTX 2070 SUPER 真机 `mrd-probe encode-test --synthetic --yuv444 --codec hevc|h264` 编码成功，ffprobe 确认 `yuv444p`/RExt 与 High 4:4:4 Predictive，解码后棋盘 U/V 平面值保持且未互换；D3D11 AYUV 纹理直输尚未接线（444 目前使用 CPU 平面输入）。桌面 Viewer 4:4:4 端到端链路已补齐：Windows Media Foundation HEVC 解码器可将 HEVC RExt 4:4:4 输出为 D3D11 `AYUV` 纹理（H.264 High 4:4:4 解码器不提供 I444/AYUV 输出，故 Viewer 仅在 HEVC 能力上声明 `yuv444` 且菜单仅在 HEVC 会话可用）；`mf_dec` 新增 HEVC 4:4:4→AYUV 协商与运行时能力探测（解码器可协商 AYUV 且 D3D11 VideoProcessor 接受 AYUV 输入才返回 true），`D3dPresenter` 直接经 VideoProcessor 将 AYUV 呈现到 BGRA 交换链，PNG 截屏补齐 AYUV→RGB；Host 能力门禁同时要求 Viewer 声明 HEVC `yuv444` 且会话 codec 为 HEVC。真机验证（RTX 2070 SUPER）：`hevc_yuv444_decodes_ayuv_and_blits_to_bgra` 硬件忽略测试通过（校验棋盘像素颜色正确）；本机 Host+原生 Viewer 联调通过 WM_COMMAND 请求 4:4:4 后 Host `applied codec=Hevc accepted=Yuv444`、Viewer `presented fmt=yuv444 codec=hevc 1280x670` 且持续 15 FPS。限制：4:4:4 仅支持 HEVC SDR；H.264 4:4:4 码流可被 Host NVENC 编码，但 Windows 桌面 Viewer 不解码；AV1 会话、AMF 或 H.264 会话仍回退 4:2:0；4:4:4 编码仍走 CPU 平面输入，D3D11 AYUV 纹理直输尚未接线。补充（2026-12-23）：WGC 单窗口捕获路径修复 `gpu_mode(false)` 未生效导致切换到 4:4:4 后采集循环丢帧的问题；单窗口 Host+Viewer 实测 `presented fmt=yuv444 codec=hevc 1152x720`、截屏文字清晰、切回 4:2:0 自动恢复，VRR 静态约 7 FPS、输入突发约 29 FPS。

***

### Phase 3：协作、输入与生产力体验进阶

- **目标**：补齐远程办公、平板/触控板与无人值守场景的高频痛点。

- **核心交付项**：

  1. **延迟拉取式剪贴板文件/文件夹与图片同步**：告别盲目预拷贝，支持 `Ctrl+C/V` 跨机按需传输文件/文件夹与剪贴板图片，并提供按设备授权的受控共享目录。
  2. **精密触控板与原生笔/触控注入**：基于 Win10/11 `CreateSyntheticPointerDevice2` / `InjectSyntheticPointerInput` 实现零驱动多指手势、压感笔、多点触控与高精度平滑滚轮。
  3. **隐私遮罩自定义图片 + Away Mode + UIAccess**：隐私屏支持自定义本地图/提示语；休眠支持 Away Mode（熄屏待命、连接即醒）；规范落地 UIAccess 服务启动以替代 High Integrity 提权。
  4. **动态分辨率跟随、显示布局自动恢复与多客户端共享**：支持按查看器窗口/屏幕动态切换被控分辨率并在断连/异常重启后自动复原；实现「1 控 + 多观摩」多客户端共享桌面（共享单路采集纹理，控制权严格单写者互斥，需显式策略开启）。
  5. **配置入口收口（兑现** **`AGENTS.md`** **原则 5）**：隐藏 `wall_favorites`，打通 WebUI/GUI 配置弹窗与插件设置页单一写入通路。

- **落地状态**：

  - **延迟拉取式剪贴板与受控共享目录**：新增 `clipboard_offer`（剪贴板文件/文件夹清单与校验）、`shared_dirs`（按设备显式授权与路径穿越拦截）；查看器仅在用户粘贴/下载时按块拉取文件或 DIB→PNG 图片，Host 撤销控制权时立即取消未完成上传并清理批次目录；`shareDirs` 参数接入 Host 启动参数。
  - **配置入口收口**：插件配置项新增隐藏标记，`wall_favorites` 不再出现在通用配置弹窗；远程桌面插件在 WebUI/GUI 插件中心只保留插件设置页单一写入入口，保存设置后经 Host 控制接口同步运行中会话可热更新字段（防止通用弹窗与设置页双写）。
  - **隐私遮罩与功耗/提权**：隐私屏支持 BMP/PNG 自定义本地海报（尺寸/体积上限保护、解码失败回退内置卡片）；防休眠支持 Away Mode（`ES_AWAYMODE_REQUIRED`，熄屏待命、保持系统可网络唤醒）；`win/session.rs` 移除 High Integrity 强制提权，改为仅安装于 Program Files 时申请 UIAccess 令牌，失败自动回退普通令牌。
  - **精密输入**：新增平滑滚轮事件（亚格增量累积分片注入）与原生触控/笔输入（运行时动态加载 `CreateSyntheticPointerDevice` / `InjectSyntheticPointerInput`，最多 10 个触点，压力/倾角透传与取消释放）；Web 查看器接入 Pointer Events 并对滚轮 `deltaMode` 分级处理。
  - **动态分辨率、布局恢复与多客户端共享**：Host 每 2s 轮询真实显示器尺寸变化，跟随状态下自动更新目标档位、自适应阶梯上限与源尺寸并发送 `StreamConfigApplied`；显式开启 `followViewerResolution` 时支持按主控请求临时切换被控端主屏分辨率，切换前原子落盘原始模式快照，正常断连在 `Drop` 中恢复，异常退出由下次 Host 启动自动恢复。显式开启 `allowMultiView` 后实现「1 控 + N 只读观摩」：主会话保留唯一采集编码流水线，通过 `ViewHub` 向观摩端广播帧与控制消息；观摩端 Welcome 复用主会话协商档案，输入/配置/隐私/上传等写操作按白名单严格拒绝，仅允许只读剪贴板拉取、共享目录只读下载、关键帧与能力探测；主会话活跃期间允许使用同一邀请链接接入观摩端（令牌仅保存摘要并区分正确令牌重放与错误令牌）。
  - **验证与未完成项**：`companion` 独立工作区 `cargo fmt --check`、`cargo clippy --all-targets -- -D warnings`、`cargo test` 通过（含延迟剪贴板/共享目录、隐私海报解码、Away Mode、动态分辨率纯逻辑、展示存档序列化、多客户端广播与观摩端只读拦截测试）；Web 查看器内联脚本通过语法检查。真机验收：已在交互式 Windows 桌面以真实采集/编码 Host 完成本机回环验收——主控与只读观摩端均收到真实视频帧、观摩端 Welcome 复用主会话档案且无控制权限、主控授权的共享目录列表/下载与真实剪贴板文件/图片延迟拉取均通过，自定义 BMP 隐私海报遮罩可启动/激活/退出；同时修复观摩端共享目录请求被转发后误用主控身份鉴权的问题，共享目录列举/下载改为按观摩端自身设备名与来源地址在本会话内鉴权应答。仍待硬件条件验收：跨机剪贴板与共享目录、触控板多指手势与压感笔/多点触控注入、Away Mode 睡眠唤醒、UIAccess 在已签名 Program Files 安装形态下的 UAC/任务管理器穿透、真实显示器分辨率切换/崩溃恢复及多客户端长时间网络稳定性。已知限制：显示布局恢复当前仅覆盖主屏显示模式快照/恢复，尚未实现完整多屏拓扑（`SetDisplayConfig`）与 ICC 配置恢复；观摩端剪贴板拉取响应仍经控制广播下发。

***

### Phase 4：可选驱动生态优先适配与 DSU 体感（已定范围）

- **目标**：在不强捆内核驱动的前提下，为无头机、语音通话与游戏体感场景提供高价值扩展对接。

- **已确认交付项**：

  1. **`ZakoDisplay`** **(IddCx VDD) 深度对接**：检测到宿主机已安装驱动时，通过公开 IOCTL 契约管理虚拟屏生命周期、竖屏/自定义刷新率、真物理屏熄屏串流与 Zako Direct 零拷贝捕获（未安装时保持纯用户态引导）；
  2. **可选** **`usbip-win2`** **虚拟 USB 麦克风对接**：检测到驱动时优先启用系统级免配置虚拟麦克风，未安装时自动回退至 Phase 2 的显式虚拟音频端点（如 VB-Cable）；
  3. **DSU（Cemuhook）体感服务器**：纯用户态 UDP 26760 协议，转发客户端陀螺仪/加速度计数据供本机模拟器直连，默认关闭、按需启用。

- **明确延后 / 不纳入项**：硬件级虚拟鼠标驱动（UMDF HID）与 DualSense (PS5) 百项调校延后；Dolby Vision、PyroWave、Moonlight 协议兼容、WGC UAC 绕过均不纳入。

- **落地状态**：

  - **DSU（Cemuhook）体感服务器**：新增纯用户态 UDP 服务（默认关闭，只绑定本机回环地址，默认端口 26760，可配置 1024–65535），实现版本/端口/数据订阅三类事件、IEEE CRC32 封包校验、100 字节 DS4 兼容数据包（按键、摇杆、扳机与六轴运动数据）；主控端新增 `motion_input` 与既有 `gamepad_input` 一并写入 DSU 状态并向已订阅模拟器按 10ms 节拍推送，10 秒未续订自动过期；Host 启动/停止生命周期与能力探测统一暴露 `dsu_enabled`/`dsu_port`，插件设置页与后台自动拉起共用 `dsu_enabled`/`dsu_port` 配置项。Web 查看器外设页新增体感转发开关（DeviceMotion 权限申请、60Hz 节流、控制权校验，仅在被控开启 DSU 且浏览器支持时可用），并同步显示 DSU/手柄/虚拟麦克风/ZakoDisplay 能力提示。
  - **可选驱动生态探测与适配**：Host 能力探测新增 ZakoDisplay（显示适配器/显示名/驱动文件只读探测）与 usbip-win2（驱动与渲染端点枚举）探测结果；检测到 ZakoDisplay 时支持按 `WIDTHxHEIGHT@HZ` 通过 Windows 标准显示 API 管理显示模式（竖屏自动切换方向），Host 停止时自动恢复原模式，并复用隐私遮罩实现物理屏黑屏串流；检测到 usbip-win2 虚拟麦克风端点时，远程麦克风默认优先选该端点，显式 `mic_output_device` 仍最高优先，未检测到时回退到默认渲染端点/Phase 2 显式端点。全程不安装、不捆绑任何内核驱动。
  - **验证与未完成项**：`companion` 独立工作区 `cargo fmt --check`、`cargo clippy --all-targets -- -D warnings`、`cargo test`（lib 302 passed / 13 ignored，另 2 项集成测试通过，含 DSU 协议与真实 UDP loopback、Host 端到端 DSU 推送、Zako/usbip 探测与端点优先级、模式解析与回退）与 `cargo deny check` 通过；Web 查看器内联脚本与插件 UI `app.js` 通过 `node --check`；根 UI `typecheck`、`test:plugin-center`（23）、`test:views`（42）与 `npm run build` 通过。根仓库 Phase Gate 的 fmt/check/clippy 通过，仅既有 `mhop-rpc` 两项 ConPTY 会话测试在当前非交互执行上下文因无法创建伪终端失败（与本次改动无关，历史阶段同样存在）。**未验证 / 已知限制**：ZakoDisplay 未获得公开厂商 IOCTL/零拷贝直采契约，本阶段未实现虚拟屏生命周期控制与 Zako Direct 帧交接，`zako_direct_capture_supported` 恒上报 `false`，仅做检测 + Windows 标准显示 API 模式管理 + 隐私遮罩黑屏串流，需在装有 ZakoDisplay 的机器上实机验收；未在装有 usbip-win2 虚拟麦克风的机器上验证真实音频路由；DSU 仅通过真实 UDP loopback 与 Host 端到端自动化测试验证，未在 Cemu/yuzu 等模拟器中做人工实机验收。

### 门禁与质量验证纪律

- **每 Phase 结束执行 Phase Gate**：`pwsh -File tools/phase-gate.ps1 -Base <commit>` + `plugins/remote-desktop` 独立工作区 `cargo fmt --check`、`cargo clippy --all-targets -- -D warnings`、`cargo test` 与 `cargo deny check`（确保零违禁许可证）。

- **中间检查点与发布前执行全量 Milestone Gate**：不带 `-Skip*` 运行 `pwsh -File tools/gate.ps1`，全量通过且写明 commit 后才可宣称最终交付。

***

## 6. 已确认的架构与产品决策（Finalized Decisions）

以下 **6 项核心取舍已全部确认**，将作为 Phase 0–4 实现与验收的唯一约束依据：

| 序号     | 决策主题                   | 已确认方案                                                                                                                                                                                                                                | 落地阶段与硬约束                                                 |
| ------ | ---------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | -------------------------------------------------------- |
| **D1** | **HDR 与硬件编码器演进路线**     | **两步走**：Phase 1 先以修复后的 Media Foundation **HEVC Main10** + 自研 D3D11 Compute Shader 快速打通全显卡（NVIDIA / AMD / Intel）HDR10 与 SDR 映射；Phase 2 再增量加入运行时动态加载的原生 **NVENC / AMF** 编码器（解锁 AV1 10-bit、真 YUV 4:4:4、零重建改码率与动态 SEI 注入，其余显卡继续平滑回退 MF）。 | Phase 1 / Phase 2；动态加载驱动 DLL，严禁静态绑定专有库。                  |
| **D2** | **HDR 特性覆盖深度**         | Phase 1 落地 **静态 HDR10 (PQ) + HLG + ITU-R BT.2446 SDR 映射 + Win11 ACM 修复**；Phase 2 增量增加 **HDR10+ (ST 2094-40) / HDR Vivid** 逐帧场景亮度分析与按客户端亮度目标；**明确不做 Dolby Vision**。                                                                   | Phase 1 / Phase 2；所有着色器与元数据逻辑以 Clean-Room 自研实现。          |
| **D3** | **浏览器 Web 查看器 HDR 策略** | 浏览器查看器统一由 Host GPU 执行 **BT.2446 高精度色调映射输出 BT.709 SDR**（确保 Chrome/Edge/WebView2 零兼容风险、不发白不黑屏）；**真 10-bit HDR10 透传仅在 Windows 原生查看器开启**。                                                                                                | Phase 1；浏览器端不做双渲染管线 WebGPU HDR。                          |
| **D4** | **外部驱动生态边界**           | 坚持**默认零内核驱动纯用户态**；Phase 4 优先按需对接用户自行安装的 **`ZakoDisplay`** **虚拟屏**（解决无头机与真息屏串流）与可选 **`usbip-win2`** **虚拟麦克风**；**虚拟鼠标（UMDF HID）与 DualSense 百项调校明确延后**。                                                                                 | Phase 4；未装驱动时零侵入降级，不随安装包强装驱动。                            |
| **D5** | **音频编解码器升级**           | **引入 BSD-3-Clause Opus** 替换现有 IMA-ADPCM，获得 3–4 倍带宽压缩、PLC 丢包隐藏、静音保活与多声道扩展能力（Phase 0 先修复现有 WASAPI 断流/爆音，Phase 2 完成 Opus 切换）。                                                                                                           | Phase 2；必须通过 `plugins/remote-desktop/deny.toml` 许可证门禁校验。 |
| **D6** | **协作与游戏向扩展取舍**         | 纳入 **多客户端同时串流（1 控 + 多观摩共享桌面，Phase 3）** 与 **DSU（Cemuhook）体感服务器（纯 UDP 26760，Phase 4）**；**明确不做 Moonlight 协议兼容**，保持 MobiHop 原生端到端加密协议栈与产品简洁性。                                                                                            | Phase 3 / Phase 4；多客户端需显式策略开启且控制权单写者互斥。                  |

## 7. 后续优化参考：RIV 对比与 GPU 脏区域检测（2026-12-23）

- **RIV 对比 spike**：用真实窗口的 90 帧（2052×1344，滚动文字/彩色小字/动态图表）对比 RIV Core 与当前 NVENC。RIV Core 全程像素精确，编码中位 2.95ms、解码 2.68ms，平均 19.2KB/帧（约 4.6Mbps）；同画面 HEVC 4:4:4 @8Mbps 平均 10.9KB/帧但编码+CPU 转换中位 14.3ms；HEVC NV12 @8Mbps 9.8KB/帧。结论：RIV 无损桌面层在文字精确性与 CPU 编码成本上有价值，但当前高运动场景带宽高于 HEVC，暂不直接引入其混合流协议，先吸收 GPU 变化检测与脏区域优化。
- **已落地**：在 WGC 的 D3D11 路径加入 32×16 compute shader 精确变化检测；无变化帧直接按 `Unchanged` 跳过，GPU 编码模式不再做无谓 CPU 回读，CPU 模式仅按脏矩形回读并更新持久帧；流水线在未缩放场景对 NV12/YUV444 缓存按脏矩形增量转换。实测单窗口 4:4:4（2052×1344 与 1280×720 缩放路径）均保持 30 FPS，NV12 → 4:4:4 → NV12 往返恢复正常。

## 8. NVENC D3D11 AYUV 4:4:4 纹理直输（2026-12-23）

- 现状：4:4:4「清晰文字」模式原先由 WGC/DXGI 回读 CPU 帧，再经 CPU 转为平面 YUV444 后送入 NVENC；本次将其改为 GPU 全链路直输。
- 实现：新增 `YUV444_SHADER`（BGRA8/scRGB FP16 → DXGI_FORMAT_AYUV，写入按小端内存顺序 `V,U,Y,A` 打包），新增 `AyuvConverter` 与 AYUV UAV 路径；WGC/DXGI 在 4:4:4 下保持 GPU 模式；`open_gpu` 对 4:4:4 走 NVENC D3D11 会话，`rusty_nvenc` 注册资源时使用 `NV_ENC_BUFFER_FORMAT_AYUV`。GPU 直输失败时仍回退既有 CPU 4:4:4 路径或 NV12。
- 验证：AYUV 转换后的四象限像素值符合 BT.709 limited（红/绿/蓝/白 V,U,Y 值误差 ≤1），ffmpeg 解码码流颜色与通道一致；WGC 单窗口联调 NV12 → 4:4:4 后 Viewer 呈现 30 FPS（1128×720，来源 2172×1386），无 `open_gpu` 失败或 GPU fallback；插件 fmt、Clippy（`-D warnings`）、全量单测与 `cargo deny check` 通过。
