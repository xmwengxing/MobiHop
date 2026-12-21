# MobiHop 本地补丁说明（vendored tappers 0.4.2）

本目录是 crates.io `tappers 0.4.2` 的源码副本（MIT OR Apache-2.0，原作者 Nathaniel Bennett / pkts-rs），
经 `[patch.crates-io]` 覆盖 registry 版本。`src/` 与上游一致，**仅做下列四类修改**；
另剥离了上游构建/CI 元数据（`.cargo/`、`.github/`、`.cargo_vcs_info.json`、`.cargo-ok`），不影响库代码。
保留上游 `Cargo.toml`、`LICENSE-MIT`、`LICENSE-APACHE`、`README.md` 以维持署名与许可证。

## 补丁 1：关闭适配器，不删除共享的 Wintun 驱动

- **文件**：`src/wintun/adapter.rs`、`src/wintun/dll/{dlopen,link}.rs`。
- **上游行为**：`TunAdapter::drop` 在关闭当前适配器后调用 `WintunDeleteDriver`，尝试删除系统共享驱动。上游动态加载还把该导出误拼为 `WintunDeleteAdapter`，导致官方 DLL 无法加载。
- **修改后**：只调用 `WintunCloseAdapter`；不声明、解析或调用删除全局驱动的 API，也就不再需要原来的符号名修正。
- **原因**：服务停止和卸载不应删除其他应用仍可能使用的驱动。安装包只管理自己的 DLL。
- **决策记录**：ADR-0006（原符号修正）；ADR-0021（保留共享驱动）。升级依赖时不可恢复自动删除驱动的行为。

## 补丁 2：为 wintun 适配器名/类型名补 NUL 终止符

- **文件**：`src/wintun/adapter.rs`，`TunAdapter::create()` 与 `TunAdapter::open()`。
- **上游代码**：`if_name.name().encode_wide().collect()`（及 `tunnel_type.encode_utf16().collect()`）。
- **修改后**：在迭代链末尾追加 `.chain(std::iter::once(0))`，生成以 NUL 结尾的 UTF-16 串。
- **原因**：wintun API 的 `PCWSTR` 要求 NUL 终止宽字符串；tappers 自身 `create_adapter`/`open_adapter`
  亦校验 `name.last() == Some(&0)`。上游 `encode_wide()`/`encode_utf16()` 不含终止符，
  导致 `Tun::new()` 报 `InvalidInput: adapter name not null-terminated`，无法创建/打开网卡。
- **验证**：`Tun::new()` 推进到 `WintunCreateAdapter`，非管理员环境下返回
  `PermissionDenied (os error 5)`——证明 DLL 加载、所需符号解析、名称构造正确，仅余管理员权限要求。
- **上游状态**：0.4.2 尚无修复；建议与补丁 1 一并向上游提 PR。

## 补丁 3：new_named 对 ERROR_NOT_FOUND (1168) 回退创建

- **文件**：`src/wintun.rs`，`TunImpl::new_named()` 内 `TunAdapter::open` 的 match 守卫。
- **上游代码**：`Err(e) if e.kind() == io::ErrorKind::NotFound => { ...create... }`
- **修改后**：`Err(e) if e.kind() == io::ErrorKind::NotFound || e.raw_os_error() == Some(1168) => { ...create... }`
- **原因**：适配器不存在时 `WintunOpenAdapter` 返回 NULL，`open_adapter` 经
  `io::Error::last_os_error()` 得到 **`ERROR_NOT_FOUND (1168)`**。Rust std 的 Win32→ErrorKind
  映射并不把 1168 归为 `NotFound`（仅 2/3 等），故上游守卫不命中，`new_named` 直接返回
  `找不到元素 (os error 1168)` 而非回退 `create`，导致首次建网卡失败。
- **影响范围**：仅 Windows `wintun-runtime` 路径的「打开或创建」语义。修正后适配器缺失时
  正确进入 `TunAdapter::create`（需管理员权限）。
- **验证**：M3 远程 Windows 11 设备 e2e（`two_node_real_tun_lifecycle_rpc_restart`）。
- **上游状态**：0.4.2 尚无修复；建议与补丁 1/2 一并向上游提 PR。
- **决策记录**：ADR-0006；M3 阶段报告。

## 补丁 4：Windows 用 LUID 转换查找适配器索引

- **文件**：`src/lib.rs`，`Interface::index_impl()` 的 Windows 分支。
- **上游代码**：`GetAdapterIndex(self.name.as_ptr(), &mut index)`。
- **修改后**：`ConvertInterfaceAliasToLuid`（友好名 → LUID）再 `ConvertInterfaceLuidToIndex`（LUID → ifIndex）。
- **原因**：`GetAdapterIndex` 的第一个参数是 **适配器名（{GUID}）**，不是「网络连接」里显示的
  友好名（如 `mobihop0-4`）。上游把友好名直接传入，对 Wintun 适配器恒定返回
  `ERROR_INVALID_PARAMETER (87)`，导致 `Interface::exists()` 永远为 `false`。
  设备实测：适配器 `mobihop0-4` 明明存在，`exists()` 仍返回 false；修复后返回 true，
  不存在的名字返回 false。MobiHop 用它规避重启时旧 Wintun 适配器导致的 10s 建卡阻塞。
- **影响范围**：仅 Windows 的 `Interface::index()/exists()`；Linux/macOS 路径不变。
- **验证**：本机 `cargo run -p mobihop-dataplane --example check_iface -- mobihop0-4 mobihop-does-not-exist-xyz`
  输出 true / false。
- **上游状态**：0.4.2 未修；建议与补丁 1–3 一并向上游提 PR。

## 复验

可按下列命令核对代码（只读，不改源码）：

```bash
# 补丁 1：没有删除共享驱动的调用或符号解析（期望无匹配）
rg 'WintunDelete(Driver|Adapter)|delete_driver\(' vendor/tappers/src/wintun

# 补丁 2：名字/类型名补 NUL 终止
grep -n 'chain(std::iter::once(0))' vendor/tappers/src/wintun/adapter.rs
# 期望：create() 与 open() 共 3 行（name×2 + tunnel_type×1）

# 补丁 3：ERROR_NOT_FOUND (1168) 回退创建
grep -n '1168' vendor/tappers/src/wintun.rs
# 期望：注释 + match 守卫共 2 行
```

| 补丁 | 代码锚点 | 复验结果 | 上游状态 |
|---|---|---|---|
| 1 驱动生命周期 | `src/wintun/adapter.rs` 的 `Drop` | 只关闭适配器；设备记录见 `docs/RELEASE_PIPELINE.md` | 0.4.2 会尝试删除驱动 |
| 2 NUL 终止 | `src/wintun/adapter.rs:53,54,70` | ✅ 存在且与说明一致 | 0.4.2 未修，待提 PR |
| 3 1168 回退 | `src/wintun.rs:92,95` | ✅ 存在且与说明一致 | 0.4.2 未修，待提 PR |
| 4 适配器索引 | `src/lib.rs` `index_impl` | ✅ 修复后 exists 真/假均正确 | 0.4.2 未修，待提 PR |

**注意**：`cargo`/CI 不会校验本文件，补丁只活在源码里。升级 `tappers` 时必须重放这四处并重跑 Windows 设备 TUN 用例（`two_node_real_tun_lifecycle_rpc_restart`）；上游发布修复后整体移除 vendored 副本与本说明。

## 许可证与洁净室

- 保留上游 `LICENSE-MIT` 与 `LICENSE-APACHE`，符合宽松许可证白名单。
- 本补丁为 MobiHop 独立编写的局部修正，不构成对任何私有协议/源码的复制（洁净室合规）。
