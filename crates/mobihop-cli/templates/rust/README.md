# __NAME__

由 `mobihop plugin new` 生成的 MobiHop Wasm Component 示例插件。

## 10 分钟上手

```bash
mobihop plugin test .                       # 无节点：cargo test（Mock Host 断言 Host 调用）
mobihop plugin pack . --key ../plugin.key   # 构建 wasm、打包并写签名
mobihop plugin install dist/__ID__-0.1.0
mobihop plugin enable __ID__ --grant-all --allow-unsigned
```

没有签名密钥时先运行：

```bash
mobihop plugin keygen --out ../
mobihop plugin trust add ../plugin.pub --name local-dev
```

开发期热重载：

```bash
mobihop plugin dev . --once   # 构建一次并安装/启用
mobihop plugin dev .          # 监听源文件，变更后重新打包；节点最多 10s 后热重载
```

## 目录

- `src/logic.rs`：可在主机上单测的业务逻辑；
- `src/lib.rs`：WIT 导出（仅 wasm32 编译）；
- `tests/mock_host.rs`：无节点 Mock Host；
- `ui/`：沙箱 iframe 页面，只经 postMessage 调 Host API。

权限只在 `mhop-plugin.toml` 的 `[permissions]` 声明；运行时按“已授予集合”校验，
不要在代码里假设声明即已授权。
