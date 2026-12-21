# event-counter

第二个示例插件：Rust 后端统计事件，UI 通过 iframe postMessage 桥读取连接状态。

```bash
mobihop plugin test .          # Mock Host：计数器与 Host 调用断言
mobihop plugin pack .          # 产出 dist/com.example.event-counter-0.1.0
mobihop plugin install dist/com.example.event-counter-0.1.0
mobihop plugin enable com.example.event-counter --grant-all --allow-unsigned
```

`plugin.wasm` 由 `pack` 从本目录源码构建；仓库内提交的是同一命令生成的
可复现组件，不含 `target/`、测试或 `node_modules`。
