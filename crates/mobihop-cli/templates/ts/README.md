# __NAME__（TypeScript 模板）

实验性：需要 Node 20+、`npm install` 安装 `@bytecodealliance/jco`。

```bash
npm install
npm test                    # node --test，无节点
npm run build               # 产出 plugin.wasm（jco componentize）
mobihop plugin pack . --key ../plugin.key
```

`src/plugin.js` 的 `mhop:plugin/host` import 依赖 jco 的 import bindings；
不同 jco 版本参数不同，升级时以 `jco componentize --help` 为准。Rust 模板是
默认支持路径，TS 模板不参与仓库验收脚本。
