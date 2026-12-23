# MobiHop 插件市场

> 自动生成文件，请勿手工修改。修改 `data/plugins/*.yml` 后运行 `npm run build`。

插件通过仅修改 YAML 的 Pull Request 提交。所有发布包必须通过 Ed25519 签名并在本机可信公钥库中验签；未签名的远程/npm 插件会被拒绝安装。

| 插件 | ID | 版本 | 分类 | 运行时 | 平台 | 发布者 | 来源 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| [文件传输](https://github.com/xmwengxing/MobiHop) | `com.mobihop.file-transfer` | 0.6.2 | file-transfer | native-companion | windows, linux, macos | 官方 | npm:@mobihop/plugin-file-transfer |
| [中继部署](https://github.com/xmwengxing/MobiHop) | `com.mobihop.relay-deploy` | 0.1.0 | networking | native-companion | windows, linux, macos | 官方 | npm:@mobihop/plugin-relay-deploy |
| [远程桌面](https://github.com/xmwengxing/MobiHop) | `com.mobihop.remote-desktop` | 0.11.70 | remote-access | native-companion | windows, linux, macos | 官方 | npm:@mobihop/plugin-remote-desktop |

## 安装

```bash
# 搜索官方索引
mobihop plugin search 文件

# 安装已签名的 npm 包（需先信任官方签名公钥）
mobihop plugin trust add official-plugin-sign.pub --name official-plugin-sign
mobihop plugin install npm:@mobihop/plugin-file-transfer@0.6.2 --yes
```

提交规范见 [CONTRIBUTING.zh-CN.md](CONTRIBUTING.zh-CN.md)，机器可读索引见 `index.json`。
