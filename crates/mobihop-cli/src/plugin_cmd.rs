//! `mobihop plugin ...`（MEP）。
//!
//! 管理本地 Manifests/包/Registry，不加载 Wasm，也不访问数据面。
//! Phase B 起启用/安装与节点控制 API 共用 [`PluginLifecycle`]：真实 ed25519 验证、
//! 可信公钥库（`<data_dir>/plugins/trust/trusted-keys.json`）与撤销名单都走同一份实现。
//! 未签名插件的启用仍必须显式 `--allow-unsigned`（仅限本地开发）。

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use clap::Subcommand;
use ed25519_dalek::{Signer, SigningKey};
use mhop_plugin::manifest::{Signature, MANIFEST_FILE};
use mhop_plugin::package::package_hash;
use mhop_plugin::signature::{
    encode_public_key, encode_signature_record, key_id_hex, signature_message,
};
use mhop_plugin::{
    InstalledPlugin, LifecycleOutcome, Permissions, PluginLifecycle, PluginManifest, PluginStore,
};
use rand::{rngs::OsRng, RngCore};

const RUST_TEMPLATE_FILES: &[(&str, &str)] = &[
    ("Cargo.toml", include_str!("../templates/rust/Cargo.toml")),
    (
        "mhop-plugin.toml",
        include_str!("../templates/rust/mhop-plugin.toml"),
    ),
    (
        "wit/plugin.wit",
        include_str!("../templates/rust/wit/plugin.wit"),
    ),
    ("src/lib.rs", include_str!("../templates/rust/src/lib.rs")),
    (
        "src/logic.rs",
        include_str!("../templates/rust/src/logic.rs"),
    ),
    (
        "tests/mock_host.rs",
        include_str!("../templates/rust/tests/mock_host.rs"),
    ),
    (
        "ui/index.html",
        include_str!("../templates/rust/ui/index.html"),
    ),
    ("ui/app.js", include_str!("../templates/rust/ui/app.js")),
    ("README.md", include_str!("../templates/rust/README.md")),
    (".gitignore", include_str!("../templates/rust/.gitignore")),
];
const TS_TEMPLATE_FILES: &[(&str, &str)] = &[
    (
        "mhop-plugin.toml",
        include_str!("../templates/ts/mhop-plugin.toml"),
    ),
    (
        "wit/plugin.wit",
        include_str!("../templates/ts/wit/plugin.wit"),
    ),
    ("package.json", include_str!("../templates/ts/package.json")),
    ("src/logic.js", include_str!("../templates/ts/src/logic.js")),
    (
        "src/plugin.js",
        include_str!("../templates/ts/src/plugin.js"),
    ),
    (
        "tests/logic.test.mjs",
        include_str!("../templates/ts/tests/logic.test.mjs"),
    ),
    (
        "ui/index.html",
        include_str!("../templates/ts/ui/index.html"),
    ),
    ("ui/app.js", include_str!("../templates/ts/ui/app.js")),
    ("README.md", include_str!("../templates/ts/README.md")),
    (".gitignore", include_str!("../templates/ts/.gitignore")),
];

#[derive(Subcommand)]
pub enum PluginAction {
    /// 从内置模板创建插件工程（默认 Rust + wit-bindgen）
    New {
        /// 插件目录名，也是包名
        name: String,
        /// rust | ts
        #[arg(long, default_value = "rust")]
        template: String,
        /// 反域名插件 ID（默认 com.example.<name>）
        #[arg(long)]
        id: Option<String>,
        /// 目标目录（默认 ./<name>）
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    /// 监听插件源码：构建 → 打包 → 安装/启用；节点 ≤10s 自动重载
    Dev {
        /// 插件目录（默认当前目录）
        #[arg(default_value = ".")]
        dir: PathBuf,
        /// 只构建/安装一次后退出
        #[arg(long)]
        once: bool,
        /// 轮询间隔（毫秒）
        #[arg(long, default_value_t = 500)]
        interval_ms: u64,
        /// cargo build 时禁用默认 feature（组件默认 feature 只能原生编译时用）
        #[arg(long)]
        no_default_features: bool,
    },
    /// 无节点运行插件工程自身的测试（Mock Host）
    Test {
        /// 插件目录（默认当前目录）
        #[arg(default_value = ".")]
        dir: PathBuf,
        /// wasm32 构建时禁用默认 feature
        #[arg(long)]
        no_default_features: bool,
    },
    /// 构建 wasm32-wasip2、按白名单打包，可选 ed25519 签名
    Pack {
        /// 插件目录（默认当前目录）
        #[arg(default_value = ".")]
        dir: PathBuf,
        /// 输出目录（默认 <dir>/dist）
        #[arg(long)]
        out: Option<PathBuf>,
        /// 私钥文件（keygen 生成）；省略则不签名
        #[arg(long)]
        key: Option<PathBuf>,
        /// 跳过构建，直接打包已有 entrypoint
        #[arg(long)]
        no_build: bool,
        /// wasm32 构建时禁用默认 feature（组件默认 feature 只能原生编译时用）
        #[arg(long)]
        no_default_features: bool,
    },
    /// 生成 ed25519 私钥与 minisign 兼容公钥记录
    Keygen {
        /// 输出目录（默认当前目录）
        #[arg(long, default_value = ".")]
        out: PathBuf,
        /// 文件名前缀：<name>.key / <name>.pub
        #[arg(long, default_value = "plugin")]
        name: String,
    },

    /// 列出已安装插件与状态
    List {
        /// 以 JSON 格式输出
        #[arg(long)]
        json: bool,
    },
    /// 只解析并校验 Manifest，不安装
    Inspect {
        /// 插件目录或 mhop-plugin.toml
        path: PathBuf,
        /// 以 JSON 格式输出
        #[arg(long)]
        json: bool,
    },
    /// 计算目录包的 SHA-256（与安装/签名使用同一规范化函数）
    Hash {
        /// 插件目录（根目录必须有 mhop-plugin.toml）
        path: PathBuf,
        /// 以 JSON 格式输出
        #[arg(long)]
        json: bool,
    },
    /// 对目录包就地签名（计算包哈希并写入 [signature]；不重建包，用于 native 目录包）
    Sign {
        /// 插件目录（根目录必须有 mhop-plugin.toml）
        path: PathBuf,
        /// 私钥文件（keygen 生成）
        #[arg(long)]
        key: PathBuf,
    },
    /// 安装本地插件目录，或 `npm:<pkg>[@<version|tag>]`（不执行包内脚本）
    Install {
        /// 插件目录，或 `npm:<pkg>[@<version|tag>]`
        source: String,
        /// npm registry（默认 https://registry.npmjs.org；仅 https 或回环 http）
        #[arg(long)]
        registry: Option<String>,
        /// 确认安装 npm 插件（远程包强制签名并按可信公钥库验签）
        #[arg(long)]
        yes: bool,
    },
    /// 升级到更高 semver 版本；旧版本保留以便 rollback
    Upgrade {
        /// 新版本插件目录
        path: PathBuf,
    },
    /// 回滚到最近一个历史版本
    Rollback {
        /// 插件 ID
        id: String,
        /// 确认回滚
        #[arg(long)]
        yes: bool,
    },
    /// 卸载插件（删除包目录与 Registry 记录）
    Remove {
        /// 插件 ID
        id: String,
        /// 确认删除
        #[arg(long)]
        yes: bool,
    },
    /// 启用插件；必须显式授予全部请求权限
    Enable {
        /// 插件 ID
        id: String,
        /// 授予 Manifest 请求的全部权限
        #[arg(long)]
        grant_all: bool,
        /// 逐项授权（可重复），例如 `network.read`
        #[arg(long = "grant")]
        grant: Vec<String>,
        /// 允许启用未签名/未验证的本地开发包
        #[arg(long)]
        allow_unsigned: bool,
    },
    /// 停用插件（保留包与授权记录）
    Disable {
        /// 插件 ID
        id: String,
    },
    /// 安全撤销插件：清空授权并标记 revoked
    Revoke {
        /// 插件 ID
        id: String,
        /// 确认撤销
        #[arg(long)]
        yes: bool,
    },
    /// 按当前可信公钥库重算信任，撤销已不可信的插件（节点启动也会自动执行）
    Enforce,
    /// 可信公钥与撤销名单（minisign 兼容）
    Trust {
        #[command(subcommand)]
        action: TrustAction,
    },
    /// 在插件市场索引中搜索插件
    Search {
        /// 关键词（匹配 id/名称/描述/标签/分类）
        query: Option<String>,
        /// 插件索引 URL（默认官方市场 index.json）
        #[arg(long)]
        index: Option<String>,
        /// 以 JSON 输出
        #[arg(long)]
        json: bool,
    },
    /// 校验插件市场 YAML（结构与可选远端 Manifest/签名 key）
    MarketValidate {
        /// YAML 文件或目录
        path: PathBuf,
        /// npm registry（默认 https://registry.npmjs.org）
        #[arg(long)]
        registry: Option<String>,
        /// 只做离线结构校验（不拉取 npm/bundle）
        #[arg(long)]
        offline: bool,
        /// 以 JSON 输出
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
pub enum TrustAction {
    /// 列出可信公钥与已撤销的包哈希
    List,
    /// 添加或更新可信公钥（minisign `.pub` 文件路径，或单行 base64 公钥记录）
    Add {
        /// `.pub` 文件路径或 base64 公钥记录
        key: String,
        /// 备注名（如发布者或团队）
        #[arg(long, default_value = "")]
        name: String,
    },
    /// 撤销可信公钥；其签名且已安装的插件会被一并撤销
    Revoke {
        /// key id（16 位十六进制）或备注名
        key: String,
        /// 确认撤销
        #[arg(long)]
        yes: bool,
    },
    /// 删除可信公钥（不再信任，但不改动已安装插件状态）
    Remove {
        /// key id（16 位十六进制）或备注名
        key: String,
        /// 确认删除
        #[arg(long)]
        yes: bool,
    },
    /// 撤销某个包哈希（供应链事故：该包从此拒绝安装与启用）
    RevokePackage {
        /// 64 位十六进制包哈希
        hash: String,
        /// 撤销原因（写入撤销名单）
        #[arg(long, default_value = "")]
        reason: String,
        /// 确认撤销
        #[arg(long)]
        yes: bool,
    },
}

pub fn action_uses_json(action: &PluginAction) -> bool {
    matches!(
        action,
        PluginAction::List { json: true }
            | PluginAction::Inspect { json: true, .. }
            | PluginAction::Hash { json: true, .. }
            | PluginAction::Search { json: true, .. }
            | PluginAction::MarketValidate { json: true, .. }
    )
}

pub async fn run(data_dir: &Path, action: PluginAction) -> Result<()> {
    let lifecycle = PluginLifecycle::new(data_dir);
    let store = lifecycle.store();
    match action {
        PluginAction::New {
            name,
            template,
            id,
            dir,
        } => new_project(&name, &template, id.as_deref(), dir.as_deref()),
        PluginAction::Dev {
            dir,
            once,
            interval_ms,
            no_default_features,
        } => dev_project(data_dir, &dir, once, interval_ms, no_default_features),
        PluginAction::Test {
            dir,
            no_default_features,
        } => test_project(&dir, no_default_features),
        PluginAction::Pack {
            dir,
            out,
            key,
            no_build,
            no_default_features,
        } => pack_project(
            &dir,
            out.as_deref(),
            key.as_deref(),
            !no_build,
            no_default_features,
        )
        .map(|_| ()),
        PluginAction::Keygen { out, name } => keygen(&out, &name),
        PluginAction::List { json } => {
            let plugins = store.list()?;
            if json {
                let items: Vec<serde_json::Value> = plugins
                    .iter()
                    .map(|(id, p)| {
                        serde_json::json!({
                            "id": id,
                            "name": p.manifest.name,
                            "version": p.manifest.version,
                            "pluginType": p.manifest.plugin_type,
                            "runtime": p.manifest.runtime,
                            "state": p.state,
                            "trust": p.trust,
                            "packageHash": p.package_hash,
                            "grantedPermissions": p.granted.requested_keys(),
                        })
                    })
                    .collect();
                println!("{}", serde_json::to_string_pretty(&items)?);
            } else {
                print_list(&plugins);
            }
            Ok(())
        }
        PluginAction::Inspect { path, json } => {
            let manifest = PluginStore::inspect(&path)?;
            if json {
                let trust = inspect_manifest_trust(&lifecycle, &manifest);
                let out = serde_json::json!({
                    "manifest": manifest,
                    "trust": trust,
                });
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else {
                print_manifest(&manifest);
                print_manifest_trust(&lifecycle, &manifest);
            }
            Ok(())
        }
        PluginAction::Hash { path, json } => {
            let root = plugin_root(&path)?;
            let manifest = PluginStore::inspect(&root)?;
            let hash = package_hash(&root)?;
            if json {
                let out = serde_json::json!({
                    "id": manifest.id,
                    "version": manifest.version,
                    "sha256": hash,
                });
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else {
                // stdout 只留哈希，便于打包脚本直接取；可读信息走 stderr。
                eprintln!("plugin {} {}: {}", manifest.id, manifest.version, hash);
                println!("{hash}");
            }
            Ok(())
        }
        PluginAction::Sign { path, key } => {
            // 就地签名：包哈希不含 [signature]，写入签名块不改变哈希。
            let root = plugin_root(&path)?;
            let mut manifest = PluginStore::inspect(&root)?;
            let hash = package_hash(&root)?;
            let signing_key = read_signing_key(&key)?;
            let public = signing_key.verifying_key().to_bytes();
            let key_id = [
                public[0], public[1], public[2], public[3], public[4], public[5], public[6],
                public[7],
            ];
            let message = signature_message(&hash)?;
            let signature = signing_key.sign(message.as_bytes());
            manifest.signature = Some(Signature {
                algorithm: Some("ed25519".into()),
                public_key: Some(encode_public_key(&key_id, &public)),
                signature: Some(encode_signature_record(
                    &key_id,
                    &signature.to_bytes(),
                    false,
                )),
                hash: Some(hash.clone()),
            });
            std::fs::write(root.join(MANIFEST_FILE), toml::to_string_pretty(&manifest)?)?;
            println!(
                "已签名: {} key {} / hash {hash}",
                manifest.id,
                key_id_hex(&key_id)
            );
            Ok(())
        }
        PluginAction::Install {
            source,
            registry,
            yes,
        } => {
            if source.starts_with("npm:") {
                crate::plugin_market::install_npm(data_dir, &source, registry.as_deref(), yes).await
            } else {
                let outcome = lifecycle.install_path(Path::new(&source))?;
                print_install(&outcome);
                Ok(())
            }
        }
        PluginAction::Upgrade { path } => {
            let outcome = lifecycle.upgrade_path(&path)?;
            let old_version = outcome
                .plugin
                .history
                .last()
                .map(|version| version.manifest.version.as_str())
                .unwrap_or("-");
            println!(
                "已升级: {} {old_version} -> {}",
                outcome.plugin.manifest.id, outcome.plugin.manifest.version
            );
            print_common(&outcome);
            Ok(())
        }
        PluginAction::Rollback { id, yes } => {
            if !yes {
                bail!("拒绝回滚 {id}: 请加 --yes 确认");
            }
            let outcome = lifecycle.rollback(&id)?;
            println!(
                "已回滚: {} -> {}",
                outcome.plugin.manifest.id, outcome.plugin.manifest.version
            );
            print_common(&outcome);
            Ok(())
        }
        PluginAction::Remove { id, yes } => {
            if !yes {
                bail!("拒绝删除 {id}: 请加 --yes 确认");
            }
            lifecycle.remove(&id)?;
            println!("已卸载: {id}");
            Ok(())
        }
        PluginAction::Enable {
            id,
            grant_all,
            grant,
            allow_unsigned,
        } => {
            let plugin_store = store
                .get(&id)?
                .ok_or_else(|| anyhow::anyhow!("插件 {id} 未安装；先执行 plugin install"))?;
            if !grant_all && grant.is_empty() {
                let requested = plugin_store.manifest.permissions.requested_keys();
                if !requested.is_empty() {
                    println!("请求权限: {}", requested.join(", "));
                    bail!("拒绝启用 {id}: 需要 --grant-all 或逐项 --grant");
                }
            }
            let outcome = lifecycle.enable(&id, grant_all, &grant, allow_unsigned)?;
            println!("已启用: {}", outcome.plugin.manifest.id);
            println!("状态:   {}", outcome.plugin.state.as_str());
            print_granted(&outcome.plugin.granted);
            print_warnings(&outcome);
            Ok(())
        }
        PluginAction::Disable { id } => {
            let outcome = lifecycle.disable(&id)?;
            println!(
                "已停用: {} ({})",
                outcome.plugin.manifest.id,
                outcome.plugin.state.as_str()
            );
            print_warnings(&outcome);
            Ok(())
        }
        PluginAction::Revoke { id, yes } => {
            if !yes {
                bail!("拒绝撤销 {id}: 请加 --yes 确认");
            }
            let revoked = store.revoke(&id)?;
            println!(
                "已撤销: {} ({})",
                revoked.manifest.id,
                revoked.state.as_str()
            );
            println!("授权已清空；受保护 Host API 应在运行时全部拒绝。");
            Ok(())
        }
        PluginAction::Enforce => {
            let report = lifecycle.enforce_revocations()?;
            if !report.changed() {
                println!("没有需要撤销的插件。");
            } else {
                for id in &report.revoked {
                    println!("已撤销: {id}");
                }
                for id in &report.skipped {
                    println!("跳过:   {id}");
                }
            }
            Ok(())
        }
        PluginAction::Trust { action } => run_trust(&lifecycle, action),
        PluginAction::Search { query, index, json } => {
            crate::plugin_market::search(query.as_deref(), index.as_deref(), json).await
        }
        PluginAction::MarketValidate {
            path,
            registry,
            offline,
            json,
        } => crate::plugin_market::market_validate(&path, registry.as_deref(), offline, json).await,
    }
}

fn run_trust(lifecycle: &PluginLifecycle, action: TrustAction) -> Result<()> {
    let trust = lifecycle.trust_store();
    match action {
        TrustAction::List => {
            let view = trust.load()?;
            println!("可信公钥库: {}", trust.path().display());
            if view.keys().is_empty() {
                println!("（暂无可信公钥；未签名包只能用 --allow-unsigned 本地启用）");
            } else {
                println!("{:<18}  {:<24}  {:<20}  STATUS", "KEY ID", "NAME", "ADDED");
                for key in view.keys() {
                    println!(
                        "{:<18}  {:<24}  {:<20}  {}",
                        key.key_id,
                        if key.name.is_empty() { "-" } else { &key.name },
                        format_utc(key.added_at_ms),
                        if key.revoked { "revoked" } else { "trusted" }
                    );
                }
            }
            if !view.revoked_packages().is_empty() {
                println!();
                println!("已撤销的包哈希:");
                for package in view.revoked_packages() {
                    println!(
                        "  {}  {}  {}",
                        package.package_hash,
                        format_utc(package.revoked_at_ms),
                        if package.reason.is_empty() {
                            "-"
                        } else {
                            &package.reason
                        }
                    );
                }
            }
            Ok(())
        }
        TrustAction::Add { key, name } => {
            let encoded = read_key_material(&key)?;
            let added = trust.add_key(&encoded, &name)?;
            println!("已信任公钥: {}（{}）", added.key_id, trust.path().display());
            Ok(())
        }
        TrustAction::Revoke { key, yes } => {
            if !yes {
                bail!("拒绝撤销公钥 {key}: 请加 --yes 确认");
            }
            let revoked = trust.revoke_key(&key)?;
            println!("已撤销公钥: {}", revoked.key_id);
            let report = lifecycle.enforce_revocations()?;
            if report.changed() {
                println!("受影响插件: {}", report.revoked.join(", "));
            }
            Ok(())
        }
        TrustAction::Remove { key, yes } => {
            if !yes {
                bail!("拒绝删除公钥 {key}: 请加 --yes 确认");
            }
            let removed = trust.remove_key(&key)?;
            println!("已删除公钥: {}", removed.key_id);
            println!("已安装插件状态未变；如需停用请执行 plugin disable。");
            Ok(())
        }
        TrustAction::RevokePackage { hash, reason, yes } => {
            if !yes {
                bail!("拒绝撤销包 {hash}: 请加 --yes 确认");
            }
            let revoked = trust.revoke_package(&hash, &reason)?;
            println!("已撤销包: {}", revoked.package_hash);
            let report = lifecycle.enforce_revocations()?;
            if report.changed() {
                println!("受影响插件: {}", report.revoked.join(", "));
            }
            Ok(())
        }
    }
}

/// 公钥参数既接受文件路径，也接受直接粘贴的 base64 记录。
fn read_key_material(source: &str) -> Result<String> {
    let path = Path::new(source);
    if path.is_file() {
        return Ok(std::fs::read_to_string(path)?);
    }
    Ok(source.to_string())
}

fn print_install(outcome: &LifecycleOutcome) {
    let plugin = &outcome.plugin;
    println!("已安装: {}", plugin.manifest.id);
    print_common(outcome);
}

fn print_common(outcome: &LifecycleOutcome) {
    let plugin = &outcome.plugin;
    println!("版本:     {}", plugin.manifest.version);
    println!("状态:     {}", plugin.state.as_str());
    println!("信任:     {}", plugin.trust.as_str());
    println!("包哈希:   {}", plugin.package_hash);
    if let Some(key_id) = signature_key_id(plugin) {
        println!("签名密钥: {key_id}");
    }
    print_permissions(&plugin.manifest.permissions);
    print_warnings(outcome);
}

fn print_warnings(outcome: &LifecycleOutcome) {
    if outcome.warnings.is_empty() {
        return;
    }
    println!();
    for warning in &outcome.warnings {
        println!("注意: {warning}");
    }
}

fn signature_key_id(plugin: &InstalledPlugin) -> Option<String> {
    plugin
        .manifest
        .signature
        .as_ref()
        .and_then(|signature| signature.public_key.as_deref())
        .and_then(|encoded| mhop_plugin::parse_public_key(encoded).ok())
        .map(|record| mhop_plugin::key_id_hex(&record.key_id))
}

fn inspect_manifest_trust(
    lifecycle: &PluginLifecycle,
    manifest: &PluginManifest,
) -> serde_json::Value {
    let Some(signature) = manifest.signature.as_ref() else {
        return serde_json::json!({ "status": "unsigned", "keyId": serde_json::Value::Null });
    };
    let pub_key = signature.public_key.as_deref().map(str::trim).unwrap_or("");
    let sig_val = signature.signature.as_deref().map(str::trim).unwrap_or("");
    let hash_val = signature.hash.as_deref().map(str::trim).unwrap_or("");
    if pub_key.is_empty() && sig_val.is_empty() && hash_val.is_empty() {
        return serde_json::json!({ "status": "unsigned", "keyId": serde_json::Value::Null });
    }
    if pub_key.is_empty() || sig_val.is_empty() || hash_val.is_empty() {
        return serde_json::json!({ "status": "incomplete", "keyId": serde_json::Value::Null });
    }
    let Ok(record) = mhop_plugin::parse_public_key(pub_key) else {
        return serde_json::json!({ "status": "invalid-key", "keyId": serde_json::Value::Null });
    };
    let key_id = mhop_plugin::key_id_hex(&record.key_id);
    match lifecycle.trust_store().load() {
        Ok(view) => match view.keys().iter().find(|key| key.key_id == key_id) {
            Some(key) if key.revoked => {
                serde_json::json!({ "status": "revoked", "keyId": key_id, "name": key.name })
            }
            Some(key) => {
                serde_json::json!({ "status": "trusted", "keyId": key_id, "name": key.name })
            }
            None => serde_json::json!({ "status": "untrusted", "keyId": key_id }),
        },
        Err(err) => {
            serde_json::json!({ "status": "store-error", "keyId": key_id, "error": err.to_string() })
        }
    }
}

fn print_manifest_trust(lifecycle: &PluginLifecycle, manifest: &PluginManifest) {
    let Some(signature) = manifest.signature.as_ref() else {
        println!("信任状态:   未签名（仅本地开发，启用需 --allow-unsigned）");
        return;
    };
    let pub_key = signature.public_key.as_deref().map(str::trim).unwrap_or("");
    let sig_val = signature.signature.as_deref().map(str::trim).unwrap_or("");
    let hash_val = signature.hash.as_deref().map(str::trim).unwrap_or("");
    if pub_key.is_empty() && sig_val.is_empty() && hash_val.is_empty() {
        println!("信任状态:   未签名（仅本地开发，启用需 --allow-unsigned）");
        return;
    }
    if pub_key.is_empty() || sig_val.is_empty() || hash_val.is_empty() {
        println!("信任状态:   签名块不完整");
        return;
    }
    let Ok(record) = mhop_plugin::parse_public_key(pub_key) else {
        println!("信任状态:   公钥记录无法解析");
        return;
    };
    let key_id = mhop_plugin::key_id_hex(&record.key_id);
    match lifecycle.trust_store().load() {
        Ok(view) => match view.keys().iter().find(|key| key.key_id == key_id) {
            Some(key) if key.revoked => {
                println!("信任状态:   公钥 {key_id} 已撤销（此包会被拒绝安装）");
            }
            Some(key) => {
                let name = if key.name.is_empty() { "-" } else { &key.name };
                println!("信任状态:   公钥 {key_id} 可信（{name}）");
            }
            None => {
                println!("信任状态:   公钥 {key_id} 不在可信库（先执行 plugin trust add）");
            }
        },
        Err(error) => println!("信任状态:   无法读取可信库（{error}）"),
    }
}

fn format_utc(ms: u64) -> String {
    // 只用于人读：不引入时间库，按天/时/分/秒粗算 UTC 时间戳。
    let seconds = ms / 1000;
    let days = seconds / 86_400;
    let rest = seconds % 86_400;
    format!(
        "{days}d {:02}:{:02}:{:02}Z",
        rest / 3600,
        (rest % 3600) / 60,
        rest % 60
    )
}

fn print_list(plugins: &[(String, InstalledPlugin)]) {
    if plugins.is_empty() {
        println!("（暂无已安装插件）");
        return;
    }
    println!(
        "{:<32}  {:<10}  {:<20}  {:<18}  {:<12}  {:<10}  {:<12}  GRANTS",
        "ID", "VERSION", "TYPE", "RUNTIME", "STATE", "TRUST", "HASH"
    );
    for (id, plugin) in plugins {
        println!(
            "{:<32}  {:<10}  {:<20}  {:<18}  {:<12}  {:<10}  {:<12}  {}",
            id,
            plugin.manifest.version,
            plugin.manifest.plugin_type.as_str(),
            plugin.manifest.runtime.as_str(),
            plugin.state.as_str(),
            plugin.trust.as_str(),
            plugin.package_hash.get(..12).unwrap_or("-"),
            if plugin.granted.requested_keys().is_empty() {
                "-".to_string()
            } else {
                plugin.granted.requested_keys().join(",")
            }
        );
    }
}

fn print_manifest(manifest: &PluginManifest) {
    println!("ID:          {}", manifest.id);
    println!("名称:        {}", manifest.name);
    println!("版本:        {}", manifest.version);
    println!("类型:        {}", manifest.plugin_type.as_str());
    println!("运行时:      {}", manifest.runtime.as_str());
    println!(
        "入口:        {}",
        manifest.entrypoint.as_deref().unwrap_or("-")
    );
    if let Some(desc) = &manifest.description {
        println!("描述:        {desc}");
    }
    if let Some(declarative) = &manifest.declarative {
        for service in &declarative.services {
            println!(
                "声明服务:    {} {} 127.0.0.1:{} -> {}:{}",
                service.name,
                service.protocol.as_str(),
                service.listen_port,
                service.target_host,
                service.target_port
            );
        }
    }
    if let Some(external) = &manifest.external {
        println!("外部协议:    {}", external.protocol.as_str());
    }
    println!(
        "最低版本:    {}",
        manifest.min_mobihop_version.as_deref().unwrap_or("-")
    );
    println!(
        "支持系统:    {}",
        if manifest.supported_os.is_empty() {
            "-".to_string()
        } else {
            manifest.supported_os.join(", ")
        }
    );
    print_permissions(&manifest.permissions);
    println!(
        "签名:        {}",
        if manifest.is_unsigned() {
            "未签名/未验证（本地开发）"
        } else {
            "已声明签名材料（尚未验证）"
        }
    );
}

fn print_permissions(permissions: &Permissions) {
    let keys = permissions.requested_keys();
    if keys.is_empty() {
        println!("请求权限:    （无）");
    } else {
        println!("请求权限:    {}", keys.join(", "));
    }
}

fn print_granted(permissions: &Permissions) {
    let keys = permissions.requested_keys();
    if keys.is_empty() {
        println!("已授权:     （无）");
    } else {
        println!("已授权:     {}", keys.join(", "));
    }
}

fn slugify(name: &str) -> String {
    let mut slug = String::new();
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
        } else if !slug.ends_with('-') {
            slug.push('-');
        }
    }
    let slug = slug.trim_matches('-');
    if slug.is_empty() {
        "plugin".to_string()
    } else {
        slug.to_string()
    }
}

fn render_template(files: &[(&str, &str)], replacements: &[(&str, &str)]) -> Vec<(String, String)> {
    files
        .iter()
        .map(|(path, body)| {
            let mut rendered = (*body).to_string();
            for (from, to) in replacements {
                rendered = rendered.replace(from, to);
            }
            ((*path).to_string(), rendered)
        })
        .collect()
}

fn new_project(name: &str, template: &str, id: Option<&str>, dir: Option<&Path>) -> Result<()> {
    let files = match template {
        "rust" => RUST_TEMPLATE_FILES,
        "ts" => TS_TEMPLATE_FILES,
        other => bail!("未知模板 {other}；可选 rust | ts"),
    };
    let dir = dir
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from(name));
    if dir.exists() {
        let non_empty = fs::read_dir(&dir)?.next().is_some();
        if non_empty {
            bail!("目标目录 {} 已存在且非空", dir.display());
        }
    }
    let slug = slugify(name);
    let crate_name = format!("mhop_{}_plugin", slug.replace('-', "_"));
    let plugin_id = id
        .map(str::to_string)
        .unwrap_or_else(|| format!("com.example.{slug}"));
    let display = name.trim();
    let display = if display.is_empty() { &slug } else { display };
    let replacements = [
        ("__ID__", plugin_id.as_str()),
        ("__NAME__", display),
        ("__CRATE__", crate_name.as_str()),
        ("__DESCRIPTION__", "由 MobiHop 插件模板生成的示例插件"),
    ];
    let rendered = render_template(files, &replacements);
    fs::create_dir_all(&dir)?;
    for (rel, body) in rendered {
        let path = dir.join(&rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&path, body).with_context(|| format!("写入 {}", path.display()))?;
    }
    // 立刻用与安装相同的解析器校验一遍，避免生成一个装不进去的工程。
    if let Err(error) = PluginStore::inspect(&dir) {
        let _ = fs::remove_dir_all(&dir);
        return Err(error.into());
    }
    println!("已创建 {} 模板插件: {}", template, dir.display());
    println!("插件 ID: {plugin_id}");
    println!("下一步:");
    println!("  cd {}", dir.display());
    println!("  mobihop plugin test .");
    println!("  mobihop plugin dev . --once");
    Ok(())
}

/// 把 `plugin hash` / `plugin sign` 的入参（目录或 `mhop-plugin.toml`）解析成插件根目录。
fn plugin_root(path: &Path) -> Result<PathBuf> {
    if path.is_file() {
        if path.file_name().and_then(|name| name.to_str()) != Some(MANIFEST_FILE) {
            bail!("需要插件目录或 {}，收到 {}", MANIFEST_FILE, path.display());
        }
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        return Ok(if parent.as_os_str().is_empty() {
            PathBuf::from(".")
        } else {
            parent.to_path_buf()
        });
    }
    Ok(path.to_path_buf())
}

/// 构造 npm 命令；Windows 上 npm 是 `npm.cmd`，CreateProcess 不会直接解析 `.cmd`。
fn npm_command() -> Command {
    #[cfg(windows)]
    {
        let mut command = Command::new("cmd");
        command.args(["/C", "npm"]);
        command
    }
    #[cfg(not(windows))]
    {
        Command::new("npm")
    }
}

fn run_status(mut command: Command, what: &str) -> Result<()> {
    let status = command
        .status()
        .with_context(|| format!("无法执行 {what}"))?;
    if !status.success() {
        bail!("{what} 失败（exit {status}）");
    }
    Ok(())
}

fn test_project(dir: &Path, no_default_features: bool) -> Result<()> {
    let dir = dir.to_path_buf();
    if dir.join("Cargo.toml").is_file() {
        let mut test = Command::new("cargo");
        test.arg("test").current_dir(&dir);
        run_status(test, "cargo test")?;
        // Mock Host 测逻辑；再编译一次 wasm32 目标，确保 WIT 导出真的能生成组件。
        let mut build = Command::new("cargo");
        build.arg("build");
        if no_default_features {
            build.arg("--no-default-features");
        }
        build.args(["--target", "wasm32-wasip2"]).current_dir(&dir);
        let label = if no_default_features {
            "cargo build --no-default-features --target wasm32-wasip2"
        } else {
            "cargo build --target wasm32-wasip2"
        };
        run_status(build, label)?;
        println!("测试通过（逻辑 + wasm32-wasip2 组件编译）");
        return Ok(());
    }
    if dir.join("package.json").is_file() {
        let mut test = npm_command();
        test.args(["test"]).current_dir(&dir);
        run_status(test, "npm test")?;
        println!("测试通过（Node 测试）");
        return Ok(());
    }
    bail!(
        "{} 下没有 Cargo.toml 或 package.json；先在插件工程目录运行",
        dir.display()
    )
}

fn build_plugin(dir: &Path, no_default_features: bool) -> Result<PathBuf> {
    if dir.join("Cargo.toml").is_file() {
        let mut command = Command::new("cargo");
        command.arg("build").arg("--release");
        if no_default_features {
            command.arg("--no-default-features");
        }
        command.args(["--target", "wasm32-wasip2"]).current_dir(dir);
        let label = if no_default_features {
            "cargo build --no-default-features --target wasm32-wasip2"
        } else {
            "cargo build --target wasm32-wasip2"
        };
        run_status(command, label)?;
        let cargo: toml::Value = toml::from_str(&fs::read_to_string(dir.join("Cargo.toml"))?)?;
        let package = cargo
            .get("package")
            .and_then(|v| v.get("name"))
            .and_then(toml::Value::as_str)
            .ok_or_else(|| anyhow!("Cargo.toml 缺少 package.name"))?;
        // workspace 成员（如 plugins/remote-desktop）的产物在 workspace 根 target/，
        // 不在插件目录下；向 cargo 要真实的 target_directory，避免打包失败。
        let target_dir = cargo_target_dir(dir)?;
        let wasm = target_dir
            .join("wasm32-wasip2/release")
            .join(format!("{}.wasm", package.replace('-', "_")));
        if !wasm.is_file() {
            bail!(
                "构建完成但找不到 {}；确认 crate-type 含 cdylib",
                wasm.display()
            );
        }
        return Ok(wasm);
    }
    if dir.join("package.json").is_file() {
        let mut command = npm_command();
        command.args(["run", "build"]).current_dir(dir);
        run_status(command, "npm run build")?;
        return Ok(dir.join("plugin.wasm"));
    }
    bail!("{} 下没有可构建的工程", dir.display())
}

fn cargo_target_dir(dir: &Path) -> Result<PathBuf> {
    let output = Command::new("cargo")
        .args(["metadata", "--format-version", "1", "--no-deps"])
        .current_dir(dir)
        .output()
        .context("无法执行 cargo metadata")?;
    if !output.status.success() {
        bail!(
            "cargo metadata 失败: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    let metadata: serde_json::Value =
        serde_json::from_slice(&output.stdout).context("cargo metadata 返回了非法 JSON")?;
    metadata
        .get("target_directory")
        .and_then(serde_json::Value::as_str)
        .map(PathBuf::from)
        .ok_or_else(|| anyhow!("cargo metadata 缺少 target_directory"))
}

fn copy_tree(src: &Path, dst: &Path) -> Result<()> {
    if !src.exists() {
        return Ok(());
    }
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if matches!(
            name_str.as_ref(),
            "node_modules" | "target" | ".git" | ".mhop-dev"
        ) {
            continue;
        }
        let file_type = entry.file_type()?;
        if file_type.is_symlink() {
            continue;
        }
        let to = dst.join(&name);
        if file_type.is_dir() {
            fs::create_dir_all(&to)?;
            copy_tree(&entry.path(), &to)?;
        } else if file_type.is_file() {
            fs::copy(entry.path(), &to)?;
        }
    }
    Ok(())
}

fn read_signing_key(path: &Path) -> Result<SigningKey> {
    let text = fs::read_to_string(path).with_context(|| format!("读取私钥 {}", path.display()))?;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("untrusted comment") {
            continue;
        }
        let bytes = STANDARD
            .decode(line)
            .with_context(|| format!("私钥 {} 不是 base64", path.display()))?;
        if bytes.len() < 32 {
            bail!("私钥至少需要 32 字节种子");
        }
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&bytes[..32]);
        return Ok(SigningKey::from_bytes(&seed));
    }
    bail!("私钥 {} 没有密钥行", path.display())
}

fn unique_suffix() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{}-{nanos}", std::process::id())
}

fn pack_project(
    dir: &Path,
    out: Option<&Path>,
    key: Option<&Path>,
    build: bool,
    no_default_features: bool,
) -> Result<PathBuf> {
    let dir = dir.to_path_buf();
    let mut manifest = PluginStore::inspect(&dir)?;
    let entrypoint = manifest
        .entrypoint
        .clone()
        .ok_or_else(|| anyhow!("Manifest 没有 entrypoint，无法打包"))?;
    let built = if build {
        Some(build_plugin(&dir, no_default_features)?)
    } else {
        None
    };
    let source_entry = built.unwrap_or_else(|| dir.join(&entrypoint));
    if !source_entry.is_file() {
        bail!(
            "找不到入口 {}；先运行 plugin pack（不带 --no-build）或补齐文件",
            source_entry.display()
        );
    }
    let out_dir = out
        .map(Path::to_path_buf)
        .unwrap_or_else(|| dir.join("dist"));
    fs::create_dir_all(&out_dir)?;
    let final_dir = out_dir.join(format!("{}-{}", manifest.id, manifest.version));
    if final_dir.exists() {
        bail!(
            "输出目录 {} 已存在；先删除或换 --out（不自动覆盖已发布包）",
            final_dir.display()
        );
    }
    let stage = out_dir.join(format!(".stage-{}", unique_suffix()));
    fs::create_dir_all(&stage)?;
    let copied = (|| -> Result<()> {
        // 入口允许嵌套相对路径（例如内置插件的 `bin/mobihop-relay-deploy.exe`）：
        // 先建父目录再复制，否则 stage 目录下没有 `bin/` 会直接报错。
        let dest_entry = stage.join(&entrypoint);
        if let Some(parent) = dest_entry.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("创建入口目录 {}", parent.display()))?;
        }
        fs::copy(&source_entry, &dest_entry)
            .with_context(|| format!("复制入口 {}", source_entry.display()))?;
        for name in ["README.md", "LICENSE", "CHANGELOG.md"] {
            let file = dir.join(name);
            if file.is_file() {
                fs::copy(&file, stage.join(name))?;
            }
        }
        for name in ["ui", "assets", "icons"] {
            copy_tree(&dir.join(name), &stage.join(name))?;
        }
        fs::write(
            stage.join(MANIFEST_FILE),
            toml::to_string_pretty(&manifest)?,
        )?;
        let hash = package_hash(&stage)?;
        if let Some(key_path) = key {
            let signing_key = read_signing_key(key_path)?;
            let public = signing_key.verifying_key().to_bytes();
            let key_id = [
                public[0], public[1], public[2], public[3], public[4], public[5], public[6],
                public[7],
            ];
            let message = signature_message(&hash)?;
            let signature = signing_key.sign(message.as_bytes());
            manifest.signature = Some(Signature {
                algorithm: Some("ed25519".into()),
                public_key: Some(encode_public_key(&key_id, &public)),
                signature: Some(encode_signature_record(
                    &key_id,
                    &signature.to_bytes(),
                    false,
                )),
                hash: Some(hash.clone()),
            });
            fs::write(
                stage.join(MANIFEST_FILE),
                toml::to_string_pretty(&manifest)?,
            )?;
            println!("已签名: key {} / hash {hash}", key_id_hex(&key_id));
        } else {
            println!("未签名包: hash {hash}");
        }
        fs::rename(&stage, &final_dir)?;
        Ok(())
    })();
    if copied.is_err() {
        let _ = fs::remove_dir_all(&stage);
    }
    copied?;
    println!("已打包: {}", final_dir.display());
    Ok(final_dir)
}

fn install_dev_package(data_dir: &Path, package: &Path) -> Result<()> {
    let lifecycle = PluginLifecycle::new(data_dir);
    let store = lifecycle.store();
    let manifest = PluginStore::inspect(package)?;
    if store.get(&manifest.id)?.is_some() {
        lifecycle.remove(&manifest.id)?;
    }
    lifecycle.install_path(package)?;
    lifecycle.enable(&manifest.id, true, &[], true)?;
    println!(
        "已安装并启用: {} {}（节点 ≤10s 内重载）",
        manifest.id, manifest.version
    );
    Ok(())
}

fn snapshot_sources(root: &Path) -> Result<BTreeMap<String, (u64, u128)>> {
    fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<String, (u64, u128)>) -> Result<()> {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if matches!(
                name.as_ref(),
                "target" | "node_modules" | ".git" | "dist" | ".mhop-dev"
            ) {
                continue;
            }
            let path = entry.path();
            let ty = entry.file_type()?;
            if ty.is_symlink() {
                continue;
            }
            if ty.is_dir() {
                walk(root, &path, out)?;
            } else if ty.is_file() {
                let meta = entry.metadata()?;
                let modified = meta
                    .modified()
                    .ok()
                    .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_nanos())
                    .unwrap_or(0);
                let rel = path
                    .strip_prefix(root)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .to_string();
                out.insert(rel, (meta.len(), modified));
            }
        }
        Ok(())
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out)?;
    Ok(out)
}

fn dev_project(
    data_dir: &Path,
    dir: &Path,
    once: bool,
    interval_ms: u64,
    no_default_features: bool,
) -> Result<()> {
    let dir = dir.to_path_buf();
    let manifest = PluginStore::inspect(&dir)?;
    let dev_root = dir.join("target/mhop-dev");
    fs::create_dir_all(&dev_root)?;
    let mut cycle = 0u64;
    loop {
        cycle += 1;
        let out = dev_root.join(format!("{cycle}-{}", unique_suffix()));
        let package = pack_project(&dir, Some(&out), None, true, no_default_features)?;
        install_dev_package(data_dir, &package)?;
        let _ = fs::remove_dir_all(&out);
        if once {
            return Ok(());
        }
        let previous = snapshot_sources(&dir)?;
        println!(
            "监听 {}（{}ms 轮询）；修改源文件后自动重打包，Ctrl-C 退出",
            dir.display(),
            interval_ms.max(100)
        );
        loop {
            std::thread::sleep(Duration::from_millis(interval_ms.max(100)));
            let current = snapshot_sources(&dir)?;
            if current != previous {
                // 等编辑器/格式化器写完一轮再构建，避免半截文件。
                std::thread::sleep(Duration::from_millis(250));
                break;
            }
        }
        println!("检测到变更，重新构建 {}…", manifest.id);
    }
}

fn keygen(out: &Path, name: &str) -> Result<()> {
    fs::create_dir_all(out)?;
    let key_path = out.join(format!("{name}.key"));
    let pub_path = out.join(format!("{name}.pub"));
    if key_path.exists() || pub_path.exists() {
        bail!(
            "{} 或 {} 已存在；换 --name 或先移走",
            key_path.display(),
            pub_path.display()
        );
    }
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    let signing_key = SigningKey::from_bytes(&seed);
    let public = signing_key.verifying_key().to_bytes();
    let key_id = [
        public[0], public[1], public[2], public[3], public[4], public[5], public[6], public[7],
    ];
    let mut key_options = fs::OpenOptions::new();
    key_options.write(true).create_new(true);
    #[cfg(unix)]
    {
        // 私钥必须仅属主可读写（0600）；默认 umask 下 OpenOptions 会落到 0644。
        use std::os::unix::fs::OpenOptionsExt;
        key_options.mode(0o600);
    }
    let mut key_file = key_options.open(&key_path)?;
    let key_result = (|| -> Result<()> {
        writeln!(
            key_file,
            "# MobiHop plugin signing key (base64 seed, keep secret)"
        )?;
        writeln!(key_file, "{}", STANDARD.encode(signing_key.to_bytes()))?;
        key_file.sync_all()?;
        Ok(())
    })();
    if let Err(error) = key_result {
        drop(key_file);
        let _ = fs::remove_file(&key_path);
        return Err(error);
    }
    drop(key_file);
    let pub_result = (|| -> Result<()> {
        let mut pub_file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&pub_path)?;
        writeln!(pub_file, "untrusted comment: MobiHop plugin public key")?;
        writeln!(pub_file, "{}", encode_public_key(&key_id, &public))?;
        pub_file.sync_all()?;
        Ok(())
    })();
    if let Err(error) = pub_result {
        let _ = fs::remove_file(&key_path);
        return Err(error).context("写入公钥失败，已清理刚生成的私钥");
    }
    println!("已生成私钥: {}", key_path.display());
    println!(
        "已生成公钥: {}（key id {}）",
        pub_path.display(),
        key_id_hex(&key_id)
    );
    println!(
        "信任它: mobihop plugin trust add {} --name {}",
        pub_path.display(),
        name
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_dir(label: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("mobihop-plugin-cli-{label}-{}", unique_suffix()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn nested_entrypoint_pack_creates_parent_dirs() {
        let base = tmp_dir("nested");
        let dir = base.join("demo");
        new_project("nested-demo", "rust", None, Some(&dir)).unwrap();
        let manifest_path = dir.join(MANIFEST_FILE);
        let manifest = fs::read_to_string(&manifest_path).unwrap();
        assert!(
            manifest.contains("entrypoint = \"plugin.wasm\""),
            "模板入口应为 plugin.wasm"
        );
        fs::write(
            &manifest_path,
            manifest.replace(
                "entrypoint = \"plugin.wasm\"",
                "entrypoint = \"bin/plugin.wasm\"",
            ),
        )
        .unwrap();
        fs::create_dir_all(dir.join("bin")).unwrap();
        fs::write(dir.join("bin/plugin.wasm"), b"wasm-bytes").unwrap();

        let out = base.join("dist");
        let package = pack_project(&dir, Some(&out), None, false, false).unwrap();
        assert!(
            package.join("bin/plugin.wasm").is_file(),
            "嵌套入口必须落在包的 bin/ 下"
        );
        assert_eq!(
            fs::read(package.join("bin/plugin.wasm")).unwrap(),
            b"wasm-bytes"
        );
        assert!(
            !fs::read_dir(&out)
                .unwrap()
                .flatten()
                .any(|entry| entry.file_name().to_string_lossy().starts_with(".stage-")),
            "临时 stage 目录不应残留"
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn keygen_writes_keypair_and_refuses_overwrite() {
        let dir = tmp_dir("keygen");
        keygen(&dir, "demo").unwrap();
        let key_path = dir.join("demo.key");
        let pub_path = dir.join("demo.pub");
        assert!(key_path.is_file());
        assert!(pub_path.is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "私钥权限必须是 0600");
        }
        assert!(keygen(&dir, "demo").is_err(), "已存在时不得覆盖");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn plugin_root_accepts_dir_or_manifest_file_only() {
        let dir = tmp_dir("root");
        let manifest = dir.join(MANIFEST_FILE);
        fs::write(&manifest, "").unwrap();
        let other = dir.join("other.toml");
        fs::write(&other, "").unwrap();
        assert_eq!(plugin_root(&dir).unwrap(), dir);
        assert_eq!(plugin_root(&manifest).unwrap(), dir);
        assert!(plugin_root(&other).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn npm_command_uses_cmd_shell_on_windows() {
        let command = npm_command();
        #[cfg(windows)]
        {
            assert_eq!(command.get_program(), "cmd");
            let args: Vec<String> = command
                .get_args()
                .map(|arg| arg.to_string_lossy().into_owned())
                .collect();
            assert_eq!(args, vec!["/C".to_string(), "npm".to_string()]);
        }
        #[cfg(not(windows))]
        assert_eq!(command.get_program(), "npm");
    }

    #[test]
    fn action_uses_json_matches_json_flag_variants() {
        assert!(action_uses_json(&PluginAction::List { json: true }));
        assert!(!action_uses_json(&PluginAction::List { json: false }));
        assert!(action_uses_json(&PluginAction::Inspect {
            path: PathBuf::from("mhop-plugin.toml"),
            json: true,
        }));
        assert!(!action_uses_json(&PluginAction::Inspect {
            path: PathBuf::from("mhop-plugin.toml"),
            json: false,
        }));
        assert!(action_uses_json(&PluginAction::Hash {
            path: PathBuf::from("."),
            json: true,
        }));
        assert!(!action_uses_json(&PluginAction::Hash {
            path: PathBuf::from("."),
            json: false,
        }));
        assert!(!action_uses_json(&PluginAction::Keygen {
            out: PathBuf::from("."),
            name: "demo".into(),
        }));
    }

    #[test]
    fn inspect_manifest_trust_reports_unsigned() {
        let dir = tmp_dir("inspect-trust");
        let plugin_dir = dir.join("sample-plugin");
        fs::create_dir_all(&plugin_dir).unwrap();
        let example =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/mhop-plugin.example.toml");
        fs::copy(&example, plugin_dir.join(MANIFEST_FILE)).unwrap();
        let lifecycle = PluginLifecycle::new(&dir);
        let manifest = PluginStore::inspect(&plugin_dir).unwrap();
        let trust = inspect_manifest_trust(&lifecycle, &manifest);
        assert_eq!(trust["status"], "unsigned");
        assert!(trust["keyId"].is_null());
        let _ = fs::remove_dir_all(&dir);
    }
}
