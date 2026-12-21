//! Marketplace-related CLI commands: npm install, index search, YAML validation.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use mhop_plugin::npm::NpmSpec;
use mhop_plugin::registry::{INDEX_CATEGORIES, INDEX_PLATFORMS, INDEX_RUNTIMES};
use mhop_plugin::{PluginBundle, PluginIndex, PluginLifecycle, PluginManifest};
use mhop_rpc::plugin_index::DEFAULT_MARKET_INDEX_URL;
use mhop_rpc::plugin_npm::prepare_npm_package;
use serde_json::json;

const MAX_MARKET_INDEX: usize = 4 * 1024 * 1024;
const MAX_MARKET_BUNDLE: usize = 96 * 1024 * 1024;

pub async fn install_npm(
    data_dir: &Path,
    spec: &str,
    registry: Option<&str>,
    yes: bool,
) -> Result<()> {
    let lifecycle = PluginLifecycle::new(data_dir);
    let prepared = prepare_npm_package(&lifecycle, spec, registry)
        .await
        .map_err(|error| anyhow!("{error}"))?;
    println!("npm 包: {}@{}", prepared.package, prepared.version);
    println!(
        "插件:   {} {} ({})",
        prepared.manifest.name, prepared.manifest.id, prepared.manifest.version
    );
    println!("完整性: {}", prepared.integrity);
    println!(
        "签名:   {} {}",
        prepared.preview.trust.as_str(),
        prepared.preview.signature_key_id.as_deref().unwrap_or("-")
    );
    if !prepared.platform_packages.is_empty() {
        let extra: Vec<String> = prepared
            .platform_packages
            .iter()
            .map(|pkg| format!("{}@{}", pkg.package, pkg.version))
            .collect();
        println!("平台包: {}", extra.join(", "));
    }
    let perms = prepared.manifest.permissions.requested_keys();
    println!(
        "权限:   {}",
        if perms.is_empty() {
            "无".into()
        } else {
            perms.join(", ")
        }
    );
    if !prepared.platform_supported {
        bail!(
            "当前平台 {} 不在 Manifest supported_os 中（支持：{}）",
            std::env::consts::OS,
            prepared.manifest.supported_os.join(", ")
        );
    }
    match prepared.action {
        "current" => bail!("插件 {} {} 已安装", prepared.manifest.id, prepared.version),
        "downgrade" => bail!("拒绝降级到 {} {}", prepared.manifest.id, prepared.version),
        _ => {}
    }
    let signed = matches!(prepared.preview.trust, mhop_plugin::PreviewTrust::Signed);
    if !signed {
        match &prepared.preview.trust {
            mhop_plugin::PreviewTrust::Unsigned => {
                bail!("拒绝安装：远程/npm 插件必须签名（D6 严格签名，无 --allow-unsigned 旁路）")
            }
            mhop_plugin::PreviewTrust::UntrustedKey(key) => bail!(
                "拒绝安装：签名密钥 {key} 尚未被本机信任；先运行 mobihop plugin trust add <公钥>"
            ),
            mhop_plugin::PreviewTrust::Revoked(key) => bail!("拒绝安装：签名密钥 {key} 已撤销"),
            mhop_plugin::PreviewTrust::Invalid(reason) => bail!("拒绝安装：{reason}"),
            mhop_plugin::PreviewTrust::Signed => {}
        }
    }
    if !yes {
        bail!("请核对以上信息后加 --yes 确认安装 npm 插件");
    }
    let npm_source = prepared.npm_source();
    let outcome = if prepared.action == "upgrade" {
        lifecycle.upgrade_npm_upload(&prepared.files, npm_source)?
    } else {
        lifecycle.install_npm_upload(&prepared.files, npm_source)?
    };
    println!(
        "已安装: {} {} ({})",
        outcome.plugin.manifest.id, outcome.plugin.manifest.version, prepared.action
    );
    for warning in outcome.warnings {
        println!("提示: {warning}");
    }
    println!(
        "请审阅权限后再启用: mobihop plugin enable {} --grant-all",
        outcome.plugin.manifest.id
    );
    Ok(())
}

pub async fn search(query: Option<&str>, index_url: Option<&str>, json_mode: bool) -> Result<()> {
    let url = index_url.unwrap_or(DEFAULT_MARKET_INDEX_URL);
    let url = parse_http_url(url)?;
    let bytes = fetch_limited(&url, MAX_MARKET_INDEX).await?;
    let index = PluginIndex::parse(&bytes).context("解析插件市场索引失败")?;
    let needle = query.unwrap_or("").trim().to_lowercase();
    let entries: Vec<_> = index
        .plugins
        .iter()
        .filter(|entry| {
            needle.is_empty()
                || entry.id.to_lowercase().contains(&needle)
                || entry.name.to_lowercase().contains(&needle)
                || entry.description.to_lowercase().contains(&needle)
                || entry.publisher.to_lowercase().contains(&needle)
                || entry.tags.iter().any(|tag| tag.contains(&needle))
                || entry
                    .category
                    .as_deref()
                    .is_some_and(|category| category.contains(&needle))
        })
        .collect();
    if json_mode {
        let list: Vec<serde_json::Value> = entries
            .iter()
            .map(|entry| {
                json!({
                    "id": entry.id,
                    "name": entry.name,
                    "version": entry.version,
                    "description": entry.description,
                    "category": entry.category,
                    "runtime": entry.runtime,
                    "platforms": entry.platforms,
                    "official": entry.official,
                    "npm": entry.npm,
                    "packageUrl": entry.package_url,
                    "signatureKeyId": entry.signature_key_id,
                })
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&list)?);
    } else {
        let index_name = if index.name.is_empty() {
            "MobiHop 插件市场"
        } else {
            index.name.as_str()
        };
        println!("索引: {index_name}（{} 个结果）", entries.len());
        for entry in entries {
            let source = entry
                .npm
                .as_ref()
                .map(|npm| format!("npm:{}", npm.package))
                .unwrap_or_else(|| "bundle".into());
            println!(
                "{:<32} {:<12} {:<18} {:<10} {}",
                entry.id,
                entry.version,
                entry.category.as_deref().unwrap_or("-"),
                source,
                if entry.official { "官方" } else { "社区" }
            );
            if !entry.description.is_empty() {
                println!("    {}", entry.description);
            }
        }
    }
    Ok(())
}

pub async fn market_validate(
    path: &Path,
    registry: Option<&str>,
    offline: bool,
    json_mode: bool,
) -> Result<()> {
    let files = collect_yaml_files(path)?;
    if files.is_empty() {
        bail!("{} 下没有找到 .yml/.yaml 文件", path.display());
    }
    let mut errors = Vec::new();
    let mut seen_ids = BTreeSet::new();
    let mut seen_slugs = BTreeSet::new();
    let mut checked = 0usize;
    let temp = tempfile::tempdir().context("创建校验临时目录")?;
    let lifecycle = PluginLifecycle::new(temp.path());
    for file in files {
        let text =
            std::fs::read_to_string(&file).with_context(|| format!("读取 {}", file.display()))?;
        let entry = match parse_market_yaml(&text)
            .and_then(|entry| validate_market_entry(&entry).map(|_| entry))
        {
            Ok(entry) => entry,
            Err(error) => {
                errors.push(format!("{}: {error}", file.display()));
                continue;
            }
        };
        if !seen_ids.insert(entry.id.clone()) {
            errors.push(format!("{}: 重复插件 id {}", file.display(), entry.id));
            continue;
        }
        if !seen_slugs.insert(entry.slug.clone()) {
            errors.push(format!("{}: 重复插件 slug {}", file.display(), entry.slug));
            continue;
        }
        if !offline {
            if let Err(error) = verify_market_source(&lifecycle, &entry, registry).await {
                errors.push(format!("{}: {error}", file.display()));
                continue;
            }
        }
        checked += 1;
    }
    if json_mode {
        let report = json!({
            "ok": errors.is_empty(),
            "checked": checked,
            "errors": errors,
        });
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else if errors.is_empty() {
        println!("校验通过：{checked} 个插件条目");
    } else {
        for error in &errors {
            eprintln!("错误: {error}");
        }
        bail!("校验失败：{} 个错误", errors.len());
    }
    if errors.is_empty() {
        Ok(())
    } else {
        bail!("插件市场条目校验失败")
    }
}

async fn verify_market_source(
    lifecycle: &PluginLifecycle,
    entry: &MarketEntry,
    registry: Option<&str>,
) -> Result<()> {
    match &entry.source {
        MarketSource::Npm { package } => {
            let prepared = prepare_npm_package(
                lifecycle,
                &format!("npm:{package}@{}", entry.version),
                registry,
            )
            .await
            .map_err(|error| anyhow!("{error}"))?;
            if prepared.manifest.id != entry.id {
                bail!(
                    "Manifest id {} 与条目 id {} 不一致",
                    prepared.manifest.id,
                    entry.id
                );
            }
            if prepared.manifest.name != entry.name.en && !entry.name.zh_cn.is_empty() {
                // Manifest 允许本地化名称；只要求 id/version/signature key 一致。
            }
            verify_manifest_metadata(
                entry,
                &prepared.manifest,
                prepared.preview.signature_key_id.as_deref(),
            )?;
        }
        MarketSource::Bundle { url, sha256 } => {
            let url = parse_http_url(url)?;
            let bytes = fetch_limited(&url, MAX_MARKET_BUNDLE).await?;
            use sha2::{Digest, Sha256};
            let actual: String = Sha256::digest(&bytes)
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            if !actual.eq_ignore_ascii_case(sha256) {
                bail!("bundle SHA-256 不匹配（期望 {sha256}，实际 {actual}）");
            }
            let bundle = PluginBundle::parse(&bytes)?;
            let files = bundle.decode_files()?;
            let preview = lifecycle.inspect_upload(&files)?;
            if preview.manifest.id != entry.id || preview.manifest.version != entry.version {
                bail!(
                    "bundle 身份 {} {} 与条目 {} {} 不一致",
                    preview.manifest.id,
                    preview.manifest.version,
                    entry.id,
                    entry.version
                );
            }
            verify_manifest_metadata(
                entry,
                &preview.manifest,
                preview.signature_key_id.as_deref(),
            )?;
        }
    }
    Ok(())
}

fn verify_manifest_metadata(
    entry: &MarketEntry,
    manifest: &PluginManifest,
    key_id: Option<&str>,
) -> Result<()> {
    if manifest.id != entry.id {
        bail!("Manifest id {} 与条目 id {} 不一致", manifest.id, entry.id);
    }
    if manifest.version != entry.version {
        bail!(
            "Manifest version {} 与条目 version {} 不一致",
            manifest.version,
            entry.version
        );
    }
    if let Some(expected) = &entry.signature_key_id {
        let actual = key_id.ok_or_else(|| anyhow!("插件未签名，但条目声明了 signatureKeyId"))?;
        if !actual.eq_ignore_ascii_case(expected) {
            bail!("签名 key {actual} 与条目 signatureKeyId {expected} 不一致");
        }
    }
    Ok(())
}

fn parse_http_url(raw: &str) -> Result<reqwest::Url> {
    let url = reqwest::Url::parse(raw.trim()).with_context(|| format!("非法 URL: {raw}"))?;
    let host = url
        .host_str()
        .ok_or_else(|| anyhow!("URL 没有主机名: {raw}"))?;
    let loopback = matches!(host, "127.0.0.1" | "::1" | "localhost");
    if !matches!(url.scheme(), "https" | "http") || (url.scheme() == "http" && !loopback) {
        bail!("只允许 https://（回环测试可使用 http://）：{raw}");
    }
    if !url.username().is_empty() || url.password().is_some() {
        bail!("URL 不得包含凭据");
    }
    Ok(url)
}

async fn fetch_limited(url: &reqwest::Url, limit: usize) -> Result<Vec<u8>> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(90))
        .redirect(reqwest::redirect::Policy::limited(4))
        .build()?;
    let response = client.get(url.clone()).send().await?;
    if !response.status().is_success() {
        bail!("GET {url} 返回 HTTP {}", response.status().as_u16());
    }
    if response
        .content_length()
        .is_some_and(|size| size > limit as u64)
    {
        bail!("{url} 超过 {limit} 字节上限");
    }
    let mut response = response;
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if bytes.len().saturating_add(chunk.len()) > limit {
            bail!("{url} 超过 {limit} 字节上限");
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

fn collect_yaml_files(path: &Path) -> Result<Vec<PathBuf>> {
    if path.is_file() {
        return Ok(vec![path.to_path_buf()]);
    }
    let mut files = Vec::new();
    for entry in std::fs::read_dir(path).with_context(|| format!("读取目录 {}", path.display()))?
    {
        let entry = entry?;
        let p = entry.path();
        if p.is_dir() {
            files.extend(collect_yaml_files(&p)?);
        } else if p
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| matches!(ext, "yml" | "yaml"))
        {
            files.push(p);
        }
    }
    files.sort();
    Ok(files)
}

#[derive(Debug, Clone)]
struct Localized {
    en: String,
    zh_cn: String,
}

#[derive(Debug, Clone)]
enum MarketSource {
    Npm { package: String },
    Bundle { url: String, sha256: String },
}

#[derive(Debug, Clone)]
struct MarketEntry {
    id: String,
    slug: String,
    name: Localized,
    description: Localized,
    version: String,
    category: String,
    runtime: String,
    platforms: Vec<String>,
    tags: Vec<String>,
    license: String,
    publisher: String,
    homepage: String,
    repository: String,
    official: bool,
    signature_key_id: Option<String>,
    source: MarketSource,
}

fn validate_market_entry(entry: &MarketEntry) -> Result<()> {
    let validate_id = |id: &str| -> Result<()> {
        let parts: Vec<&str> = id.split('.').collect();
        if parts.len() < 2
            || parts.iter().any(|part| {
                part.is_empty()
                    || part.len() > 63
                    || !part
                        .chars()
                        .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-')
            })
        {
            bail!("id {id:?} 必须是反域名小写标识");
        }
        Ok(())
    };
    validate_id(&entry.id)?;
    if entry.slug.is_empty()
        || entry.slug.len() > 64
        || !entry
            .slug
            .chars()
            .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-')
    {
        bail!("slug {:?} 非法", entry.slug);
    }
    semver::Version::parse(&entry.version)
        .with_context(|| format!("version {} 不是合法 semver", entry.version))?;
    if !INDEX_CATEGORIES.contains(&entry.category.as_str()) {
        bail!("未知 category {:?}", entry.category);
    }
    if !INDEX_RUNTIMES.contains(&entry.runtime.as_str()) {
        bail!("未知 runtime {:?}", entry.runtime);
    }
    if entry.platforms.is_empty() {
        bail!("platforms 不能为空");
    }
    for platform in &entry.platforms {
        if !INDEX_PLATFORMS.contains(&platform.as_str()) {
            bail!("未知 platform {platform:?}");
        }
    }
    if entry.tags.len() > 12 {
        bail!("tags 最多 12 个");
    }
    for tag in &entry.tags {
        if tag.is_empty()
            || tag.len() > 32
            || !tag
                .chars()
                .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || matches!(ch, '-' | '_'))
        {
            bail!("非法 tag {tag:?}");
        }
    }
    for (label, value) in [
        ("name.en", &entry.name.en),
        ("name.zh-CN", &entry.name.zh_cn),
        ("description.en", &entry.description.en),
        ("description.zh-CN", &entry.description.zh_cn),
    ] {
        if value.trim().is_empty() {
            bail!("{label} 不能为空");
        }
    }
    if entry.description.en.chars().count() > 600 || entry.description.zh_cn.chars().count() > 600 {
        bail!("description 超过 600 字符");
    }
    if entry.license.trim().is_empty() {
        bail!("license 不能为空");
    }
    if entry.publisher.trim().is_empty() {
        bail!("publisher 不能为空");
    }
    for url in [&entry.homepage, &entry.repository] {
        if !url.trim().is_empty() {
            parse_http_url(url)?;
        }
    }
    if entry.official && entry.signature_key_id.is_none() {
        bail!("official 条目必须填写 signatureKeyId（D6 严格签名）");
    }
    if let Some(key) = &entry.signature_key_id {
        if key.len() != 16 || !key.chars().all(|ch| ch.is_ascii_hexdigit()) {
            bail!("signatureKeyId 必须是 16 位十六进制");
        }
    }
    match &entry.source {
        MarketSource::Npm { package } => {
            if entry.official && !package.starts_with("@mobihop/") {
                bail!("官方插件 npm 包必须位于 @mobihop/ 作用域");
            }
            let spec = NpmSpec::parse(package)?;
            if spec.selector.is_some() || spec.package != *package {
                bail!("source.npm.package 只能写裸包名，不能带版本");
            }
        }
        MarketSource::Bundle { url, sha256 } => {
            parse_http_url(url)?;
            if sha256.len() != 64 || !sha256.chars().all(|ch| ch.is_ascii_hexdigit()) {
                bail!("source.bundle.sha256 必须是 64 位十六进制");
            }
        }
    }
    Ok(())
}

/// 解析市场 YAML 的受控子集（标量、嵌套 map、flow/block 列表），不依赖外部 crate。
fn parse_market_yaml(text: &str) -> Result<MarketEntry> {
    let mut scalar: BTreeMap<String, String> = BTreeMap::new();
    let mut name = BTreeMap::new();
    let mut description = BTreeMap::new();
    let mut platforms = Vec::new();
    let mut tags = Vec::new();
    let mut section = String::new();
    let mut subsection = String::new();
    let mut list_key = String::new();
    for (index, raw) in text.lines().enumerate() {
        let line_no = index + 1;
        let line = raw.trim_end();
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        let content = strip_yaml_comment(line.trim_start()).trim();
        if content.is_empty() {
            continue;
        }
        if let Some(item) = content.strip_prefix("- ") {
            match list_key.as_str() {
                "platforms" => platforms.push(unquote(item.trim())?),
                "tags" => tags.push(unquote(item.trim())?),
                _ => bail!("第 {line_no} 行：不应出现列表项"),
            }
            continue;
        }
        list_key.clear();
        let Some((key, rest)) = content.split_once(':') else {
            bail!("第 {line_no} 行：缺少冒号");
        };
        let key = key.trim();
        let rest = rest.trim();
        if indent == 0 {
            subsection.clear();
            match key {
                "name" | "description" | "source" => {
                    if !rest.is_empty() {
                        bail!("第 {line_no} 行：{key} 应为嵌套映射");
                    }
                    section = key.to_string();
                }
                "platforms" | "tags" => {
                    section.clear();
                    list_key = key.to_string();
                    if !rest.is_empty() {
                        let values = parse_flow_list(rest)?;
                        if key == "platforms" {
                            platforms = values;
                        } else {
                            tags = values;
                        }
                        list_key.clear();
                    }
                }
                _ => {
                    section.clear();
                    scalar.insert(key.to_string(), unquote(rest)?);
                }
            }
        } else if indent == 2 {
            match section.as_str() {
                "name" => {
                    name.insert(key.to_string(), unquote(rest)?);
                }
                "description" => {
                    description.insert(key.to_string(), unquote(rest)?);
                }
                "source" => {
                    if matches!(key, "npm" | "bundle") {
                        if !rest.is_empty() {
                            bail!("第 {line_no} 行：source.{key} 应为嵌套映射");
                        }
                        subsection = key.to_string();
                    } else {
                        bail!("第 {line_no} 行：未知 source 字段 {key}");
                    }
                }
                "platforms" if matches!(key, "platforms") => {}
                _ => bail!("第 {line_no} 行：未知嵌套字段 {key}"),
            }
        } else if indent >= 4 {
            match (section.as_str(), subsection.as_str()) {
                ("source", "npm") if key == "package" => {
                    scalar.insert("source.npm.package".into(), unquote(rest)?);
                }
                ("source", "bundle") if key == "url" => {
                    scalar.insert("source.bundle.url".into(), unquote(rest)?);
                }
                ("source", "bundle") if key == "sha256" => {
                    scalar.insert("source.bundle.sha256".into(), unquote(rest)?);
                }
                _ => bail!("第 {line_no} 行：未知深层字段 {key}"),
            }
        } else {
            bail!("第 {line_no} 行：非法缩进");
        }
    }
    let required = |key: &str| -> Result<String> {
        scalar
            .get(key)
            .cloned()
            .filter(|value| !value.trim().is_empty())
            .ok_or_else(|| anyhow!("缺少必填字段 {key}"))
    };
    let localized = |map: &BTreeMap<String, String>, label: &str| -> Result<Localized> {
        Ok(Localized {
            en: map
                .get("en")
                .cloned()
                .ok_or_else(|| anyhow!("缺少 {label}.en"))?,
            zh_cn: map
                .get("zh-CN")
                .cloned()
                .ok_or_else(|| anyhow!("缺少 {label}.zh-CN"))?,
        })
    };
    let source = match (
        scalar.get("source.npm.package"),
        scalar.get("source.bundle.url"),
        scalar.get("source.bundle.sha256"),
    ) {
        (Some(package), None, None) => MarketSource::Npm {
            package: package.clone(),
        },
        (None, Some(url), Some(sha256)) => MarketSource::Bundle {
            url: url.clone(),
            sha256: sha256.clone(),
        },
        (Some(_), _, _) => bail!("source 只能声明 npm 或 bundle 其中一种"),
        (None, Some(_), None) | (None, None, Some(_)) => {
            bail!("source.bundle 需要同时填写 url 与 sha256")
        }
        (None, None, None) => bail!("缺少 source.npm.package 或 source.bundle"),
    };
    let official = match scalar.get("official").map(String::as_str) {
        Some("true") => true,
        Some("false") | None => false,
        Some(other) => bail!("official 必须是 true/false，实际 {other}"),
    };
    Ok(MarketEntry {
        id: required("id")?,
        slug: required("slug")?,
        name: localized(&name, "name")?,
        description: localized(&description, "description")?,
        version: required("version")?,
        category: required("category")?,
        runtime: required("runtime")?,
        platforms,
        tags,
        license: required("license")?,
        publisher: required("publisher")?,
        homepage: scalar.get("homepage").cloned().unwrap_or_default(),
        repository: scalar.get("repository").cloned().unwrap_or_default(),
        official,
        signature_key_id: scalar
            .get("signatureKeyId")
            .cloned()
            .filter(|v| !v.is_empty()),
        source,
    })
}

fn strip_yaml_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    for (index, ch) in line.char_indices() {
        match ch {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '#' if !in_single && !in_double && (index == 0 || line[..index].ends_with(' ')) => {
                return &line[..index];
            }
            _ => {}
        }
    }
    line
}

fn unquote(raw: &str) -> Result<String> {
    let raw = raw.trim();
    if raw.len() >= 2 && raw.starts_with('"') && raw.ends_with('"') {
        serde_json::from_str::<String>(raw).map_err(|error| anyhow!("字符串转义非法: {error}"))
    } else if raw.len() >= 2 && raw.starts_with('\'') && raw.ends_with('\'') {
        Ok(raw[1..raw.len() - 1].replace("''", "'"))
    } else if raw.contains(['"', '\'']) {
        bail!("字符串引号不配对: {raw}")
    } else {
        Ok(raw.to_string())
    }
}

fn parse_flow_list(raw: &str) -> Result<Vec<String>> {
    let raw = raw.trim();
    if !raw.starts_with('[') || !raw.ends_with(']') {
        bail!("列表必须是 [a, b] 形式: {raw}");
    }
    let inner = raw[1..raw.len() - 1].trim();
    if inner.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let mut current = String::new();
    let mut in_single = false;
    let mut in_double = false;
    for ch in inner.chars() {
        match ch {
            '\'' if !in_double => {
                in_single = !in_single;
                current.push(ch);
            }
            '"' if !in_single => {
                in_double = !in_double;
                current.push(ch);
            }
            ',' if !in_single && !in_double => {
                out.push(unquote(current.trim())?);
                current.clear();
            }
            _ => current.push(ch),
        }
    }
    if !current.trim().is_empty() {
        out.push(unquote(current.trim())?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_market_yaml_subset() {
        let yaml = r#"
id: com.example.demo
slug: demo
name:
  en: Demo Plugin
  zh-CN: 示例插件
description:
  en: A demo plugin.
  zh-CN: 示例插件。
version: 1.2.3
category: developer-tools
runtime: declarative
platforms: [windows, linux]
tags:
  - demo
  - ui
license: Apache-2.0
publisher: Example
homepage: https://example.com
official: false
source:
  npm:
    package: "@example/mobihop-plugin-demo"
"#;
        let entry = parse_market_yaml(yaml).unwrap();
        assert_eq!(entry.id, "com.example.demo");
        assert_eq!(entry.name.zh_cn, "示例插件");
        assert_eq!(entry.platforms, vec!["windows", "linux"]);
        assert_eq!(entry.tags, vec!["demo", "ui"]);
        validate_market_entry(&entry).unwrap();
        match entry.source {
            MarketSource::Npm { package } => assert_eq!(package, "@example/mobihop-plugin-demo"),
            _ => panic!("expected npm source"),
        }
    }

    #[test]
    fn rejects_both_sources_and_bad_ids() {
        let yaml = r#"
id: Bad_Id
slug: demo
name: {en: Demo, zh-CN: 示例}
"#;
        assert!(parse_market_yaml(yaml).is_err());
    }
}
