//! 插件 Manifest 的可声明配置（Phase B）。
//!
//! 配置是**声明式、非敏感**的：只允许 enum / boolean / 有界 string / 有界 number，
//! Core 只按 Manifest 校验类型与范围，不解释业务语义。密钥、Token 等敏感值不得
//! 放进这里；需要秘密的插件应使用后续的专用 secret 机制，而不是本配置块。
//!
//! 存储层只保存用户显式写入的值；读取时始终以 Manifest 的 `default` 补齐，因此
//! 升级后新增的配置项会自动获得默认值，旧值不会因为 Core 重启而丢失。

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// 本阶段唯一支持的配置 schema 版本。
pub const CONFIG_SCHEMA_VERSION: u32 = 1;
pub const MAX_CONFIG_ITEMS: usize = 32;
pub const MAX_CONFIG_KEY_LEN: usize = 64;
pub const MAX_CONFIG_TITLE_LEN: usize = 64;
pub const MAX_CONFIG_DESCRIPTION_LEN: usize = 256;
pub const MAX_CONFIG_OPTIONS: usize = 32;
pub const MAX_CONFIG_OPTION_LEN: usize = 64;
pub const MAX_CONFIG_STRING_LEN: usize = 1024;

/// `[config]`：插件声明的配置 schema。
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PluginConfig {
    /// 配置 schema 版本；当前只支持 1。
    pub schema_version: u32,
    pub items: Vec<PluginConfigItem>,
}

/// 单个配置项。
///
/// TOML 使用 snake_case 字段；控制 API 由 [`PluginConfigItemView`] 转成 camelCase。
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PluginConfigItem {
    /// 稳定键名，插件用这个键读取值。
    pub key: String,
    #[serde(rename = "type")]
    pub kind: PluginConfigItemKind,
    /// 界面展示标题；缺省时界面回退到 `key`。
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    /// `enum` 的候选值；其他类型必须为空。
    #[serde(default)]
    pub options: Vec<String>,
    /// 必填默认值；类型必须与 `type` 一致。
    pub default: Value,
    /// `string` 的最短字符数；缺省 0。
    #[serde(default)]
    pub min_length: Option<u32>,
    /// `string` 的最长字符数；`string` 必填。
    #[serde(default)]
    pub max_length: Option<u32>,
    /// `number` 的最小值；缺省无下界。
    #[serde(default)]
    pub min: Option<f64>,
    /// `number` 的最大值；缺省无上界。
    #[serde(default)]
    pub max: Option<f64>,
    /// `true` 时该项仅作为插件内部持久化存储，不在通用配置弹窗中展示或编辑。
    #[serde(default)]
    pub hidden: bool,
}

impl Eq for PluginConfigItem {}

/// 配置项类型；新增类型必须同时改 schema 版本与前端控件。
#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum PluginConfigItemKind {
    Enum,
    Boolean,
    String,
    Number,
}

impl PluginConfigItemKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Enum => "enum",
            Self::Boolean => "boolean",
            Self::String => "string",
            Self::Number => "number",
        }
    }
}

/// 控制 API / 插件 Host API 共用的配置快照（camelCase）。
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginConfigSnapshot {
    pub plugin_id: String,
    pub schema_version: u32,
    pub items: Vec<PluginConfigItemView>,
    pub values: BTreeMap<String, Value>,
    /// 读取时发现并忽略的未知键 / 失效值；界面必须原样展示，不能静默丢弃。
    pub warnings: Vec<String>,
}

/// 配置项的公开视图；只输出当前类型适用的字段。
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginConfigItemView {
    pub key: String,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub options: Option<Vec<String>>,
    pub default: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_length: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_length: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max: Option<f64>,
    /// 内部项：值仍出现在 `snapshot.values`，但通用界面必须跳过它。
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub hidden: bool,
}

impl From<&PluginConfigItem> for PluginConfigItemView {
    fn from(item: &PluginConfigItem) -> Self {
        Self {
            key: item.key.clone(),
            kind: item.kind.as_str().to_string(),
            title: item.title.clone(),
            description: item.description.clone(),
            options: (item.kind == PluginConfigItemKind::Enum).then(|| item.options.clone()),
            default: item.default.clone(),
            min_length: item.min_length,
            max_length: item.max_length,
            min: item.min,
            max: item.max,
            hidden: item.hidden,
        }
    }
}

impl PluginConfig {
    /// 构造当前 schema 的默认值集合。
    pub fn defaults(&self) -> BTreeMap<String, Value> {
        self.items
            .iter()
            .map(|item| (item.key.clone(), item.default.clone()))
            .collect()
    }

    /// 返回快照视图。
    pub fn snapshot(
        &self,
        plugin_id: &str,
        values: BTreeMap<String, Value>,
        warnings: Vec<String>,
    ) -> PluginConfigSnapshot {
        PluginConfigSnapshot {
            plugin_id: plugin_id.to_string(),
            schema_version: self.schema_version,
            items: self.items.iter().map(PluginConfigItemView::from).collect(),
            values,
            warnings,
        }
    }

    /// 把已落盘值与默认值合并；不合法 / 未知的键会被忽略并给出明确警告。
    pub fn effective_values(
        &self,
        stored: &BTreeMap<String, Value>,
    ) -> (BTreeMap<String, Value>, Vec<String>) {
        let mut values = self.defaults();
        let mut warnings = Vec::new();
        for (key, value) in stored {
            let Some(item) = self.items.iter().find(|item| item.key == *key) else {
                warnings.push(format!(
                    "未知配置项 {key:?} 已忽略（可能来自旧版本 schema）"
                ));
                continue;
            };
            if item.accepts(value) {
                values.insert(key.clone(), value.clone());
            } else {
                warnings.push(format!(
                    "配置项 {key:?} 的值不符合当前 schema，已回退默认值"
                ));
            }
        }
        (values, warnings)
    }

    /// 校验一次 PUT 的全量值。缺省键由默认值补齐；未知键一律拒绝。
    pub fn validate_values(&self, values: &BTreeMap<String, Value>) -> Result<(), String> {
        for (key, value) in values {
            let item = self
                .items
                .iter()
                .find(|item| item.key == *key)
                .ok_or_else(|| format!("unknown config key {key:?}"))?;
            if !item.accepts(value) {
                return Err(format!(
                    "invalid value for config key {key:?}: expected {}",
                    item.kind.as_str()
                ));
            }
        }
        Ok(())
    }
}

impl PluginConfigItem {
    /// 类型与范围校验；返回可直接拼进 `manifest validation failed` 的文本。
    pub fn validate(&self) -> Result<(), String> {
        validate_item_key(&self.key)?;
        if let Some(title) = &self.title {
            if title.trim().is_empty() || title.chars().count() > MAX_CONFIG_TITLE_LEN {
                return Err(format!(
                    "config key {:?}: title must be 1..={MAX_CONFIG_TITLE_LEN} characters",
                    self.key
                ));
            }
        }
        if let Some(description) = &self.description {
            if description.chars().count() > MAX_CONFIG_DESCRIPTION_LEN {
                return Err(format!(
                    "config key {:?}: description exceeds {MAX_CONFIG_DESCRIPTION_LEN} characters",
                    self.key
                ));
            }
        }

        match self.kind {
            PluginConfigItemKind::Enum => {
                if self.min_length.is_some()
                    || self.max_length.is_some()
                    || self.min.is_some()
                    || self.max.is_some()
                {
                    return Err(format!(
                        "config key {:?}: enum cannot declare length or number bounds",
                        self.key
                    ));
                }
                if self.options.is_empty() || self.options.len() > MAX_CONFIG_OPTIONS {
                    return Err(format!(
                        "config key {:?}: enum requires 1..={MAX_CONFIG_OPTIONS} options",
                        self.key
                    ));
                }
                let mut options = BTreeSet::new();
                for option in &self.options {
                    if option.is_empty() || option.chars().count() > MAX_CONFIG_OPTION_LEN {
                        return Err(format!(
                            "config key {:?}: enum option must be 1..={MAX_CONFIG_OPTION_LEN} characters",
                            self.key
                        ));
                    }
                    if !options.insert(option.as_str()) {
                        return Err(format!(
                            "config key {:?}: duplicate enum option {option:?}",
                            self.key
                        ));
                    }
                }
                let Some(default) = self.default.as_str() else {
                    return Err(format!(
                        "config key {:?}: enum default must be a string",
                        self.key
                    ));
                };
                if !self.options.iter().any(|option| option == default) {
                    return Err(format!(
                        "config key {:?}: enum default {default:?} is not in options",
                        self.key
                    ));
                }
            }
            PluginConfigItemKind::Boolean => {
                if !self.options.is_empty()
                    || self.min_length.is_some()
                    || self.max_length.is_some()
                    || self.min.is_some()
                    || self.max.is_some()
                {
                    return Err(format!(
                        "config key {:?}: boolean cannot declare options or bounds",
                        self.key
                    ));
                }
                if !self.default.is_boolean() {
                    return Err(format!(
                        "config key {:?}: boolean default must be true or false",
                        self.key
                    ));
                }
            }
            PluginConfigItemKind::String => {
                if !self.options.is_empty() || self.min.is_some() || self.max.is_some() {
                    return Err(format!(
                        "config key {:?}: string cannot declare enum options or number bounds",
                        self.key
                    ));
                }
                let max_length = self.max_length.ok_or_else(|| {
                    format!("config key {:?}: string requires max_length", self.key)
                })?;
                if max_length == 0 || max_length as usize > MAX_CONFIG_STRING_LEN {
                    return Err(format!(
                        "config key {:?}: string max_length must be 1..={MAX_CONFIG_STRING_LEN}",
                        self.key
                    ));
                }
                let min_length = self.min_length.unwrap_or(0);
                if min_length > max_length {
                    return Err(format!(
                        "config key {:?}: string min_length must not exceed max_length",
                        self.key
                    ));
                }
                let Some(default) = self.default.as_str() else {
                    return Err(format!(
                        "config key {:?}: string default must be a string",
                        self.key
                    ));
                };
                let length = default.chars().count();
                if length < min_length as usize || length > max_length as usize {
                    return Err(format!(
                        "config key {:?}: string default length {length} is outside {min_length}..={max_length}",
                        self.key
                    ));
                }
            }
            PluginConfigItemKind::Number => {
                if !self.options.is_empty()
                    || self.min_length.is_some()
                    || self.max_length.is_some()
                {
                    return Err(format!(
                        "config key {:?}: number cannot declare enum options or string lengths",
                        self.key
                    ));
                }
                if let Some(min) = self.min {
                    if !min.is_finite() {
                        return Err(format!(
                            "config key {:?}: number min must be finite",
                            self.key
                        ));
                    }
                }
                if let Some(max) = self.max {
                    if !max.is_finite() {
                        return Err(format!(
                            "config key {:?}: number max must be finite",
                            self.key
                        ));
                    }
                }
                if let (Some(min), Some(max)) = (self.min, self.max) {
                    if min > max {
                        return Err(format!(
                            "config key {:?}: number min must not exceed max",
                            self.key
                        ));
                    }
                }
                let Some(default) = self.default.as_f64() else {
                    return Err(format!(
                        "config key {:?}: number default must be a finite number",
                        self.key
                    ));
                };
                if !default.is_finite() {
                    return Err(format!(
                        "config key {:?}: number default must be a finite number",
                        self.key
                    ));
                }
                if self.min.is_some_and(|min| default < min)
                    || self.max.is_some_and(|max| default > max)
                {
                    return Err(format!(
                        "config key {:?}: number default is outside the declared range",
                        self.key
                    ));
                }
            }
        }
        Ok(())
    }

    /// 某个 JSON 值是否满足本项的类型与范围。
    pub fn accepts(&self, value: &Value) -> bool {
        match self.kind {
            PluginConfigItemKind::Enum => value
                .as_str()
                .is_some_and(|candidate| self.options.iter().any(|option| option == candidate)),
            PluginConfigItemKind::Boolean => value.is_boolean(),
            PluginConfigItemKind::String => value.as_str().is_some_and(|text| {
                let length = text.chars().count();
                let min = self.min_length.unwrap_or(0) as usize;
                let max = self.max_length.unwrap_or(MAX_CONFIG_STRING_LEN as u32) as usize;
                length >= min && length <= max
            }),
            PluginConfigItemKind::Number => value.as_f64().is_some_and(|number| {
                number.is_finite()
                    && self.min.is_none_or(|min| number >= min)
                    && self.max.is_none_or(|max| number <= max)
            }),
        }
    }
}

/// 校验整个 `[config]` 块；`schema_version` 不支持时直接拒绝。
pub fn validate_schema(config: &PluginConfig) -> Result<(), String> {
    if config.schema_version != CONFIG_SCHEMA_VERSION {
        return Err(format!(
            "config schema_version {} is unsupported; this Core supports only {CONFIG_SCHEMA_VERSION}",
            config.schema_version
        ));
    }
    if config.items.is_empty() || config.items.len() > MAX_CONFIG_ITEMS {
        return Err(format!("config requires 1..={MAX_CONFIG_ITEMS} items",));
    }
    let mut keys = BTreeSet::new();
    for item in &config.items {
        item.validate()?;
        if !keys.insert(item.key.as_str()) {
            return Err(format!("duplicate config key {:?}", item.key));
        }
    }
    Ok(())
}

fn validate_item_key(key: &str) -> Result<(), String> {
    if key.is_empty() || key.len() > MAX_CONFIG_KEY_LEN {
        return Err(format!(
            "config key must be 1..={MAX_CONFIG_KEY_LEN} ASCII bytes",
        ));
    }
    let mut chars = key.chars();
    let Some(first) = chars.next() else {
        return Err("config key must not be empty".into());
    };
    if !first.is_ascii_lowercase() {
        return Err(format!(
            "config key {key:?} must start with a lowercase ASCII letter",
        ));
    }
    if !chars
        .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || matches!(ch, '_' | '-' | '.'))
    {
        return Err(format!(
            "config key {key:?} may contain only lowercase letters, digits, '_', '-' and '.'",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn item(
        key: &str,
        kind: PluginConfigItemKind,
        options: Vec<&str>,
        default: Value,
    ) -> PluginConfigItem {
        PluginConfigItem {
            key: key.into(),
            kind,
            title: None,
            description: None,
            options: options.into_iter().map(str::to_string).collect(),
            default,
            min_length: None,
            max_length: None,
            min: None,
            max: None,
            hidden: false,
        }
    }

    fn sample() -> PluginConfig {
        let mut label = item("label", PluginConfigItemKind::String, vec![], json!(""));
        label.min_length = Some(0);
        label.max_length = Some(8);
        let mut limit = item("limit", PluginConfigItemKind::Number, vec![], json!(10));
        limit.min = Some(1.0);
        limit.max = Some(100.0);
        PluginConfig {
            schema_version: 1,
            items: vec![
                item(
                    "mode",
                    PluginConfigItemKind::Enum,
                    vec!["fast", "safe"],
                    json!("fast"),
                ),
                item(
                    "enabled",
                    PluginConfigItemKind::Boolean,
                    vec![],
                    json!(true),
                ),
                label,
                limit,
            ],
        }
    }

    #[test]
    fn schema_defaults_and_effective_values_are_typed() {
        let config = sample();
        validate_schema(&config).unwrap();
        assert_eq!(config.defaults().len(), 4);

        let mut stored = BTreeMap::new();
        stored.insert("mode".into(), json!("safe"));
        stored.insert("enabled".into(), json!(false));
        stored.insert("label".into(), json!("hello"));
        stored.insert("limit".into(), json!(42));
        let (values, warnings) = config.effective_values(&stored);
        assert!(warnings.is_empty());
        assert_eq!(values["mode"], json!("safe"));
        assert_eq!(values["enabled"], json!(false));
        assert_eq!(values["label"], json!("hello"));
        assert_eq!(values["limit"], json!(42));
    }

    #[test]
    fn invalid_stored_values_fall_back_with_warnings() {
        let config = sample();
        let mut stored = BTreeMap::new();
        stored.insert("mode".into(), json!("turbo"));
        stored.insert("unknown".into(), json!(1));
        let (values, warnings) = config.effective_values(&stored);
        assert_eq!(values["mode"], json!("fast"));
        assert_eq!(warnings.len(), 2);
        assert!(warnings.iter().any(|warning| warning.contains("unknown")));
        assert!(warnings.iter().any(|warning| warning.contains("mode")));
    }

    #[test]
    fn validate_values_rejects_unknown_type_and_range_errors() {
        let config = sample();
        let mut values = BTreeMap::new();
        values.insert("nope".into(), json!(true));
        assert!(config.validate_values(&values).is_err());

        values.clear();
        values.insert("enabled".into(), json!("yes"));
        assert!(config.validate_values(&values).is_err());

        values.clear();
        values.insert("limit".into(), json!(101));
        assert!(config.validate_values(&values).is_err());

        values.clear();
        values.insert("label".into(), json!("123456789"));
        assert!(config.validate_values(&values).is_err());

        // 长度按字符计数，不按 UTF-8 字节。
        values.clear();
        values.insert("label".into(), json!("中文测试"));
        assert!(config.validate_values(&values).is_ok());
    }

    #[test]
    fn schema_rejects_duplicate_keys_and_bad_defaults() {
        let mut config = sample();
        config.items[1].key = "mode".into();
        assert!(validate_schema(&config).is_err());

        let mut config = sample();
        config.items[0].default = json!("turbo");
        assert!(validate_schema(&config).is_err());

        let mut config = sample();
        config.items[2].max_length = None;
        assert!(validate_schema(&config).is_err());

        let mut config = sample();
        config.items[3].min = Some(200.0);
        assert!(validate_schema(&config).is_err());
    }

    #[test]
    fn snapshot_serializes_public_camel_case_view() {
        let config = sample();
        let snapshot = config.snapshot("com.example.demo", config.defaults(), Vec::new());
        let value = serde_json::to_value(snapshot).unwrap();
        assert_eq!(value["schemaVersion"], json!(1));
        assert_eq!(value["items"][0]["type"], json!("enum"));
        assert_eq!(value["items"][0]["options"], json!(["fast", "safe"]));
        assert!(value["items"][1].get("options").is_none());
        assert_eq!(value["items"][3]["min"], json!(1.0));
    }
}
