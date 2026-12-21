use serde::{Deserialize, Serialize};

/// 外部运行时暴露的工具描述；名称使用 MCP 的字符白名单。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeTool {
    pub name: String,
    pub description: String,
    pub input_schema: serde_json::Value,
}
