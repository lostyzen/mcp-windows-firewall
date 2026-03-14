use rmcp::schemars;
use schemars::JsonSchema;
use serde::Deserialize;

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ListFiltersParams {
    #[schemars(description = "Filter direction: \"inbound\" or \"outbound\"")]
    pub direction: Option<String>,
    #[schemars(description = "Filter action: \"permit\" or \"block\"")]
    pub action: Option<String>,
    #[schemars(description = "Filter by executable path (case-insensitive substring match)")]
    pub app_path: Option<String>,
    #[schemars(description = "Max results to return (default: 100)")]
    pub limit: Option<u32>,
}
