use rmcp::schemars;
use schemars::JsonSchema;
use serde::Deserialize;

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GetAppFiltersParams {
    #[schemars(description = "Full or partial executable path to search for")]
    pub app_path: String,
}
