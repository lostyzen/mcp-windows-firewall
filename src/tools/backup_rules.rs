use rmcp::schemars;
use schemars::JsonSchema;
use serde::Deserialize;

#[derive(Debug, Deserialize, JsonSchema)]
pub struct BackupRulesParams {
    #[schemars(description = "Optional executable path to scope the backup (substring match)")]
    pub app_path: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_backup_rules_params_defaults() {
        let params: BackupRulesParams =
            serde_json::from_value(json!({})).expect("app_path is optional");
        assert_eq!(params.app_path, None);
    }
}
