use rmcp::schemars;
use schemars::JsonSchema;
use serde::Deserialize;

#[derive(Debug, Deserialize, JsonSchema)]
pub struct AnalyzeRulesParams {
    #[schemars(description = "Optional executable path to scope the analysis (substring match)")]
    pub app_path: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_analyze_rules_params_defaults() {
        let params: AnalyzeRulesParams =
            serde_json::from_value(json!({})).expect("app_path is optional");
        assert_eq!(params.app_path, None);
    }

    #[test]
    fn test_analyze_rules_params_valid() {
        let params: AnalyzeRulesParams = serde_json::from_value(json!({
            "app_path": "C:\\Windows\\System32\\chrome.exe"
        }))
        .expect("valid params");
        assert_eq!(
            params.app_path.as_deref(),
            Some("C:\\Windows\\System32\\chrome.exe")
        );
    }
}
