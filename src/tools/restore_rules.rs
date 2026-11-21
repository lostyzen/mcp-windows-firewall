use rmcp::schemars;
use schemars::JsonSchema;
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct RestoreRulesParams {
    #[schemars(description = "List of filters to restore from a backup")]
    pub filters: Vec<crate::wfp_helpers::FilterOutput>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_restore_rules_params_accepts_empty_list() {
        let params: RestoreRulesParams =
            serde_json::from_value(json!({ "filters": [] })).expect("empty list ok");
        assert_eq!(params.filters.len(), 0);
    }
}
