use rmcp::schemars;
use schemars::JsonSchema;
use serde::Deserialize;

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GetFilterByIdParams {
    #[schemars(description = "WFP filter ID to retrieve")]
    pub filter_id: u64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_get_filter_by_id_params_valid() {
        let params: GetFilterByIdParams =
            serde_json::from_value(json!({ "filter_id": 42 })).expect("valid params");
        assert_eq!(params.filter_id, 42);
    }

    #[test]
    fn test_get_filter_by_id_params_missing_id_is_invalid() {
        let result = serde_json::from_value::<GetFilterByIdParams>(json!({}));
        assert!(result.is_err());
    }

    #[test]
    fn test_get_filter_by_id_params_rejects_wrong_type() {
        let result = serde_json::from_value::<GetFilterByIdParams>(json!({ "filter_id": "abc" }));
        assert!(result.is_err());
    }
}
