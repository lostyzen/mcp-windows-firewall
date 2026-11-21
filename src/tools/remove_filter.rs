use rmcp::schemars;
use schemars::JsonSchema;
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct RemoveFilterParams {
    #[schemars(description = "WFP filter ID to remove")]
    pub filter_id: u64,
}

pub fn validate_filter_id(id: u64) -> Result<(), String> {
    if id == 0 {
        Err("Filter ID must be a positive number".to_string())
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_filter_id_positive() {
        assert!(validate_filter_id(42).is_ok());
        assert!(validate_filter_id(0).is_err());
    }
}
