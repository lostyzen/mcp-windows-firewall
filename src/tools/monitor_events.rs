use rmcp::schemars;
use schemars::JsonSchema;
use serde::Deserialize;

#[derive(Debug, Deserialize, JsonSchema)]
pub struct MonitorEventsParams {
    #[schemars(description = "Monitoring window in seconds (default: 30)")]
    pub duration_secs: Option<u32>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_monitor_events_params_defaults() {
        let params: MonitorEventsParams =
            serde_json::from_value(json!({})).expect("duration_secs is optional");
        assert_eq!(params.duration_secs, None);
    }

    #[test]
    fn test_monitor_events_params_valid() {
        let params: MonitorEventsParams =
            serde_json::from_value(json!({ "duration_secs": 10 })).expect("valid params");
        assert_eq!(params.duration_secs, Some(10));
    }

    #[test]
    fn test_monitor_events_params_missing_duration_is_valid() {
        let params: MonitorEventsParams =
            serde_json::from_value(json!({ "duration_secs": null })).expect("null duration ok");
        assert_eq!(params.duration_secs, None);
    }
}
