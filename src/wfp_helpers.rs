use serde::Serialize;
use windows::core::GUID;
use windows_wfp::constants::*;
use windows_wfp::{FilterAction, FilterInfo};

#[derive(Debug, Clone, Serialize)]
pub struct FilterOutput {
    pub filter_id: u64,
    pub name: String,
    pub description: String,
    pub layer: String,
    pub direction: Option<String>,
    pub action: String,
    pub weight: u64,
    pub app_path: Option<String>,
    pub num_conditions: u32,
    pub provider_key: Option<String>,
}

pub fn layer_name(guid: &GUID) -> &'static str {
    if *guid == LAYER_ALE_AUTH_CONNECT_V4 {
        "ALE_AUTH_CONNECT_V4"
    } else if *guid == LAYER_ALE_AUTH_CONNECT_V6 {
        "ALE_AUTH_CONNECT_V6"
    } else if *guid == LAYER_ALE_AUTH_RECV_ACCEPT_V4 {
        "ALE_AUTH_RECV_ACCEPT_V4"
    } else if *guid == LAYER_ALE_AUTH_RECV_ACCEPT_V6 {
        "ALE_AUTH_RECV_ACCEPT_V6"
    } else if *guid == LAYER_ALE_AUTH_LISTEN_V4 {
        "ALE_AUTH_LISTEN_V4"
    } else if *guid == LAYER_ALE_AUTH_LISTEN_V6 {
        "ALE_AUTH_LISTEN_V6"
    } else if *guid == LAYER_ALE_RESOURCE_ASSIGNMENT_V4 {
        "ALE_RESOURCE_ASSIGNMENT_V4"
    } else if *guid == LAYER_ALE_RESOURCE_ASSIGNMENT_V6 {
        "ALE_RESOURCE_ASSIGNMENT_V6"
    } else {
        "Unknown"
    }
}

pub fn layer_direction(guid: &GUID) -> Option<&'static str> {
    if *guid == LAYER_ALE_AUTH_CONNECT_V4 || *guid == LAYER_ALE_AUTH_CONNECT_V6 {
        Some("outbound")
    } else if *guid == LAYER_ALE_AUTH_RECV_ACCEPT_V4
        || *guid == LAYER_ALE_AUTH_RECV_ACCEPT_V6
        || *guid == LAYER_ALE_AUTH_LISTEN_V4
        || *guid == LAYER_ALE_AUTH_LISTEN_V6
    {
        Some("inbound")
    } else {
        None
    }
}

pub fn format_action(action: &FilterAction) -> &'static str {
    match action {
        FilterAction::Block => "Block",
        FilterAction::Permit => "Permit",
        FilterAction::CalloutTerminating => "CalloutTerminating",
        FilterAction::CalloutInspection => "CalloutInspection",
        FilterAction::CalloutUnknown => "CalloutUnknown",
        FilterAction::Other(_) => "Other",
    }
}

pub fn format_guid(guid: &GUID) -> String {
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        guid.data1,
        guid.data2,
        guid.data3,
        guid.data4[0],
        guid.data4[1],
        guid.data4[2],
        guid.data4[3],
        guid.data4[4],
        guid.data4[5],
        guid.data4[6],
        guid.data4[7],
    )
}

pub fn filter_info_to_output(info: &FilterInfo) -> FilterOutput {
    let layer = layer_name(&info.layer_key);
    let layer_str = if layer == "Unknown" {
        format_guid(&info.layer_key)
    } else {
        layer.to_string()
    };

    FilterOutput {
        filter_id: info.id,
        name: info.name.clone(),
        description: info.description.clone(),
        layer: layer_str,
        direction: layer_direction(&info.layer_key).map(String::from),
        action: format_action(&info.action).to_string(),
        weight: info.weight,
        app_path: info.app_path.as_ref().map(|p| p.to_string_lossy().to_string()),
        num_conditions: info.num_conditions,
        provider_key: info.provider_key.map(|g| format_guid(&g)),
    }
}

pub fn matches_direction(info: &FilterInfo, direction: &str) -> bool {
    layer_direction(&info.layer_key)
        .map(|d| d.eq_ignore_ascii_case(direction))
        .unwrap_or(false)
}

pub fn matches_action(info: &FilterInfo, action: &str) -> bool {
    format_action(&info.action).eq_ignore_ascii_case(action)
}

pub fn matches_app_path(info: &FilterInfo, query: &str) -> bool {
    info.app_path
        .as_ref()
        .map(|p| {
            p.to_string_lossy()
                .to_lowercase()
                .contains(&query.to_lowercase())
        })
        .unwrap_or(false)
}
