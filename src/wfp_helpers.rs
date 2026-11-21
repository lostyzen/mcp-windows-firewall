use serde::Serialize;
use std::time::SystemTime;
use windows::core::GUID;
use windows_wfp::constants::*;
use windows_wfp::{FilterAction, FilterInfo, NetworkEvent};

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

#[derive(Debug, Clone, Serialize)]
pub struct MonitorEventOutput {
    pub timestamp_secs: u64,
    pub event_type: String,
    pub app_path: Option<String>,
    pub protocol: u8,
    pub local_addr: Option<String>,
    pub remote_addr: Option<String>,
    pub local_port: u16,
    pub remote_port: u16,
    pub filter_id: Option<u64>,
    pub layer_id: Option<u16>,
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
        app_path: info
            .app_path
            .as_ref()
            .map(|p| p.to_string_lossy().to_string()),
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

pub fn network_event_to_output(event: &NetworkEvent) -> MonitorEventOutput {
    MonitorEventOutput {
        timestamp_secs: event
            .timestamp
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
        event_type: event.event_type.to_string(),
        app_path: event
            .app_path
            .as_ref()
            .map(|p| p.to_string_lossy().to_string()),
        protocol: event.protocol,
        local_addr: event.local_addr.map(|ip| ip.to_string()),
        remote_addr: event.remote_addr.map(|ip| ip.to_string()),
        local_port: event.local_port,
        remote_port: event.remote_port,
        filter_id: event.filter_id,
        layer_id: event.layer_id,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::path::PathBuf;
    use windows_wfp::NetworkEventType;

    fn create_test_event(event_type: NetworkEventType) -> NetworkEvent {
        NetworkEvent {
            timestamp: SystemTime::UNIX_EPOCH,
            event_type,
            app_path: Some(PathBuf::from(r"C:\Program Files\App\app.exe")),
            protocol: 6,
            local_addr: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))),
            remote_addr: Some(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))),
            local_port: 51000,
            remote_port: 443,
            filter_id: Some(42),
            layer_id: Some(1),
        }
    }

    #[test]
    fn test_network_event_to_output_drop() {
        let event = create_test_event(NetworkEventType::ClassifyDrop);
        let output = network_event_to_output(&event);

        assert_eq!(output.event_type, "ClassifyDrop");
        assert_eq!(output.protocol, 6);
        assert_eq!(output.local_port, 51000);
        assert_eq!(output.remote_port, 443);
        assert_eq!(output.filter_id, Some(42));
        assert_eq!(output.layer_id, Some(1));
        assert_eq!(output.local_addr.as_deref(), Some("192.168.1.10"));
        assert_eq!(output.remote_addr.as_deref(), Some("8.8.8.8"));
        assert!(output.app_path.is_some());
        assert_eq!(output.timestamp_secs, 0);
    }

    #[test]
    fn test_network_event_to_output_allow_no_filter_info() {
        let event = NetworkEvent {
            timestamp: SystemTime::UNIX_EPOCH,
            event_type: NetworkEventType::ClassifyAllow,
            app_path: None,
            protocol: 17,
            local_addr: None,
            remote_addr: None,
            local_port: 0,
            remote_port: 0,
            filter_id: None,
            layer_id: None,
        };
        let output = network_event_to_output(&event);

        assert_eq!(output.event_type, "ClassifyAllow");
        assert!(output.app_path.is_none());
        assert!(output.filter_id.is_none());
        assert!(output.layer_id.is_none());
        assert_eq!(output.protocol, 17);
    }

    #[test]
    fn test_network_event_to_output_ipv6() {
        let event = NetworkEvent {
            timestamp: SystemTime::UNIX_EPOCH,
            event_type: NetworkEventType::CapabilityDrop,
            app_path: Some(PathBuf::from(r"C:\app.exe")),
            protocol: 17,
            local_addr: Some(IpAddr::V6(Ipv6Addr::LOCALHOST)),
            remote_addr: Some(IpAddr::V6(Ipv6Addr::LOCALHOST)),
            local_port: 0,
            remote_port: 0,
            filter_id: Some(7),
            layer_id: Some(3),
        };
        let output = network_event_to_output(&event);

        assert_eq!(output.event_type, "CapabilityDrop");
        assert!(output.local_addr.is_some());
        assert_eq!(output.filter_id, Some(7));
    }
}
