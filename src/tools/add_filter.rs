use rmcp::schemars;
use schemars::JsonSchema;
use serde::Deserialize;
use std::path::PathBuf;
use windows_wfp::{Action, Direction, FilterRule, IpAddrMask, Protocol};

#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct AddFilterParams {
    #[schemars(description = "Human-readable rule name")]
    pub name: String,
    #[schemars(description = "Direction: \"inbound\" or \"outbound\"")]
    pub direction: String,
    #[schemars(description = "Action: \"permit\" or \"block\"")]
    pub action: String,
    #[schemars(description = "Application path (DOS format, e.g. C:\\app.exe)")]
    pub app_path: Option<String>,
    #[schemars(description = "Remote IP/CIDR (e.g. 0.0.0.0/0)")]
    pub remote_cidr: Option<String>,
    #[schemars(description = "Local IP/CIDR (e.g. 192.168.1.0/24)")]
    pub local_cidr: Option<String>,
    #[schemars(description = "Remote port (1-65535)")]
    pub remote_port: Option<u16>,
    #[schemars(description = "Local port (1-65535)")]
    pub local_port: Option<u16>,
    #[schemars(description = "IP protocol: tcp, udp, icmp, ...")]
    pub protocol: Option<String>,
    #[schemars(description = "Filter weight/priority")]
    pub weight: Option<u64>,
}

pub fn parse_direction(s: &str) -> Result<Direction, String> {
    match s.to_lowercase().as_str() {
        "inbound" => Ok(Direction::Inbound),
        "outbound" => Ok(Direction::Outbound),
        _ => Err(format!("Invalid direction: {s}")),
    }
}

pub fn parse_action(s: &str) -> Result<Action, String> {
    match s.to_lowercase().as_str() {
        "permit" => Ok(Action::Permit),
        "block" => Ok(Action::Block),
        _ => Err(format!("Invalid action: {s}")),
    }
}

pub fn parse_protocol(s: &str) -> Result<Protocol, String> {
    match s.to_lowercase().as_str() {
        "tcp" => Ok(Protocol::Tcp),
        "udp" => Ok(Protocol::Udp),
        "icmp" => Ok(Protocol::Icmp),
        "gre" => Ok(Protocol::Gre),
        "esp" => Ok(Protocol::Esp),
        "ah" => Ok(Protocol::Ah),
        "hopopt" => Ok(Protocol::Hopopt),
        "igmp" => Ok(Protocol::Igmp),
        _ => Err(format!("Invalid protocol: {s}")),
    }
}

pub fn build_rule(params: &AddFilterParams) -> Result<FilterRule, String> {
    let direction = parse_direction(&params.direction)?;
    let action = parse_action(&params.action)?;
    let protocol = params
        .protocol
        .as_ref()
        .map(|s| parse_protocol(s))
        .transpose()?;

    let mut rule = FilterRule::new(params.name.clone(), direction, action);

    if let Some(ref path) = params.app_path {
        rule.app_path = Some(PathBuf::from(path));
    }
    if let Some(ref cidr) = params.remote_cidr {
        let mask = IpAddrMask::from_cidr(cidr).map_err(|e| format!("Invalid remote CIDR: {e}"))?;
        rule.remote_ip = Some(mask);
    }
    if let Some(ref cidr) = params.local_cidr {
        let mask = IpAddrMask::from_cidr(cidr).map_err(|e| format!("Invalid local CIDR: {e}"))?;
        rule.local_ip = Some(mask);
    }
    if let Some(port) = params.remote_port {
        rule.remote_port = Some(port);
    }
    if let Some(port) = params.local_port {
        rule.local_port = Some(port);
    }
    if let Some(proto) = protocol {
        rule.protocol = Some(proto);
    }
    if let Some(weight) = params.weight {
        rule.weight = weight;
    }

    Ok(rule)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_direction_valid() {
        assert!(parse_direction("inbound").is_ok());
        assert!(parse_direction("outbound").is_ok());
        assert!(parse_direction("INBOUND").is_ok());
        assert!(parse_direction("bogus").is_err());
    }

    #[test]
    fn test_parse_action_valid() {
        assert!(parse_action("permit").is_ok());
        assert!(parse_action("block").is_ok());
        assert!(parse_action("Permit").is_ok());
        assert!(parse_action("bogus").is_err());
    }

    #[test]
    fn test_parse_protocol_valid() {
        assert!(parse_protocol("tcp").is_ok());
        assert!(parse_protocol("udp").is_ok());
        assert!(parse_protocol("icmp").is_ok());
        assert!(parse_protocol("bogus").is_err());
    }

    #[test]
    fn test_build_rule_requires_valid_direction_and_action() {
        let params = AddFilterParams {
            name: "Block test".to_string(),
            direction: "outbound".to_string(),
            action: "block".to_string(),
            app_path: None,
            remote_cidr: None,
            local_cidr: None,
            remote_port: None,
            local_port: None,
            protocol: None,
            weight: None,
        };

        let rule = build_rule(&params).expect("valid rule");
        assert_eq!(rule.name, "Block test");
        assert_eq!(rule.direction, Direction::Outbound);
        assert_eq!(rule.action, Action::Block);

        let bad = AddFilterParams {
            direction: "sideways".to_string(),
            ..params.clone()
        };
        assert!(build_rule(&bad).is_err());
    }

    #[test]
    fn test_build_rule_parses_cidr() {
        let params = AddFilterParams {
            name: "Block all".to_string(),
            direction: "outbound".to_string(),
            action: "block".to_string(),
            app_path: None,
            remote_cidr: Some("0.0.0.0/0".to_string()),
            local_cidr: None,
            remote_port: None,
            local_port: None,
            protocol: None,
            weight: None,
        };

        let rule = build_rule(&params).expect("valid cidr");
        let remote = rule.remote_ip.as_ref().expect("remote mask");
        assert_eq!(
            remote.addr,
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(0, 0, 0, 0))
        );
        assert_eq!(remote.prefix_len, 0);
    }
}
