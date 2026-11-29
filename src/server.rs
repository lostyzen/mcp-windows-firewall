use std::sync::{Arc, Mutex};

use rmcp::handler::server::tool::ToolRouter;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{CallToolResult, Content, ErrorData as McpError, ServerCapabilities, ServerInfo};
use rmcp::{tool, tool_handler, tool_router, ServerHandler};
use serde_json::json;
use windows_wfp::{
    Action, Direction, FilterBuilder, FilterEnumerator, FilterRule, WfpEngine, WfpEventSubscription,
};

use crate::tools::add_filter::{build_rule, AddFilterParams};
use crate::tools::analyze_rules::AnalyzeRulesParams;
use crate::tools::backup_rules::BackupRulesParams;
use crate::tools::count_filters::CountFiltersParams;
use crate::tools::get_app_filters::GetAppFiltersParams;
use crate::tools::get_filter_by_id::GetFilterByIdParams;
use crate::tools::list_filters::ListFiltersParams;
use crate::tools::monitor_events::MonitorEventsParams;
use crate::tools::remove_filter::{validate_filter_id, RemoveFilterParams};
use crate::tools::restore_rules::RestoreRulesParams;
use crate::wfp_helpers::{
    analyze_filters, filter_info_to_output, matches_action, matches_app_path, matches_direction,
    network_event_to_output, MonitorEventOutput,
};

#[derive(Clone)]
pub struct FirewallServer {
    tool_router: ToolRouter<Self>,
    engine: Arc<Mutex<WfpEngine>>,
}

#[tool_handler]
impl ServerHandler for FirewallServer {
    fn get_info(&self) -> ServerInfo {
        ServerInfo::new(ServerCapabilities::builder().enable_tools().build()).with_instructions(
            "Windows Firewall (WFP) inspector and manager. \
                 Use list_filters to browse rules, count_filters for a quick count, \
                 and get_app_filters to find rules for a specific application. \
                 Use get_filter_by_id to retrieve details for a specific filter by its ID. \
                 Use monitor_events to stream WFP network events (drops/allows) in real time. \
                 Use analyze_rules to count Block and Permit filters, find Block/Permit conflicts and measure permissiveness. \
                 Use add_filter and remove_filter to manage firewall rules, and backup_rules / restore_rules to snapshot and restore the configuration.",
        )
    }
}

#[tool_router]
impl FirewallServer {
    pub fn new(engine: WfpEngine) -> Self {
        Self {
            tool_router: Self::tool_router(),
            engine: Arc::new(Mutex::new(engine)),
        }
    }

    #[tool(
        description = "List active WFP firewall filters with optional filtering by direction, action, or application path"
    )]
    async fn list_filters(
        &self,
        Parameters(params): Parameters<ListFiltersParams>,
    ) -> Result<CallToolResult, McpError> {
        let filters = {
            let engine = self.engine.lock().map_err(|e| {
                McpError::internal_error(format!("Failed to lock WFP engine: {e}"), None)
            })?;
            FilterEnumerator::all(&engine).map_err(|e| {
                McpError::internal_error(format!("Failed to enumerate filters: {e}"), None)
            })?
        };

        let limit = params.limit.unwrap_or(100) as usize;

        let results: Vec<_> = filters
            .iter()
            .filter(|f| {
                if let Some(ref dir) = params.direction {
                    if !matches_direction(f, dir) {
                        return false;
                    }
                }
                if let Some(ref act) = params.action {
                    if !matches_action(f, act) {
                        return false;
                    }
                }
                if let Some(ref path) = params.app_path {
                    if !matches_app_path(f, path) {
                        return false;
                    }
                }
                true
            })
            .take(limit)
            .map(filter_info_to_output)
            .collect();

        let json = serde_json::to_string_pretty(&results).map_err(|e| {
            McpError::internal_error(format!("JSON serialization error: {e}"), None)
        })?;

        Ok(CallToolResult::success(vec![Content::text(json)]))
    }

    #[tool(description = "Get a quick count of all active WFP firewall filters")]
    async fn count_filters(
        &self,
        Parameters(_params): Parameters<CountFiltersParams>,
    ) -> Result<CallToolResult, McpError> {
        let count = {
            let engine = self.engine.lock().map_err(|e| {
                McpError::internal_error(format!("Failed to lock WFP engine: {e}"), None)
            })?;
            FilterEnumerator::count(&engine).map_err(|e| {
                McpError::internal_error(format!("Failed to count filters: {e}"), None)
            })?
        };

        let json = serde_json::to_string(&json!({ "count": count })).map_err(|e| {
            McpError::internal_error(format!("JSON serialization error: {e}"), None)
        })?;

        Ok(CallToolResult::success(vec![Content::text(json)]))
    }

    #[tool(description = "Get all WFP firewall filters associated with a specific application")]
    async fn get_app_filters(
        &self,
        Parameters(params): Parameters<GetAppFiltersParams>,
    ) -> Result<CallToolResult, McpError> {
        let filters = {
            let engine = self.engine.lock().map_err(|e| {
                McpError::internal_error(format!("Failed to lock WFP engine: {e}"), None)
            })?;
            FilterEnumerator::all(&engine).map_err(|e| {
                McpError::internal_error(format!("Failed to enumerate filters: {e}"), None)
            })?
        };

        let results: Vec<_> = filters
            .iter()
            .filter(|f| matches_app_path(f, &params.app_path))
            .map(filter_info_to_output)
            .collect();

        let json = serde_json::to_string_pretty(&results).map_err(|e| {
            McpError::internal_error(format!("JSON serialization error: {e}"), None)
        })?;

        Ok(CallToolResult::success(vec![Content::text(json)]))
    }

    #[tool(description = "Get details of a specific WFP firewall filter by its ID")]
    async fn get_filter_by_id(
        &self,
        Parameters(params): Parameters<GetFilterByIdParams>,
    ) -> Result<CallToolResult, McpError> {
        let output = {
            let engine = self.engine.lock().map_err(|e| {
                McpError::internal_error(format!("Failed to lock WFP engine: {e}"), None)
            })?;
            let filters = FilterEnumerator::all(&engine).map_err(|e| {
                McpError::internal_error(format!("Failed to enumerate filters: {e}"), None)
            })?;
            let filter = filters
                .iter()
                .find(|f| f.id == params.filter_id)
                .ok_or_else(|| {
                    McpError::internal_error(
                        format!("Filter with ID {} not found", params.filter_id),
                        None,
                    )
                })?;
            filter_info_to_output(filter)
        };

        let json = serde_json::to_string_pretty(&output).map_err(|e| {
            McpError::internal_error(format!("JSON serialization error: {e}"), None)
        })?;

        Ok(CallToolResult::success(vec![Content::text(json)]))
    }

    #[tool(description = "Monitor WFP network events (drops/allows) for a given duration")]
    async fn monitor_events(
        &self,
        Parameters(params): Parameters<MonitorEventsParams>,
    ) -> Result<CallToolResult, McpError> {
        let duration_secs = params.duration_secs.unwrap_or(30).max(1) as u64;

        let events =
            tokio::task::spawn_blocking(move || -> Result<Vec<MonitorEventOutput>, McpError> {
                // The subscription owns its own dedicated WFP session
                let subscription = WfpEventSubscription::new().map_err(|e| {
                    McpError::internal_error(
                        format!("Failed to subscribe to WFP events: {e}"),
                        None,
                    )
                })?;
                let deadline =
                    std::time::Instant::now() + std::time::Duration::from_secs(duration_secs);
                let mut collected: Vec<MonitorEventOutput> = Vec::new();
                while std::time::Instant::now() < deadline {
                    if let Ok(event) = subscription.try_recv() {
                        collected.push(network_event_to_output(&event));
                    } else {
                        std::thread::sleep(std::time::Duration::from_millis(100));
                    }
                }
                Ok(collected)
            })
            .await
            .map_err(|e| {
                McpError::internal_error(format!("Monitoring task failed: {e}"), None)
            })??;

        let json = serde_json::to_string_pretty(&events).map_err(|e| {
            McpError::internal_error(format!("JSON serialization error: {e}"), None)
        })?;

        Ok(CallToolResult::success(vec![Content::text(json)]))
    }

    #[tool(
        description = "Analyze the WFP firewall ruleset: Block and Permit counts, Block/Permit conflicts and a permissiveness score"
    )]
    async fn analyze_rules(
        &self,
        Parameters(params): Parameters<AnalyzeRulesParams>,
    ) -> Result<CallToolResult, McpError> {
        let filters = {
            let engine = self.engine.lock().map_err(|e| {
                McpError::internal_error(format!("Failed to lock WFP engine: {e}"), None)
            })?;
            let all = FilterEnumerator::all(&engine).map_err(|e| {
                McpError::internal_error(format!("Failed to enumerate filters: {e}"), None)
            })?;
            if let Some(ref path) = params.app_path {
                all.iter()
                    .filter(|f| matches_app_path(f, path))
                    .map(filter_info_to_output)
                    .collect::<Vec<_>>()
            } else {
                all.iter().map(filter_info_to_output).collect::<Vec<_>>()
            }
        };

        let report = analyze_filters(&filters, params.app_path.clone());

        let json = serde_json::to_string_pretty(&report).map_err(|e| {
            McpError::internal_error(format!("JSON serialization error: {e}"), None)
        })?;

        Ok(CallToolResult::success(vec![Content::text(json)]))
    }

    #[tool(
        description = "Add a new WFP firewall filter rule. A rule without an IP condition is installed on both the IPv4 and IPv6 layers, so the response lists every created filter ID (remove each one with remove_filter)"
    )]
    async fn add_filter(
        &self,
        Parameters(params): Parameters<AddFilterParams>,
    ) -> Result<CallToolResult, McpError> {
        let rule = build_rule(&params)
            .map_err(|e| McpError::internal_error(format!("Invalid filter rule: {e}"), None))?;

        let engine = self.engine.lock().map_err(|e| {
            McpError::internal_error(format!("Failed to lock WFP engine: {e}"), None)
        })?;
        let handle = FilterBuilder::add_filter(&engine, &rule)
            .map_err(|e| McpError::internal_error(e.to_string(), None))?;

        let json = serde_json::to_string_pretty(&serde_json::json!({
            "filter_ids": handle.ids(),
            "status": "added",
        }))
        .map_err(|e| McpError::internal_error(format!("JSON serialization error: {e}"), None))?;
        Ok(CallToolResult::success(vec![Content::text(json)]))
    }

    #[tool(description = "Remove an existing WFP firewall filter by ID")]
    async fn remove_filter(
        &self,
        Parameters(params): Parameters<RemoveFilterParams>,
    ) -> Result<CallToolResult, McpError> {
        validate_filter_id(params.filter_id)
            .map_err(|e| McpError::internal_error(format!("Invalid filter ID: {e}"), None))?;
        let engine = self.engine.lock().map_err(|e| {
            McpError::internal_error(format!("Failed to lock WFP engine: {e}"), None)
        })?;
        FilterBuilder::delete_filter_by_id(&engine, params.filter_id)
            .map_err(|e| McpError::internal_error(e.to_string(), None))?;
        let json = serde_json::to_string_pretty(&serde_json::json!({
            "filter_id": params.filter_id,
            "status": "removed",
        }))
        .map_err(|e| McpError::internal_error(format!("JSON serialization error: {e}"), None))?;
        Ok(CallToolResult::success(vec![Content::text(json)]))
    }

    #[tool(description = "Back up active WFP firewall filters to JSON")]
    async fn backup_rules(
        &self,
        Parameters(params): Parameters<BackupRulesParams>,
    ) -> Result<CallToolResult, McpError> {
        let filters = {
            let engine = self.engine.lock().map_err(|e| {
                McpError::internal_error(format!("Failed to lock WFP engine: {e}"), None)
            })?;
            let all = FilterEnumerator::all(&engine).map_err(|e| {
                McpError::internal_error(format!("Failed to enumerate filters: {e}"), None)
            })?;
            if let Some(ref path) = params.app_path {
                all.iter()
                    .filter(|f| matches_app_path(f, path))
                    .map(filter_info_to_output)
                    .collect::<Vec<_>>()
            } else {
                all.iter().map(filter_info_to_output).collect::<Vec<_>>()
            }
        };

        let json = serde_json::to_string_pretty(&filters).map_err(|e| {
            McpError::internal_error(format!("JSON serialization error: {e}"), None)
        })?;
        Ok(CallToolResult::success(vec![Content::text(json)]))
    }

    #[tool(description = "Restore WFP firewall filters from a backup")]
    async fn restore_rules(
        &self,
        Parameters(params): Parameters<RestoreRulesParams>,
    ) -> Result<CallToolResult, McpError> {
        let mut added = 0u32;
        let mut rejected = 0u32;
        for f in &params.filters {
            let direction = if f.direction.as_deref() == Some("inbound") {
                Direction::Inbound
            } else if f.direction.as_deref() == Some("outbound") {
                Direction::Outbound
            } else {
                continue;
            };
            let action = if f.action.eq_ignore_ascii_case("block") {
                Action::Block
            } else if f.action.eq_ignore_ascii_case("permit") {
                Action::Permit
            } else {
                continue;
            };
            // A backup record is only faithfully restorable when the original
            // conditions are known: unrestricted filters, or app-scoped filters
            // whose only condition was the application path itself.
            let reconstructible =
                f.num_conditions == 0 || (f.app_path.is_some() && f.num_conditions == 1);
            if !reconstructible {
                rejected += 1;
                continue;
            }
            let mut rule =
                FilterRule::new(f.name.clone(), direction, action).with_raw_weight(f.weight);
            if let Some(ref path) = f.app_path {
                rule = rule.with_app_path(path.clone());
            }
            let engine = self.engine.lock().map_err(|e| {
                McpError::internal_error(format!("Failed to lock WFP engine: {e}"), None)
            })?;
            FilterBuilder::add_filter(&engine, &rule).map_err(|e| {
                McpError::internal_error(
                    format!("Failed to restore filter '{}': {e}", f.name),
                    None,
                )
            })?;
            added += 1;
        }

        let json = serde_json::to_string_pretty(&serde_json::json!({
            "restored": added,
            "rejected": rejected,
            "total": params.filters.len(),
        }))
        .map_err(|e| McpError::internal_error(format!("JSON serialization error: {e}"), None))?;
        Ok(CallToolResult::success(vec![Content::text(json)]))
    }
}
