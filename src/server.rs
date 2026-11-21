use std::sync::{Arc, Mutex};

use rmcp::handler::server::tool::ToolRouter;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{CallToolResult, Content, ErrorData as McpError, ServerCapabilities, ServerInfo};
use rmcp::{tool, tool_handler, tool_router, ServerHandler};
use serde_json::json;
use windows_wfp::{FilterEnumerator, WfpEngine};

use crate::tools::count_filters::CountFiltersParams;
use crate::tools::get_app_filters::GetAppFiltersParams;
use crate::tools::get_filter_by_id::GetFilterByIdParams;
use crate::tools::list_filters::ListFiltersParams;
use crate::wfp_helpers::{
    filter_info_to_output, matches_action, matches_app_path, matches_direction,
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
            "Windows Firewall (WFP) read-only inspector. \
                 Use list_filters to browse rules, count_filters for a quick count, \
                 and get_app_filters to find rules for a specific application. \
                 Use get_filter_by_id to retrieve details for a specific filter by its ID.",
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
}
