mod server;
mod tools;
mod wfp_helpers;

use anyhow::Result;
use rmcp::{transport::stdio, ServiceExt};
use server::FirewallServer;
use tracing::info;
use windows_wfp::engine::WfpEngine;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .with_env_filter(
            tracing_subscriber::EnvFilter::from_default_env()
                .add_directive(tracing::Level::INFO.into()),
        )
        .init();

    info!("Starting mcp-windows-firewall server");

    let engine = WfpEngine::new().map_err(|e| {
        anyhow::anyhow!(
            "Failed to open WFP engine session (are you running as admin?): {e}"
        )
    })?;

    info!("WFP engine session opened");

    let server = FirewallServer::new(engine);
    let service = server.serve(stdio()).await?;

    info!("MCP server running on stdio");

    service.waiting().await?;

    info!("MCP server shutdown");
    Ok(())
}
