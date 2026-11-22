mod server;
mod tools;
mod wfp_helpers;

use std::sync::Arc;

use anyhow::Result;
use clap::Parser;
use rmcp::ServiceExt;
use server::FirewallServer;
use tracing::info;
use windows_wfp::{initialize_wfp, WfpEngine};

#[derive(Parser)]
#[command(
    name = "mcp-windows-firewall",
    about = "MCP server for Windows Firewall (WFP)"
)]
struct Cli {
    /// Transport mode: "stdio" or "http"
    #[arg(long, default_value = "stdio")]
    transport: String,

    /// Port for HTTP transport (default: 3100)
    #[arg(long, default_value_t = 3100)]
    port: u16,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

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
        anyhow::anyhow!("Failed to open WFP engine session (are you running as admin?): {e}")
    })?;

    initialize_wfp(&engine).map_err(|e| {
        anyhow::anyhow!("Failed to initialize WFP provider/sublayer (are you running as admin?): {e}")
    })?;

    info!("WFP engine session opened");
    info!("WFP provider and sublayer registered");

    match cli.transport.as_str() {
        "stdio" => run_stdio(engine).await,
        "http" => run_http(engine, cli.port).await,
        other => anyhow::bail!("Unknown transport: {other}. Use 'stdio' or 'http'"),
    }
}

async fn run_stdio(engine: WfpEngine) -> Result<()> {
    let server = FirewallServer::new(engine);
    let service = server.serve(rmcp::transport::stdio()).await?;

    info!("MCP server running on stdio");

    service.waiting().await?;

    info!("MCP server shutdown");
    Ok(())
}

async fn run_http(engine: WfpEngine, port: u16) -> Result<()> {
    use axum::extract::Request;
    use axum::http::StatusCode;
    use axum::middleware::{self, Next};
    use axum::response::IntoResponse;
    use axum::Router;
    use rmcp::transport::streamable_http_server::{
        session::local::LocalSessionManager, StreamableHttpServerConfig, StreamableHttpService,
    };
    use tokio_util::sync::CancellationToken;

    drop(engine); // Each HTTP session opens its own WfpEngine
    let ct = CancellationToken::new();

    let config = StreamableHttpServerConfig {
        stateful_mode: false,
        json_response: true,
        cancellation_token: ct.clone(),
        ..Default::default()
    };

    let service = StreamableHttpService::new(
        move || {
            let new_engine = WfpEngine::new().map_err(|e| {
                std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!("Failed to open WFP engine: {e}"),
                )
            })?;
            initialize_wfp(&new_engine).map_err(|e| {
                std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!("Failed to initialize WFP provider/sublayer: {e}"),
                )
            })?;
            Ok(FirewallServer::new(new_engine))
        },
        Arc::new(LocalSessionManager::default()),
        config,
    );

    let api_key = std::env::var("WFP_MCP_API_KEY").unwrap_or_default();
    let app = Router::new()
        .route_service("/mcp", service)
        .layer(middleware::from_fn(move |req: Request, next: Next| {
            let api_key = api_key.clone();
            async move {
                let authorized = req
                    .headers()
                    .get(axum::http::header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.strip_prefix("Bearer "))
                    .map(|s| !s.is_empty() && s == api_key)
                    .unwrap_or(false);
                if authorized {
                    next.run(req).await
                } else {
                    (
                        StatusCode::UNAUTHORIZED,
                        "Unauthorized: missing or invalid Bearer token",
                    )
                        .into_response()
                }
            }
        }));

    let addr = format!("127.0.0.1:{port}");
    let listener = tokio::net::TcpListener::bind(&addr).await?;

    info!("MCP server listening on http://{addr}/mcp");
    info!("Configure Claude Code with: \"type\": \"http\", \"url\": \"http://{addr}/mcp\"");

    axum::serve(listener, app)
        .with_graceful_shutdown(async move { ct.cancelled().await })
        .await?;

    info!("MCP server shutdown");
    Ok(())
}
