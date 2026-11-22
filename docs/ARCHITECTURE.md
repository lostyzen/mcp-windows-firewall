# Architecture

## Overview

```
┌──────────────┐    stdio (JSON-RPC)    ┌──────────────────────┐
│  AI Client   │ ◄────────────────────► │  mcp-windows-firewall │
│  (Claude...) │                        │  (Rust binary)        │
└──────────────┘                        └──────────┬───────────┘
                                                   │
                                            windows-wfp v0.2.1
                                                   │
                                             WFP Kernel API
```

## Transport

stdio only — no network exposure. The MCP client spawns the server as a child process and communicates over stdin/stdout using JSON-RPC.

## Components

| Module            | Responsibility                                      |
|-------------------|-----------------------------------------------------|
| `main.rs`         | Entry point: init tracing (stderr), start MCP server |
| `server.rs`       | `FirewallServer` struct + `ServerHandler` impl       |
| `wfp_helpers.rs`  | Layer GUID mapping, action formatting, shared logic  |
| `tools/`          | One file per MCP tool                                |

## Key design decisions

- **WfpEngine** is wrapped in `Arc<Mutex<>>` because it is `Send` but `!Sync`
- **WfpEngine** must be initialized via `windows_wfp::initialize_wfp` (registers the WFP provider + sublayer) before any filter add/delete operation can succeed
- **Tracing** goes to stderr to keep stdout clean for MCP protocol traffic
- **Filtering** is done in-memory after WFP enumeration (WFP API doesn't support query filters)
- **Layer GUIDs** are resolved to human-readable names using a static mapping from `windows-wfp` constants
