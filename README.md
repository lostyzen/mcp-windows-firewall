# mcp-windows-firewall

MCP server that exposes the Windows Filtering Platform (WFP) firewall to AI assistants.

Built in Rust with [`windows-wfp`](https://crates.io/crates/windows-wfp) and the [`rmcp`](https://crates.io/crates/rmcp) MCP SDK.

## Features

- **list_filters** — List active WFP filters with optional filtering by direction, action, or application path
- **count_filters** — Quick count of active WFP filters
- **get_app_filters** — Get all WFP filters associated with a specific application
- **get_filter_by_id** — Get details of a specific WFP filter by its ID
- **monitor_events** — Monitor WFP network events (drops/allows) for a given duration
- **analyze_rules** — Analyze the WFP ruleset for redundancy, conflicts, and permissiveness
- **add_filter** — Add a new WFP firewall filter rule (direction, action, app path, CIDRs, ports, protocol, weight). A rule without an IP condition is installed on both IPv4 and IPv6, and the response lists every created filter ID
- **remove_filter** — Remove an existing WFP filter by ID (call it once per ID returned by add_filter)
- **backup_rules** — Back up active WFP filters to JSON (optional app-scoped filter)
- **restore_rules** — Restore WFP filters from a JSON backup

## Requirements

- Windows 10/11
- Administrator privileges (WFP requires elevated access)
- Rust 1.88+

## Build

```bash
cargo build --release
```

## Usage

The server communicates over **stdio** using the MCP protocol (JSON-RPC) by default, or over **HTTP (Streamable)** with `--transport http --port 3100`.

### Claude Desktop / Claude Code configuration (stdio)

```json
{
  "mcpServers": {
    "windows-firewall": {
      "command": "C:\\path\\to\\mcp-windows-firewall.exe",
      "args": []
    }
  }
}
```

### Claude Code configuration (HTTP)

```bash
claude mcp add --transport http --scope user windows-firewall http://127.0.0.1:3100/mcp
```

> **Note:** The MCP client must run the server in an elevated (admin) terminal (stdio),
> or the server must be launched from an administrator terminal (HTTP).

> **Note:** When using the HTTP transport, the server requires a bearer token set via the
> `WFP_MCP_API_KEY` environment variable. The MCP client must send it as
> `Authorization: Bearer <token>` on requests to the `/mcp` endpoint.

## License

GPL-2.0