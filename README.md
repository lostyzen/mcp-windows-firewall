# mcp-windows-firewall

MCP server that exposes the Windows Filtering Platform (WFP) firewall to AI assistants.

Built in Rust with [`windows-wfp`](https://crates.io/crates/windows-wfp) and the [`rmcp`](https://crates.io/crates/rmcp) MCP SDK.

## Features

- **list_filters** — List active WFP filters with optional filtering by direction, action, or application path
- **count_filters** — Quick count of active WFP filters
- **get_app_filters** — Get all WFP filters associated with a specific application

## Requirements

- Windows 10/11
- Administrator privileges (WFP requires elevated access)
- Rust 1.75+

## Build

```bash
cargo build --release
```

## Usage

The server communicates over **stdio** using the MCP protocol (JSON-RPC). It is designed to be launched by an MCP client such as Claude Desktop or Claude Code.

### Claude Desktop / Claude Code configuration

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

> **Note:** The MCP client must run the server in an elevated (admin) terminal.

## License

GPL-2.0
