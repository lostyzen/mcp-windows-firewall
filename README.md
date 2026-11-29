# mcp-windows-firewall

**Ask your AI assistant what your Windows firewall is really doing.**

An [MCP](https://modelcontextprotocol.io) server that lets Claude and other AI assistants inspect, analyze and manage the Windows firewall at the **Windows Filtering Platform (WFP)** level, the kernel layer that Windows Defender Firewall, VPN clients and security software all build on. Written in Rust, single binary, no PowerShell in the loop.

[![License: GPL-2.0-or-later](https://img.shields.io/badge/license-GPL--2.0--or--later-blue.svg)](LICENSE)
[![Release](https://img.shields.io/github/v/release/lostyzen/mcp-windows-firewall)](https://github.com/lostyzen/mcp-windows-firewall/releases)
![Platform: Windows 10/11](https://img.shields.io/badge/platform-Windows%2010%2F11-0078d4)
![Rust 1.88+](https://img.shields.io/badge/rust-1.88%2B-orange)

## Why WFP and not `netsh`?

Most firewall tooling only sees the rules you can list with `netsh advfirewall` or `Get-NetFirewallRule`. On a typical machine that is a few hundred rules, but WFP holds **thousands of filters** from many providers: Windows Defender Firewall, Windows services, VPN and security products, and anything that talks to the platform directly.

This server reads them all, so your assistant can answer questions the usual tools cannot:

- Which filters apply to this program, from every provider?
- Why is this connection blocked, and by which filter?
- Where do my rules conflict, and how permissive is my ruleset overall?

## What you can ask

> *"How many firewall filters are active right now?"*
>
> *"Show me everything that applies to `chrome.exe`."*
>
> *"Analyze my ruleset and tell me where Block and Permit rules conflict."*
>
> *"Watch the network for 30 seconds and tell me what gets blocked."*
>
> *"Block outbound TCP to port 25 for this program, then show me the filters it created."*
>
> *"Back up the filters of this application before I change anything."*

## Tools

| Tool | What it does |
|---|---|
| `list_filters` | List active filters, filterable by direction, action or application path |
| `count_filters` | Quick count of active filters |
| `get_app_filters` | All filters associated with an application (path or part of it) |
| `get_filter_by_id` | Full details of one filter |
| `analyze_rules` | Block and Permit counts, Block/Permit conflicts and a permissiveness score, for the whole ruleset or one application |
| `monitor_events` | Capture network events (blocked connections with application, addresses and ports) for a given duration |
| `add_filter` | Add a filter: direction, action, application, CIDRs, ports, protocol, weight |
| `remove_filter` | Remove a filter by ID |
| `backup_rules` | Export active filters to JSON, optionally scoped to one application |
| `restore_rules` | Re-create filters from a backup (see [Limitations](#limitations)) |

A sample `analyze_rules` answer:

```json
{
  "total_filters": 3193,
  "block_count": 134,
  "permit_count": 2856,
  "permissiveness_percent": 95.5,
  "conflicts": [
    { "layer": "ALE_AUTH_RECV_ACCEPT_V4", "block_filter_id": 7088080, "permit_filter_id": 7090116 }
  ]
}
```

## Quick start

### 1. Build

Requires Windows 10/11 and Rust 1.88+.

```bash
git clone https://github.com/lostyzen/mcp-windows-firewall.git
cd mcp-windows-firewall
cargo build --release
```

The binary is `target\release\mcp-windows-firewall.exe`.

### 2. Run it elevated

WFP needs administrator rights. Start your MCP client, or the server itself, from an **elevated terminal**.

### 3. Connect your client

**stdio** (default): the client starts the server for you.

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

For Claude Code: `claude mcp add windows-firewall -- C:\path\to\mcp-windows-firewall.exe`

**HTTP** (Streamable HTTP): useful when the client cannot be elevated. Start the server from an administrator terminal, with a token of your choice:

```powershell
$env:WFP_MCP_API_KEY = "a-long-random-secret"
.\mcp-windows-firewall.exe --transport http --port 3100
```

```bash
claude mcp add --transport http --scope user windows-firewall http://127.0.0.1:3100/mcp \
  --header "Authorization: Bearer a-long-random-secret"
```

## Security model

This server can change your firewall. Treat it accordingly.

- **Elevated by necessity.** WFP requires administrator rights, so the server runs with them.
- **HTTP is local and authenticated.** It listens on `127.0.0.1` only, and every request must carry `Authorization: Bearer <token>` matching `WFP_MCP_API_KEY`. An empty or missing key rejects all requests.
- **Added filters are temporary.** Filters created by `add_filter` belong to the server's WFP session and disappear when the server stops. A mistake does not survive a restart.
- **Keep a human in the loop.** `add_filter`, `remove_filter` and `restore_rules` modify the system. Configure your MCP client to ask for approval before running them.
- **Read-only use is safe.** The listing, analysis and monitoring tools never change anything.

## Good to know

- `add_filter` returns `filter_ids`. A rule without an IP condition is installed on both IPv4 and IPv6, so it creates two filters. Call `remove_filter` once per ID.
- Rules created by Windows Defender Firewall are made of several filters (IPv4 and IPv6, several layers). `remove_filter` removes single filters; to delete a Windows Firewall *rule*, use `Remove-NetFirewallRule` so the rule does not come back.
- `monitor_events` reports fields as `null` when Windows does not provide them. Allowed connections only appear if Windows is configured to collect them.

## Limitations

- `restore_rules` is not a full restore. Backups hold a summary of each filter, without its conditions, so only unrestricted filters and filters scoped to an application path can be rebuilt. Other records are reported as rejected.
- Windows only, and administrator rights are mandatory.
- The server is young: expect rough edges and please [open an issue](https://github.com/lostyzen/mcp-windows-firewall/issues) if you find one.

## How it works

Rust, built on the [`rmcp`](https://crates.io/crates/rmcp) MCP SDK and [`windows-wfp`](https://crates.io/crates/windows-wfp), a safe wrapper over the WFP API (`FwpmFilterAdd0`, filter enumeration, network event subscription). One WFP engine session is shared by all requests.

## License

[GPL-2.0-or-later](LICENSE): version 2 of the GNU General Public License, or (at your option) any later version.
