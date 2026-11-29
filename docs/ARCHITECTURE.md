# Architecture

## Overview

```
┌──────────────┐   stdio (JSON-RPC)           ┌───────────────────────────┐
│  AI client   │ ◄──────────────────────────► │   mcp-windows-firewall    │
│  (Claude…)   │   or HTTP POST /mcp          │   (Rust binary, elevated) │
└──────────────┘   (127.0.0.1, bearer token)  └─────────────┬─────────────┘
                                                            │
                                                  windows-wfp (safe wrapper)
                                                            │
                                                  WFP user-mode API (fwpuclnt)
                                                            │
                                                  Base Filtering Engine (BFE)
```

The server is a thin MCP layer over the Windows Filtering Platform. It holds no state of its
own: every answer comes from the live filter set of the Base Filtering Engine.

## Transports

| | stdio (default) | HTTP |
|---|---|---|
| Start | the client spawns the binary | `--transport http --port 3100` |
| Exposure | none (stdin/stdout) | `127.0.0.1` only |
| Authentication | none needed | `Authorization: Bearer <token>`, token read from `WFP_MCP_API_KEY` |
| Protocol | JSON-RPC over stdio | Streamable HTTP, endpoint `/mcp` |

In HTTP mode the service is stateless (`stateful_mode: false`) and answers with plain JSON
(`json_response: true`): each request is independent and the server never pushes messages. The
bearer check is an `axum` middleware in front of the MCP service. An empty or missing
`WFP_MCP_API_KEY` rejects every request.

Both transports run the same `FirewallServer`.

## Components

| Module | Responsibility |
|---|---|
| `main.rs` | CLI (`clap`), tracing to stderr, opens the WFP engine, registers the provider and sublayer, starts the chosen transport |
| `server.rs` | `FirewallServer` (tool router + `ServerHandler`): one method per MCP tool |
| `wfp_helpers.rs` | Output types (`FilterOutput`, `MonitorEventOutput`), layer GUID to name mapping, filtering helpers, `analyze_filters` |
| `tools/` | One file per tool with its parameter struct, plus input validation (`build_rule`, `validate_filter_id`) |

## WFP session model

This is the part that shapes most of the design.

- `windows_wfp::WfpEngine::new()` opens a **dynamic session**. Everything the session creates
  (the provider, the sublayer and every filter added by `add_filter`) is owned by it and is
  deleted by Windows when the session closes.
- At startup the server opens **one engine** and calls `initialize_wfp`, which registers the
  provider and the sublayer that added filters are attached to. The engine is wrapped in
  `Arc<Mutex<WfpEngine>>`: it is `Send` but not `Sync`.
- In HTTP mode that single engine is shared by all requests. An engine per request would drop
  `add_filter` results as soon as the request ended, and two sessions registering the same
  provider make filter creation fail with `FWP_E_WRONG_SESSION` (the second session cannot
  attach filters to an object owned by the first).
- Consequences: filters added through the server last as long as the server runs, and the
  server must run elevated for WFP to accept the session.
- `monitor_events` is the exception: it opens its own session through
  `WfpEventSubscription::new()`, which owns a dedicated engine, and runs on a blocking thread
  (`spawn_blocking`) for the requested duration.

## Tools

| Group | Tools | Implementation |
|---|---|---|
| Read | `list_filters`, `count_filters`, `get_app_filters`, `get_filter_by_id` | `FilterEnumerator::all` / `count`, then filtering in memory |
| Analysis | `analyze_rules` | `analyze_filters`: counts, Block/Permit conflicts, permissiveness |
| Monitoring | `monitor_events` | event subscription, polled every 100 ms until the deadline |
| Write | `add_filter`, `remove_filter` | `FilterRule` built from the parameters, then `FilterBuilder::add_filter` / `delete_filter_by_id` |
| Backup | `backup_rules`, `restore_rules` | JSON summary of filters, re-created through `FilterBuilder::add_filter` |

Notes on behaviour:

- **Enumeration** always walks the whole filter set (thousands of entries on a typical
  machine), because the WFP API offers no server-side query by application or action.
- **`analyze_rules`** groups filters by application and layer and reports one conflict per
  group that holds both a Block and a Permit filter (with the first filter ID of each). The
  permissiveness score is `Permit / (Permit + Block)`. Other actions (callouts) are not
  counted.
- **`add_filter`** returns a handle with every created filter ID. A rule without an IP
  condition is installed on both the IPv4 and IPv6 layers, so it creates two filters, and the
  call is all-or-nothing. `remove_filter` removes one filter ID at a time.
- **`restore_rules`** can only rebuild a record whose conditions are known: an unrestricted
  filter, or a filter whose only condition was its application path. Backups do not contain
  filter conditions, so other records are counted as `rejected`.
- **`monitor_events`** leaves `protocol`, `local_port` and `remote_port` as `null` when WFP
  did not provide them. Allow events are only delivered if Windows is configured to collect
  them.

## Key design decisions

- **Filtering is done in memory** after enumeration, for the reason above.
- **Layer names** come from the layer GUID constants of `windows-wfp` (the main ALE layers:
  connect, receive/accept, listen and resource assignment, for IPv4 and IPv6). Any other layer
  is shown as its raw GUID.
- **Tracing goes to stderr**, which keeps stdout clean for MCP traffic on stdio.
- **Errors** from `windows-wfp` are returned as MCP internal errors with the WFP operation and
  code in the message.
- **Inputs are validated before reaching WFP** (direction, action, protocol, CIDRs, filter ID
  greater than zero).
- **Application paths** are given as DOS paths; `windows-wfp` converts them to the NT kernel
  form WFP matches against. Paths returned by the read tools are in NT form
  (`\device\harddiskvolumeN\...`).

## Security considerations

- WFP needs administrator rights, so the process runs elevated. Treat the server as a
  privileged component.
- HTTP binds to the loopback interface only and requires the bearer token.
- The write tools change live firewall behaviour. Clients should ask for approval before
  calling `add_filter`, `remove_filter` or `restore_rules`.
- Filters created by the server vanish when it stops, which limits the effect of a mistake.
  Filters that belong to Windows Defender Firewall rules are owned by another provider and
  managed by the Windows Firewall service: to delete such a rule, use `Remove-NetFirewallRule`
  rather than removing its filters one by one with `remove_filter`.
