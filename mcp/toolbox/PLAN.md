# Integration plan (toolbox)

External tools are integrated through one registry, not per-tool code:

- `mcp/toolbox/registry.json` declares each tool: source URL, version, SHA-256, binary path, argv
  templates, safety class, and a probe command.
- `mcp/toolbox/toolbox_core.py` installs (download + verify + extract), probes and runs them with an
  argv allowlist, bounded output, timeouts and an audit trail.
- `mcp/toolbox/server.py` exposes `tool_list`, `tool_status`, `tool_install`, `tool_probe`, `tool_run`,
  `tool_aliases` as MCP tools so the agent can use them on demand.

Adding a tool = one registry entry + a skill note. No runner code.

See `docs/TOOLBOX.md` for the operator view.
