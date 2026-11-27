# Changelog

## 0.2.0 - 2026-11-27

First release on npm (0.2.0 was never published before this date).

- `mcpgateway init --from .mcp.json` writes a complete config using your existing servers (secret-looking env/header values become `${NAME}` placeholders), so there is nothing to retype.
- A flag with no value (`-c`, `-o`, `--from`) now exits 2 with "needs a value" instead of failing later with `undefined`.
- `mcpgateway` command that sits in front of several MCP servers and exposes them as one tool namespace.
- Policy and per-key tool allowlists (`auth.keys[].tools`), per-tool rate limits, an audit log and Prometheus metrics.
- Tool-definition pinning with warn and quarantine modes; flags invisible characters in tool metadata.
- `mcpgateway import` converts a `.mcp.json` file into a servers block.
