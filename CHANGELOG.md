# Changelog

## 0.2.1 - 2026-11-27

- A bad or missing config now exits 2 for `serve`, `namespace` and `pin`, matching `validate` (they exited 1, which looked like a runtime failure). Exit codes: 0 ok, 1 runtime failure, 2 bad usage or config.

## 0.2.0 - 2026-11-27

First release on npm (0.2.0 was never published before this date).

- `mcpgateway init --from .mcp.json` writes a complete config using your existing servers (secret-looking env/header values become `${NAME}` placeholders), so there is nothing to retype.
- A flag with no value (`-c`, `-o`, `--from`) now exits 2 with "needs a value" instead of failing later with `undefined`.
- `mcpgateway` command that sits in front of several MCP servers and exposes them as one tool namespace.
- Policy and per-key tool allowlists (`auth.keys[].tools`), per-tool rate limits, an audit log and Prometheus metrics.
- Tool-definition pinning with warn and quarantine modes; flags invisible characters in tool metadata.
- Fixed before first publish: the npm tarball did not ship `mcpgateway.example.yaml`, so `mcpgateway init` failed with "cannot read shipped example" in every installed copy. Source maps (pointing at unshipped sources) are no longer packed. README no longer says mcp-jail provides human approvals (it does not) and now uses the mcp-leash name.
- `mcpgateway import` converts a `.mcp.json` file into a servers block.
