<!-- Image URLs are absolute on purpose: GitHub resolves relative paths, npm does not. -->
![mcpgateway: one gateway in front of all your MCP servers. Calas Automations.](https://raw.githubusercontent.com/calasdan-sketch/mcpgateway/main/docs/brand/mcpgateway-banner.png)

# mcpgateway

**One process in front of all your MCP servers: one tool list, one policy, one audit log, one place for credentials.**

```bash
git clone https://github.com/calasdan-sketch/mcpgateway && cd mcpgateway && npm install && npm run build && node dist/src/index.js init
```

Needs Node 20 or newer. Install from npm: `npm install -g @decnutz/mcpgateway`, then `mcpgateway init`. `mcpgateway --help` lists every command.

[![npm](https://img.shields.io/npm/v/mcpgateway)](https://www.npmjs.com/package/mcpgateway)
![License](https://img.shields.io/badge/license-MIT-blue)
![Node](https://img.shields.io/badge/node-%3E%3D20-green)

Real output, on a one-server `.mcp.json` (temporary home folder, `NO_COLOR=1`; the gateway key is random and shown here as `<key>`):

```text
$ mcpgateway init --from .mcp.json
wrote ./mcpgateway.yaml with 1 server from .mcp.json — edit it, then run: mcpgateway validate -c ./mcpgateway.yaml
generated a gateway key (not saved to the file) — set it in your environment:
  export GATEWAY_KEY=<key>
$ mcpgateway validate -c mcpgateway.yaml
ok: 1 server(s), namespace strategy "prefix", upstream=stdio, admin=127.0.0.1:3001
hint: run `mcpgateway namespace` to preview the unified tool table (connects to servers)
$ mcpgateway namespace -c mcpgateway.yaml
TOOL    SERVER -> ORIGINAL
search  notes -> search
```

- **One namespace.** A single `tools/list` across all your servers, with name collisions resolved the way you choose (`prefix`, `priority` or `explicit`).
- **One policy.** Allow, deny or hide tools fleet-wide, with per-tool rate limits, response redaction, and an observe mode to try a policy first.
- **One record.** An append-only audit log with secret redaction, Prometheus metrics, and bearer-key auth at the edge so downstream credentials stay in the gateway.

## Limits up front

- It routes, guards and observes; it does not rewrite payloads, and it does not proxy sampling or elicitation requests from servers.
- The config file is trusted operator input (like `sshd_config`): it names the commands to spawn. Do not generate it from untrusted input.
- Single process: no clustering or high availability. Audit logs are local JSONL; shipping them elsewhere is your job.
- Server URLs are called as configured; the gateway does not filter them.

The full list is under [Limitations](#limitations-honest).

## What it is

One process fronting all your MCP servers. MCP works in demos; production is a
mess — dozens of tools across servers, duplicated config, fragmented audit
logs, tool name collisions, no fleet-wide policy, zero visibility into what
gets called. `mcpgateway` is the missing production layer:

- **Unified tool namespace** — one `tools/list` across all servers, with
  collision resolution (`prefix` default, `priority`, `explicit`)
- **Fleet-wide policy** — allow/deny/hide, argument substring rules, response
  redact/block/warn, observe mode (same ideas as mcp-leash, applied fleet-wide)
- **Per-tool rate limits** — token buckets, bounded memory
- **Centralized audit log** — append-only JSONL, secret redaction, rotation
- **Prometheus metrics** — per-tool calls, latency histograms, server health
- **Auth at the edge** — bearer keys with scopes; the gateway holds downstream
  credentials (no more per-server secret sprawl)
- **Curated discovery** — `mcpgateway namespace` previews the unified table;
  `/v1/registry` and `/v1/namespace` on the admin API

Drop-in: point your agent at the gateway instead of N servers — stdio (swap
the server command) or Streamable HTTP.

## Install

```bash
npm install -g @decnutz/mcpgateway
# or run from source:
npm install && npm run build && node dist/src/index.js --help
```

Requires Node ≥ 20.

## Quickstart

```bash
mcpgateway init                    # writes ./mcpgateway.yaml and prints a fresh random key
export GATEWAY_KEY=<the printed key>  # the key is printed, never written to the file
# edit mcpgateway.yaml: replace the sample servers with yours (the sample
# `github` server needs GITHUB_TOKEN set, or validate stops with an error)
mcpgateway validate -c mcpgateway.yaml
mcpgateway namespace -c mcpgateway.yaml   # preview the unified tool table
mcpgateway serve -c mcpgateway.yaml
```

Already have a `.mcp.json`? Start from it instead of the sample servers:

```bash
mcpgateway init --from .mcp.json   # full config with your servers; secrets become ${NAME} placeholders
```

Or print only the `servers:` block:

```bash
mcpgateway import .mcp.json > servers.yaml   # paste the servers: block into mcpgateway.yaml
```

`import` reads `mcpServers` (or `servers`, or a top-level map). Entries with
`command` become `transport: stdio` (with `args` and `env`); entries with `url`
become `transport: http` (with `headers`). Names are lowercased and other
characters become `-`; clashes get `-2`, `-3`. Any `env` or `headers` value
whose name looks secret (same list as the audit `redactKeys` default: `token`,
`secret`, `password`, `authorization`, ...) is replaced with `${NAME}` and a
note on stderr tells you which variable to export, so the secret is never
written to the YAML. Values under other names are copied as-is, so check the
output before committing it. Invalid JSON exits `2`.

**Exit codes** (every command): `0` ok, `1` runtime failure, `2` bad usage or bad/missing config (`serve`, `namespace`, `pin` and `validate` all agree).

Point your agent at it (stdio drop-in):

```json
{
  "mcpServers": {
    "gateway": { "command": "mcpgateway", "args": ["serve", "-c", "/path/to/mcpgateway.yaml"] }
  }
}
```

Or serve Streamable HTTP (`upstream.http.enabled: true` in config, or the
`--http` flag: `mcpgateway serve -c mcpgateway.yaml --http`) and point remote
agents at `http://host:3000/mcp` with a bearer key.

## How it works

```
agent ──stdio / Streamable HTTP──▶ mcpgateway ──┬──stdio──▶ server A
   (one session)      auth at edge │              ├──stdio──▶ server B
   unified namespace  policy engine│              └──http───▶ server C
   rate limits        audit+metrics│
```

Each downstream server gets an independent MCP session with bounded
concurrency (stdio defaults to 1 — most stdio servers are single-threaded),
per-call timeouts, a circuit breaker (5 consecutive failures → 30s open, fail
fast, half-open ping probe), and periodic health checks. Catalog changes
(`tools/list_changed`) rebuild the unified namespace without dropping
in-flight calls.

### Namespace & collisions

MCP tool names must match `^[a-zA-Z0-9_-]{1,64}$`. When two servers expose the
same tool name:

| strategy | behavior |
|---|---|
| `prefix` (default) | `compare` on `github` → `github__compare`. Deterministic, no silent shadowing. |
| `priority` | highest-priority server keeps the bare name; losers are prefixed (still reachable). Every shadowing is logged. |
| `explicit` | `mappings: {"compare": "github"}` picks the winner; unmapped collisions are a **startup error**. |

Non-colliding tools keep their bare names. Aliases (`{"server:tool": "name"}`)
override anything. A renamed tool longer than 64 chars, or a public name that
collides with another tool's natural name, is a hard error with a suggested
fix — run `mcpgateway namespace` to preview before serving.

### Policy (fleet scope)

`policy.allowTools` / `denyTools` / `hideTools` are glob patterns over public
tool names (`*` supported); **deny wins**, hidden tools vanish from listings
*and* are denied on call — the caller sees the same `unknown tool` error as
for unmapped names, so probing can't confirm a hidden tool exists (the audit
record keeps the real `hidden` reason for operators). `argRules` are
**substring** matchers over the JSON-encoded arguments (deliberately not
regex — no ReDoS). `responseRedact` / `responseBlock` / `responseWarn` scan
the JSON-encoded result (first 64KB). `mode: observe` logs would-be verdicts
and forwards everything — safe onboarding.

This is the **fleet** layer. For per-server argument rules on one server's
tools, you can also put
[mcp-leash](https://github.com/calasdan-sketch/mcp-jail) (formerly mcp-jail)
in front of that server: the gateway decides *which* tools exist and *who*
may call them; mcp-leash checks the arguments of each call to that server.
mcp-leash is a separate tool; the two are not wired together.

### Tool-definition pinning (rug-pull guard)

A server can change a tool's description or schema after you approved it.
The gateway fingerprints each downstream tool (sha256 over the canonical JSON
of `name`, `title`, `description`, `inputSchema`, `outputSchema`,
`annotations`; key order does not matter) and compares it with a pin on
startup and on every `list_changed`.

```yaml
pinning:
  mode: warn          # off | warn (default) | quarantine
  file: pins.json     # optional; without it, tools are pinned on first sight at startup (in memory)
```

- `warn`: a changed tool is still served; one `pin_mismatch` audit record
  (old and new hash, and the changed field names when the old definition was
  seen in this process) and `mcpgateway_pin_mismatch_total{server}`. A tool
  with no pin gets a `pin_new` record.
- `quarantine`: the same records, and the changed or unpinned tool is removed
  from `tools/list`; calls get the ordinary `unknown tool` error.
- `/healthz` reports `pinMismatches`.
- `mcpgateway pin -c mcpgateway.yaml -o pins.json` writes the pins (sorted,
  stable bytes). To accept a change, re-run it and review the file diff.
  There is no accept API.

Pinning detects definition changes. It cannot detect a server that keeps its
definition and changes behaviour. Without `file`, pins live in memory only, so
a restart re-trusts whatever the servers serve at that moment.

### Invisible-character check

On every catalog build, each tool's `name`, `title`, `description` and every
string inside its `inputSchema` are scanned for characters a human reviewer
cannot see but a model reads: the Unicode tag block (U+E0000 to U+E007F),
zero-width and direction marks (U+200B to U+200F), bidi embeddings and
overrides (U+202A to U+202E), invisible operators (U+2060 to U+2064), bidi
isolates (U+2066 to U+2069) and U+FEFF. A flagged tool gets one
`hidden_chars` audit record (code points and their JSON path), and
`mcpgateway_hidden_chars_tools` counts flagged tools. By default the tool is
still served; `policy.hideSuspicious: true` hides it and calls get the
`unknown tool` error.

It flags invisible characters; it does not judge visible text. Zero-width
joiners inside legitimate emoji sequences are flagged too.

### Audit & metrics

One JSONL record per call: timestamp, request id, session, key id, tool,
server, original tool name, duration, status, error. Argument values whose key
looks secret (`token`, `secret`, `password`, … — configurable, substring,
case-insensitive, recursive) become `[REDACTED]`; serialized args are capped
(8KB default, visible truncation marker); set `logArgs: false` to store only a
SHA-256 of the args. Size-based rotation with a bounded file count — the log
can never fill the disk. The writer never throws into the request path;
failures are counted and surfaced on `/healthz`.

Prometheus text on the admin port: `mcpgateway_tool_calls_total`,
`mcpgateway_tool_call_duration_seconds` (histogram), `mcpgateway_server_up`,
`mcpgateway_server_inflight`, `mcpgateway_policy_denials_total`,
`mcpgateway_rate_limit_hits_total`, `mcpgateway_audit_errors_total`,
`mcpgateway_http_rejected_total`, `mcpgateway_pin_mismatch_total`, `mcpgateway_hidden_chars_tools`.

### Admin API (default `http://127.0.0.1:3001`)

- `GET /healthz` — open (load-balancer convention): status, per-server health, audit errors
- `GET /metrics` — Prometheus exposition (`admin` scope)
- `GET /v1/registry` — servers, tool counts, health (any key)
- `GET /v1/namespace` — unified tool table + collision report (any key)
- `POST /v1/reload` — refresh all downstream catalogs (`admin` scope)

The admin API **refuses to bind a public address** unless
`admin.allowPublicAdmin: true` is set explicitly.

## Configuration

See [`mcpgateway.example.yaml`](mcpgateway.example.yaml) — every option is
commented. Highlights:

- `${VAR}` / `${VAR:-default}` env interpolation everywhere (unset without a
  default = startup error naming the variable)
- stdio servers spawn with `shell: false` and an argv array; env is a small
  safe-default set plus your `env` block
- `validate`/`serve` refuse any key containing `changeme` (the example
  file's fallback), so a gateway started without `GATEWAY_KEY` fails instead
  of running on a key that is public in this repo; keys under 16 chars are
  refused too
- bearer keys carry scopes: `tools:call`, `tools:list`, `resources:*`,
  `prompts:*`, `admin` (compared in constant time)
- a Streamable HTTP session id only works with the key that opened it
- `auth.keys[].tools` (optional glob list over public tool names) limits what
  one key can list and call; a call outside the list gets the same
  `unknown tool` error as a missing tool and is audited as `denied` with
  reason `key_scope`. Without `tools`, a key sees every tool. The stdio
  upstream has no key, so per-key lists apply to the HTTP upstream only
- the config file is **trusted operator input** (like `sshd_config`) — `chmod 600`

## CLI

```
mcpgateway serve [-c config.yaml]     # stdio upstream by default; logs to stderr
mcpgateway validate [-c config.yaml]  # config checks; --network adds reachability
mcpgateway namespace [-c config.yaml] # connect + print the unified tool table
mcpgateway init [-o out.yaml]         # write the starter config
mcpgateway pin [-c config.yaml] [-o pins.json]  # connect + write tool-definition pins
mcpgateway import .mcp.json            # print a servers: block from a Claude-style config
```

## Limitations (honest)

- **No sampling/elicitation proxying.** If a downstream server initiates
  `sampling/createMessage` or `elicitation/create`, the gateway answers
  "method not found". Forwarding server→client requests across two
  independent sessions is a correctness swamp we chose not to wade into for v1.
- **No roots.** The gateway advertises an empty roots list downstream.
- **Prefix-on-collision only.** Non-colliding tools keep bare names, so adding
  a server later *can* rename a previously bare tool (it becomes prefixed).
  Pin names you depend on with `aliases`.
- **Single process.** No clustering or HA in v1; run one gateway per host and
  put it behind your own supervisor. In-flight calls are capped
  (`globalMaxInflight`, default 256) so the gateway degrades loudly, not
  silently.
- **Config is trusted.** A malicious config file owns the machine (it names
  commands to spawn). This is by design — like `sshd_config` — but don't
  generate configs from untrusted input.
- **HTTP URLs are operator-trusted.** Server `url`s are called as configured;
  the gateway does not SSRF-filter them (your servers usually *are*
  localhost). Don't point it at URLs you don't control.
- **No request/response transformation.** The gateway routes, guards, and
  observes; it does not rewrite payloads. No result caching either.
- **Audit is local JSONL.** Rotation is bounded, but shipping to a SIEM is
  your job (filebeat/vector sidecar).
- **Metrics are Prometheus-text only.** No OTel exporter in v1.
- **Origin/Host checks are allow-lists, nothing more.** Before auth, the HTTP
  upstream answers 403 when an `Origin` header is present and not in
  `upstream.http.allowedOrigins` (exact match; default empty, so any browser
  origin is refused), and when the `Host` header is not in
  `upstream.http.allowedHosts` (an entry without a port matches any port). A
  loopback bind defaults `allowedHosts` to `localhost`, `127.0.0.1`, `[::1]`;
  a non-loopback bind defaults to no Host check and `validate` warns. Requests
  with no `Origin` (CLI and SDK clients) pass the Origin check. Rejections are
  counted in `mcpgateway_http_rejected_total{reason}` and logged to stderr.
- **No SSE resumability.** No event store: if a Streamable HTTP connection
  drops, clients reconnect and start a new session. Sessions are capped
  (`maxSessions`, default 128) so abandoned ones can't exhaust memory.
- **Wedged stdio children are SIGTERM'd, not SIGKILL'd,** on gateway shutdown;
  a child that ignores SIGTERM will linger as an orphan.
- **Downstream error messages are scrubbed** of any secret values seen in the
  call's args (same redact-key list as the audit log), then truncated — but a
  server that leaks secrets through *other* channels (e.g. inside a returned
  document) is only caught if you configure `responseRedact` patterns.

## Development

```bash
npm install
npm test        # build + unit and in-process integration tests
npm run lint    # tsc --noEmit (strict)
```

## License

MIT — see [LICENSE](LICENSE).
