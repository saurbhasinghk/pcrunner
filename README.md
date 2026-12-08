# PCRunner — formal MCP executor for Gemini web

Runs on your own Windows PC. Gemini web (your web quota pool) calls tools on
this server over Streamable HTTP; you approve every destructive call with the
confirmation card in Gemini. This replaces the prototype's secret-path +
temporary-tunnel setup with OAuth 2.1 and host allowlisting.

## Why a tunnel at all? Why can't Gemini connect to my PC directly?

Gemini's MCP client runs on Google's servers, not in your browser. Google's
servers must reach your executor over **public HTTPS**. A home/office PC has
no public inbound address: it sits behind NAT and a firewall, and its
Tailscale address (100.x) is only reachable inside your tailnet — Google is
not on your tailnet. So something must bridge public HTTPS to your PC:

- **Tailscale Funnel** (recommended): Tailscale's relay terminates public
  HTTPS at `https://<machine>.<tailnet>.ts.net` and forwards to the local
  port over your encrypted tailnet connection. No port forwarding, no
  dynamic-DNS, no opening the router. The relay sees TLS-terminated traffic
  (Tailscale terminates TLS at its edge), but OAuth still gates every MCP
  call, and the workspace jail + confirmation cards limit damage.
- Alternatives: Cloudflare Tunnel (similar relay model), or a VPS reverse
  proxy. Funnel is the least moving parts for a Tailscale user.

"Direct" connection would require a public IP + router port-forward + your
own TLS certificate + DDNS — strictly worse on every axis.

## Architecture

```
Gemini web (Google servers)
  │  HTTPS, OAuth bearer token
  ▼
Tailscale Funnel  https://<machine>.<tailnet>.ts.net
  │  tailnet (WireGuard)
  ▼
PCRunner on your PC  http://127.0.0.1:8124/mcp
  ├─ BearerMiddleware      → 401 + resource_metadata when unauthenticated
  ├─ FastMCP (stateless Streamable HTTP, JSON responses)
  │    DNS-rebinding protection ON (MCP_ALLOWED_HOSTS)
  ├─ OAuth AS (oauth.py)   → metadata, DCR, /authorize (password+PKCE), /token
  └─ Tools jailed to MCP_WORKSPACE, audit-logged to logs/audit.log
```

Tools (annotations drive Gemini's confirmation cards):

| tool | hint | behavior |
|---|---|---|
| `list_files(subdir)` | Read-only | recursive listing, capped |
| `read_file(path)` | Read-only | UTF-8 read, 100k char cap |
| `write_file(path, content)` | Destructive | backs up to `.backups/` first |
| `edit_file(path, old_text, new_text)` | Destructive | exact first-match replace, backup first |
| `run_python(code, timeout_seconds≤60)` | Destructive | isolated subprocess (`-I`), proxy env stripped, POSIX rlimits |
| `run_command(command, timeout_seconds≤120)` | Destructive | shell in workspace cwd, proxy env stripped, tiny catastrophic-pattern filter |

Every tool call is appended to `logs/audit.log` (timestamp, tool, ok flag,
argument summary). All paths are resolved and confined to the workspace;
`..` escapes are rejected.

## OAuth behavior (what you will see)

MCP authorization profile (spec 2025-11-25), single-user:

1. Gemini fetches `/.well-known/oauth-protected-resource`, learns the
   authorization server, then dynamically registers itself at `/register`
   (RFC 7591) — **no client ID/secret to paste**; leave Gemini's
   "Additional settings" OAuth fields empty.
2. Gemini opens `/authorize` in your browser: a minimal password page.
   Enter `MCP_LOGIN_PASSWORD` once → redirected back with an authorization
   code (PKCE S256 enforced).
3. Gemini exchanges the code at `/token`: access token 1 h, refresh token
   30 d with rotation (reuse of an old refresh token revokes the family).
4. MCP calls carry `Authorization: Bearer …`. Missing/invalid token →
   `401` with `WWW-Authenticate: Bearer resource_metadata="…"`.

Clients, and token/secret **hashes** (never plaintext), persist in
`state.json`, so restarts don't force a re-login.

**Revoke everything:** change `MCP_LOGIN_PASSWORD`, delete `state.json`,
restart. All tokens die immediately; Gemini must re-register and you log in
again. To disconnect only Gemini: remove the app in Gemini's Connected Apps
settings.

## Configuration

Copy `.env.example` to `.env`. Key variables:

| var | default | notes |
|---|---|---|
| `MCP_LOGIN_PASSWORD` | — (required) | single-user login password; or `MCP_LOGIN_PASSWORD_FILE` |
| `MCP_HOST` / `MCP_PORT` | `127.0.0.1` / `8124` | keep loopback; Funnel forwards to it |
| `MCP_PATH` | `/mcp` | OAuth protects it; no secret path needed |
| `MCP_WORKSPACE` | `./workspace` | jail root — point at the project dir Gemini may touch |
| `MCP_ALLOWED_HOSTS` | localhost variants | **add your Funnel hostname** for deployment |
| `MCP_ALLOWED_ORIGINS` | localhost variants | browser-origin allowlist |
| `MCP_PUBLIC_BASE_URL` | auto | set if metadata URLs come out wrong behind the relay |
| `MCP_ACCESS_TOKEN_TTL` | `3600` | seconds |
| `MCP_REFRESH_TOKEN_TTL` | `2592000` | seconds (30 d) |
| `MCP_STATE_FILE`, `MCP_LOG_DIR` | `./state.json`, `./logs` | |

## Local run + tests

```powershell
cd formal
.\start.ps1          # creates .venv, installs deps, starts server
```

```bash
python test_formal.py   # 27 checks: metadata, 401, DCR, PKCE login, token,
                        # refresh rotation, initialize, tools/list annotations,
                        # all six tools, path-escape + catastrophic blocks, audit log
```

## Windows deployment

1. Copy `formal\` to the PC (e.g. `C:\PCRunner\`).
2. `copy .env.example .env`, set a long random `MCP_LOGIN_PASSWORD`, set
   `MCP_WORKSPACE` to the directory Gemini may work in.
3. `.\start.ps1` once to build the venv and smoke-test
   `http://127.0.0.1:8124/health`.
4. Autostart: Task Scheduler → Create Task → trigger "At log on" (or
   "At startup" running as your user), action:
   `C:\PCRunner\.venv\Scripts\python.exe C:\PCRunner\server.py`,
   start-in `C:\PCRunner`. Enable "Restart on failure". (A real Windows
   service via NSSM also works; a logon task is simpler and keeps the
   workspace under your user profile permissions.)

## Expose via Tailscale Funnel

Prereqs: Tailscale installed and logged in on the PC; Funnel enabled for the
tailnet (admin console → Settings → Funnel / ACL `nodeAttrs` funnel grant).

```powershell
tailscale funnel 8124
```

That publishes `https://<machine>.<tailnet>.ts.net` → `127.0.0.1:8124`
(foreground). For a persistent background config:

```powershell
tailscale serve --bg http://127.0.0.1:8124
tailscale funnel --bg 443 on
tailscale funnel status
```

Then set in `.env` and restart PCRunner:

```
MCP_ALLOWED_HOSTS=127.0.0.1:*,localhost:*,[::1]:*,<machine>.<tailnet>.ts.net
MCP_PUBLIC_BASE_URL=https://<machine>.<tailnet>.ts.net
```

Verify from outside: `curl https://<machine>.<tailnet>.ts.net/health`
→ `{"ok": true, "service": "PCRunner"}`.

**Gemini connect URL:** `https://<machine>.<tailnet>.ts.net/mcp`

## Connect in Gemini Developer Mode

1. Account language must be English for the Developer Mode entry to appear
   (verified 2026-12-06: English on top unlocked it even from a Japan IP;
   US-region account + English UI is the working combo).
2. Open `gemini.google.com/devmode` → Choose an app → **+ Create new** →
   paste the connect URL → Next. Leave OAuth Client ID/secret **empty**
   (dynamic registration handles it).
3. Accept the risk checkbox → Connect → name it (e.g. `PCRunner`) →
   confirm the six tools and badges (Read-only ×2, Destructive ×4).
4. First tool use opens the PCRunner password page — enter
   `MCP_LOGIN_PASSWORD`. After that, destructive calls show Gemini's
   confirmation card; approve per call (avoid "Always allow" for
   `run_command`).
5. After connecting, you can switch the account language back to Chinese.
   **Verify** the `@PCRunner` mention and tool calls still work in the
   Chinese UI; if the custom app disappears from the picker, switch back
   to English for MCP sessions.

## Security notes

- The password page is the only human gate besides Gemini's confirmation
  cards. Use a long random password; 10 failed logins from one IP lock it
  for 5 minutes.
- `run_command` is a real shell in the workspace cwd. The catastrophic
  filter is a speed bump, not a sandbox: the confirmation card is the
  control. Read every command before approving.
- The workspace jail confines *file tools*; `run_python`/`run_command`
  run as your Windows user and can reach anything that user can (the
  jail is cwd + env hygiene, not an OS sandbox). Point `MCP_WORKSPACE`
  at a directory you're comfortable letting an LLM operate in, and keep
  backups (`.backups/` covers file edits, not shell deletions).
- Funnel relays terminate TLS: traffic is visible to Tailscale's edge in
  plaintext after termination. OAuth tokens and tool payloads transit
  there. Acceptable for personal use; for stricter needs, run the server
  behind your own TLS endpoint instead.
- Audit everything: `logs/audit.log`. Rotate/revoke by changing the
  password and deleting `state.json`.

## Decentralize AI Hackathon — Round 2 plan

PCRunner turns a personal PC into a **verifiable compute node for AI
agents**: cloud LLMs do the reasoning, your own hardware executes tools
and code, every call is OAuth-gated, human-confirmed where destructive,
and written to an audit log — so results are reproducible and checkable
instead of trust-me black boxes.

Round 2 extends the node into the decentralized stack:

- **Nosana overflow routing** — when the local node is busy or offline,
  inference/tool workloads route to the Nosana decentralized GPU
  network; cost, latency and outputs are written back into the same
  audit log.
- **Arweave audit anchoring** — model-weight manifests and execution
  audit logs are stored on Arweave for permanent, tamper-evident
  provenance.
- **Public build log** — architecture, measurements and failure cases
  documented on HackerNoon as the work progresses.

Built by Xudong Niu (independent developer, Ningbo, China).
