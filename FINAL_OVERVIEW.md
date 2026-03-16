# Agent Secret Gateway — Final Design

## Decisions Locked In

- **Binary:** `secretgate` — single binary. `secretgate serve` starts the daemon; all
  other subcommands (`set`, `list`, `agents`, `rotate-key`, etc.) are admin CLI
  operations that talk to the running daemon's admin port.
- **Language:** Go
- **Proxy format:** JSON envelope (not raw HTTP tunnel — raw tunnels require TLS
  interception for HTTPS, which is impractical and undermines the security model)
- **Agent ID auth (v1):** `X-Agent-ID` header, trust-based. HMAC signing deferred to v2;
  only meaningful when the gateway is network-exposed. Loopback deployment doesn't
  need it.
- **v1 backends:** local encrypted store only. External binary + HTTP backends in v2.

---

## Purpose

The Agent Secret Gateway is a long-running HTTP proxy server that allows autonomous
agents to interact with external APIs without ever receiving or observing secret values.

Agents send HTTP requests to the gateway with template expressions referencing secrets.
The gateway resolves those expressions from its configured secret stores, injects the
credentials, validates and sanitizes the request, forwards it to the target API, and
returns the sanitized response — secrets never leave the gateway process.

The key isolation guarantee: the gateway is a separate server process. Agents can talk
*to* it, but they cannot read its memory, its config, or its backing stores. The agent
sees only request templates and sanitized responses.

---

## Core Responsibilities

- Secret storage and retrieval (via pluggable backend system)
- OAuth token management and auto-refresh
- Template evaluation and credential injection
- Destination validation and SSRF protection
- HTTP proxy forwarding
- Response sanitization
- Per-agent secret access control
- Admin API for secret lifecycle management

The gateway is stateless with respect to tool definitions and request logic — those
live entirely on the agent side. The only persistent state is secrets, OAuth tokens,
and agent ACL configuration.

---

## Architecture Overview

```
┌─────────────────────────────────────────────────────┐
│  Agent (any framework, any language)                │
│                                                     │
│  POST http://localhost:8080/proxy                   │
│  Authorization: Bearer {{ github@secrets }}         │
└──────────────────────────┬──────────────────────────┘
                           │  HTTP (local loopback or trusted net)
                           ▼
         ┌─────────────────────────────────────┐
         │         secretgate (daemon)          │
         │                                     │
         │  1. Parse request envelope          │
         │  2. Check agent ACL                 │
         │  3. Resolve templates               │
         │  4. Validate destination URL        │
         │  5. Forward to target API           │
         │  6. Sanitize response               │
         │  7. Return to agent                 │
         │                                     │
         │   SecretRegistry                    │
         │  ┌───────┐ ┌───────┐ ┌─────┐       │
         │  │ Local │ │ HTTP  │ │ Ext │       │
         │  │ Enc.  │ │ Vault │ │ Bin │       │
         │  └───────┘ └───────┘ └─────┘       │
         └─────────────────────────────────────┘
                           │
         ┌─────────────────────────────────────┐
         │    External APIs / Services         │
         │  (GitHub, OpenAI, Azure, etc.)      │
         └─────────────────────────────────────┘

  ┌───────────────────────────────────┐
  │  Operator (human)                 │
  │                                   │
  │  secretgate serve                 │  ← start daemon
  │  secretgate set OPENAI_KEY sk-... │  ← admin CLI
  │  secretgate list                  │
  │  secretgate agents list           │
  └───────────────────────────────────┘
```

`secretgate serve` is the only long-running mode. All other subcommands connect to
the daemon's admin port, perform their operation, and exit.

---

## Template Expression Syntax

Secrets are referenced using double-brace expressions anywhere in a request:

```
{{ expression }}
```

Whitespace inside braces is allowed. Expressions may appear in:
- Headers
- URL path and query parameters
- Request body (JSON, form data, plain text)

### Secret Reference Syntax

```
{{ secret_name@store_name }}
```

`store_name` refers to a named store in config. `secret_name` is the key within
that store.

Examples:
```
Authorization: Bearer {{ github_token@secrets }}
Authorization: Basic {{ service_account@corp_vault }}
```

### Transform Functions

Expressions may optionally wrap a secret reference in a transform function:

```
{{ base64(github_token@secrets) }}
{{ trim(api_key@secrets) }}
```

**Supported functions (v1):**
- `base64(value)` — standard Base64 encoding
- `trim(value)` — strip leading/trailing whitespace
- `upper(value)` / `lower(value)` — case conversion

The parser only allows whitelisted functions and secret references. No dynamic
evaluation, no scripting, no arbitrary code execution. One function per expression
in v1; nesting is a future extension.

### OAuth Store Syntax

OAuth tokens use a dedicated store namespace:

```
Authorization: Bearer {{ azure_graph@oauth }}
```

The gateway retrieves the current access token, checks expiration, refreshes if
needed, and injects the token. The agent never receives the token.

---

## Secret Stores — Pluggable Backend System

The gateway's secret storage is modular. Multiple stores may be configured and
are searched in precedence order (top to bottom in config). The first store
containing the requested key wins on read. Writes default to the first store.

### Store Types

#### Local Encrypted Store (v1, default)

ChaCha20-Poly1305 encrypted JSON blob. No external service required.

The encryption key lives outside the agent workspace. By default, `secretgate`
runs under a dedicated system user (`secretgate`) and the key file is owned by
that user (0600). Agents run as their own user and cannot read the key.

If running as root (e.g. in a container), key is stored at:
`/etc/secretgate/key` (root:root, 0600)

For user-level installs:
`~/.config/secretgate/key` (0600) — outside typical agent workspace directories.

```
~/.config/secretgate/secrets.enc   ← encrypted blob
~/.config/secretgate/key           ← encryption key (0600)
```

File format:
```
sg1:<hex(nonce || ciphertext || tag)>
```

Writes are atomic: decrypt → mutate → encrypt → write temp → rename.
Advisory file lock for concurrent access safety.

Config:
```toml
[[stores]]
name     = "secrets"
backend  = "local"
path     = "~/.config/secretgate/secrets.enc"
key_path = "~/.config/secretgate/key"
```

#### External Binary Store (v2, plugin system)

The gateway spawns an external binary per operation using a JSON stdio protocol.
Any secret manager can be wrapped in a thin provider binary.

Provider binaries are written by the operator or sourced from the community.
They receive a JSON request on stdin and write a JSON response to stdout.

```toml
[[stores]]
name            = "lastpass"
backend         = "external"
provider_binary = "~/.config/secretgate/providers/lastpass-provider"
```

**Provider protocol:**

Request (gateway → binary via stdin):
```json
{"op": "get",    "key": "github_token"}
{"op": "set",    "key": "github_token", "value": "ghp_xxx"}
{"op": "list"}
{"op": "delete", "key": "github_token"}
```

Response (binary → gateway via stdout):
```json
{"ok": true,  "value": "ghp_xxx"}          // get
{"ok": true,  "keys": ["github_token"]}    // list
{"ok": true}                               // set, delete
{"ok": false, "error": "not found"}
```

Exit 0 = operation complete. Non-zero = fatal provider error.

This protocol is compatible with ZeroClaw external backend providers.

**Example providers (not bundled, documented separately):**
- LastPass (`lastpass-provider`)
- 1Password (`op-provider`)
- Bitwarden (`bw-provider`)

#### HTTP Endpoint Store (v2)

For sidecar services: HashiCorp Vault, corporate secret services, Docker-networked
stores.

```toml
[[stores]]
name             = "vault"
backend          = "http"
provider_url     = "http://localhost:8200/v1/kv/data"
provider_headers = { "X-Vault-Token" = "{{env:VAULT_TOKEN}}" }
```

`{{env:VAR}}` in header values: substituted from environment at startup, never
stored in config.

---

## OAuth Store

OAuth credentials are configured as a separate store type. The gateway handles
the full token lifecycle.

```toml
[[oauth]]
name          = "azure_graph"
provider      = "azure"
tenant_id     = "{{env:AZURE_TENANT_ID}}"
client_id     = "{{env:AZURE_CLIENT_ID}}"
client_secret = "{{env:AZURE_CLIENT_SECRET}}"
scopes        = ["https://graph.microsoft.com/.default"]
token_cache   = "~/.config/secretgate/oauth/azure_graph.json"
```

Token storage: encrypted JSON at the configured `token_cache` path, using the
gateway's main encryption key.

**Token lifecycle:**
1. Agent request references `{{ resource@azure_graph }}`
2. Gateway loads cached access token
3. If expired or within 5 min of expiry: refresh using refresh token
4. If refresh fails: return 401 with `{"error": "oauth_refresh_failed"}` — agent
   must not retry automatically without human intervention
5. Inject access token into request

**Supported OAuth providers (v1):**
- Azure AD / Entra ID
- Generic OAuth2 (client credentials flow)

---

## Config

Primary config file: `~/.config/secretgate/config.toml`

Override with `--config PATH` flag or `SECRETGATE_CONFIG` environment variable.

Zero-config: if no config file exists on first run, an empty local store is
created at the default path and a config file is written.

```toml
# ~/.config/secretgate/config.toml

# --- Server ---
[server]
proxy_addr  = "127.0.0.1:8080"    # proxy endpoint (agents connect here)
admin_addr  = "127.0.0.1:8081"    # admin API (secretgate CLI connects here)
admin_token = "{{env:SECRETGATE_ADMIN_TOKEN}}"
log_level   = "warn"              # error | warn | info | debug

# cli_get_enabled controls whether `secretgate get` returns raw values.
# Default: false. Enable only for operator use.
cli_get_enabled = false

# --- Secret Stores ---
# Precedence: top to bottom. First store with key wins on read.
# Writes go to first store by default.

[[stores]]
name     = "secrets"
backend  = "local"
path     = "~/.config/secretgate/secrets.enc"
key_path = "~/.config/secretgate/key"

# v2: external binary and HTTP stores

# [[stores]]
# name            = "lastpass"
# backend         = "external"
# provider_binary = "~/.config/secretgate/providers/lastpass-provider"

# [[stores]]
# name             = "vault"
# backend          = "http"
# provider_url     = "http://localhost:8200/v1/kv/data"
# provider_headers = { "X-Vault-Token" = "{{env:VAULT_TOKEN}}" }

# --- OAuth Stores ---

# [[oauth]]
# name          = "azure_graph"
# provider      = "azure"
# tenant_id     = "{{env:AZURE_TENANT_ID}}"
# client_id     = "{{env:AZURE_CLIENT_ID}}"
# client_secret = "{{env:AZURE_CLIENT_SECRET}}"
# scopes        = ["https://graph.microsoft.com/.default"]
# token_cache   = "~/.config/secretgate/oauth/azure_graph.json"
```

---

## Per-Agent Access Control

Each agent is identified by an agent ID, passed as a header in every proxy request:

```
X-Agent-ID: research-agent
```

The gateway checks the agent ID against its ACL config before resolving any templates.

```toml
# ~/.config/secretgate/agents.toml

[[agents]]
id = "research-agent"
allowed_secrets = [
  "github_token@secrets",
  "openai_key@secrets",
]
allowed_oauth = ["azure_graph"]

[[agents]]
id = "ops-agent"
allowed_secrets = ["*@secrets"]  # all secrets in the 'secrets' store
allowed_oauth = []
```

If an agent references a secret it is not permitted to use, the gateway rejects
the entire request:

```json
{"error": "forbidden", "detail": "agent research-agent is not permitted to use stripe_key@secrets"}
```

Partial injection is not allowed — the request is rejected before any secret is resolved.

**Wildcard rules:**
- `*@store_name` — all secrets in a named store
- `key@*` — a named key from any store (not recommended; prefer explicit store names)
- `*` — all secrets everywhere (ops/admin agents only)

If no `X-Agent-ID` header is present, the request is rejected unless a default
`allow` policy is configured (off by default).

**v1 note:** Agent identity is trust-based — the gateway accepts whatever ID is in
the header. This is appropriate for loopback-only deployments where only the local
user's processes can reach the proxy port. HMAC-signed agent identity is a v2
feature for deployments where the gateway is network-exposed.

---

## Proxy Request Format

Agents send a POST to the gateway's proxy endpoint with the outbound request
described as a JSON envelope in the body.

```
POST http://localhost:8080/proxy
Content-Type: application/json
X-Agent-ID: research-agent

{
  "method": "POST",
  "url": "https://api.github.com/repos/org/repo/issues",
  "headers": {
    "Authorization": "Bearer {{ github_token@secrets }}",
    "Content-Type": "application/json"
  },
  "body": "{\"title\": \"Agent generated issue\"}"
}
```

**Why JSON envelope and not a raw HTTP tunnel:**
A raw HTTP CONNECT tunnel creates an encrypted pipe the proxy cannot inspect —
injecting secrets would require TLS interception (MITM), which means installing
custom CA certs and deliberately breaking end-to-end encryption. The JSON envelope
avoids this entirely: the agent describes what request it wants made, the gateway
builds and executes the real HTTPS call server-side. No TLS inspection required,
and agents never have a direct connection to the destination — a stronger
security property.

**Gateway steps:**
1. Validate `X-Agent-ID` and ACL
2. Resolve all template expressions (secrets never returned to caller)
3. Validate destination URL (SSRF protection)
4. Forward request to target
5. Sanitize response headers
6. Return result

**Success response:**
```json
{
  "status": 201,
  "headers": {
    "Content-Type": "application/json"
  },
  "body": "{\"id\": 42, \"title\": \"Agent generated issue\"}"
}
```

**Error response:**
```json
{
  "error": "ssrf_blocked",
  "detail": "destination resolves to private IP range"
}
```

---

## Destination Validation (SSRF Protection)

Before forwarding any request, the gateway validates the destination URL.

**Always blocked:**
- `localhost`, `127.0.0.1`, `0.0.0.0`
- Private IPv4: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`
- Link-local: `169.254.0.0/16`
- IPv6 loopback: `::1`
- IPv6 private: `fc00::/7`
- `file://` URLs and Unix sockets
- The gateway's own proxy and admin addresses

DNS resolution is performed before validation — the resolved IP is checked, not
just the hostname. A hostname that resolves to a private IP is blocked even if
it looks public.

**Optional destination allowlist** (recommended for production):

```toml
[server]
allowed_destinations = [
  "api.github.com",
  "api.openai.com",
  "graph.microsoft.com",
]
```

If set, any destination not on the list is blocked regardless of IP.
Empty list = no allowlist enforcement (default).

---

## Response Sanitization

Before returning responses to the agent, the gateway strips credential-bearing headers:

```
authorization
cookie
set-cookie
x-api-key
x-auth-token
x-access-token
```

This prevents APIs that echo request headers from leaking credentials back through
the response.

Body sanitization is not performed by default — body content is the agent's domain.
A future option may add pattern-based body scrubbing.

---

## Logging

Gateway logs must never include evaluated secret values.

Template expressions are logged in their original unexpanded form:

```
# Safe:
INFO  proxy  method=POST url=https://api.github.com headers="Authorization: Bearer {{ github_token@secrets }}"

# Never:
INFO  proxy  method=POST url=https://api.github.com headers="Authorization: Bearer ghp_xxxxxxxxxxxx"
```

Secret values must not appear in access logs, error logs, debug traces, or stack traces.

Structured logging via Go `slog` (stdlib, 1.21+).

---

## CLI Reference

Single binary. `secretgate serve` runs the daemon; all other subcommands are
admin operations that talk to the running daemon.

```bash
# Daemon
secretgate serve                      [--config PATH]

# Secret management
secretgate set KEY VALUE              [--store NAME] [--config PATH]
secretgate get KEY                    [--store NAME] [--config PATH]  # disabled by default
secretgate list                       [--store NAME] [--all] [--config PATH]
secretgate delete KEY                 [--store NAME] [--config PATH]

# Store info
secretgate stores                     [--config PATH]

# Agent ACL management
secretgate agents list
secretgate agents show AGENT_ID
secretgate agents add AGENT_ID        [--allow KEY@STORE ...] [--allow-oauth NAME ...]
secretgate agents update AGENT_ID     [--allow KEY@STORE ...] [--allow-oauth NAME ...]
secretgate agents remove AGENT_ID

# Key rotation
secretgate rotate-key                 [--store NAME] [--config PATH]

# Backup / restore
secretgate export                     [--store NAME] [--config PATH]  # .tar.gz to stdout
secretgate import ARCHIVE.tar.gz      [--config PATH]

# Diagnostics
secretgate status                     [--config PATH]
secretgate version
```

`secretgate get` is disabled by default (`cli_get_enabled = false` in config).
Enable only for operator use. This ensures the gateway remains the sole consumer
of raw secret values in normal operation.

---

## Security Model

### Key Isolation

`secretgate` runs as a dedicated system user (`secretgate`). The encryption key
is owned by that user (0600). Agent processes run as a different user and cannot
read the key file.

**Container deployments:** inject `SECRETGATE_ADMIN_TOKEN` and any provider
credentials via environment variables or Docker secrets. Mount the key volume
only into the `secretgate` container — not into agent containers.

**Bare-metal:** create a dedicated `secretgate` user. Run `secretgate serve` as
that user. Agent processes run as a different user.

### What Agents Can Do

- Send proxy requests to `127.0.0.1:8080`
- Reference secrets by name in templates
- Receive sanitized HTTP responses

### What Agents Cannot Do

- Retrieve raw secret values
- Access the admin API (separate port, token-protected)
- Read the key file or config
- Make requests to internal/private network addresses
- Access the gateway through the proxy (self-access blocked)

### Security Guarantees

1. Secrets exist in plaintext only inside the gateway process during template expansion
2. Secrets never appear in logs, responses, or error messages
3. OAuth tokens are handled entirely inside the gateway — agents never see access tokens
4. SSRF is blocked at the IP level after DNS resolution
5. Response credential headers are stripped before delivery to agents
6. Per-agent ACLs constrain which secrets each agent identity may reference

---

## Implementation Plan (Go)

**Dependencies (minimal):**
- `golang.org/x/crypto/chacha20poly1305`
- `github.com/BurntSushi/toml`
- `github.com/spf13/cobra`
- stdlib only for everything else (`net/http`, `encoding/json`, `net`, `slog`, etc.)

### Phase 1 — Core + Local Store

- Config loading + zero-config fallback
- `SecretStore` interface + `SecretRegistry` (ordered, cascading reads)
- `LocalStore`: ChaCha20 blob, atomic write, flock, key generation
- Admin API skeleton (local socket or loopback, token auth)
- `secretgate set/get/list/delete` wired to admin API

### Phase 2 — Template Engine + Proxy

- Template parser: `{{ expr }}` extraction, secret reference parsing, function dispatch
- Transform functions: `base64`, `trim`, `upper`, `lower`
- JSON envelope proxy endpoint: receive, resolve templates, forward, sanitize, return
- SSRF validation with DNS resolution
- Response header sanitization

### Phase 3 — Per-Agent ACL

- `agents.toml` loading
- `X-Agent-ID` extraction and validation
- ACL check before template resolution
- Wildcard rules
- `secretgate agents` subcommands wired to admin API

### Phase 4 — External Backends (Plugin System, v2)

- `ExternalBinaryStore`: stdio JSON protocol, binary spawn per operation
- `ExternalHTTPStore`: HTTP REST protocol, `{{env:VAR}}` header substitution
- Provider binary spec documented for third-party implementors

### Phase 5 — OAuth Support

- OAuth2 token store: encrypted cache, expiry check, refresh
- Azure AD / Entra ID provider
- Generic OAuth2 client credentials provider
- `{{ resource@oauth_store }}` resolution in template engine

### Phase 6 — Export / Import + Key Rotation

- `secretgate export`: tar.gz of key + enc file to stdout
- `secretgate import`: expand archive, interactive overwrite prompt
- `secretgate rotate-key`: new key generation, atomic re-encrypt

### Phase 7 — Hardening + Release

- Structured logging via `slog` — secret scrubbing verified by test
- `install.sh`: dedicated system user creation, key ownership setup, systemd unit
- GitHub Actions: cross-compile linux/amd64 + linux/arm64
- README: agent integration examples (Python, Go, bash, ZeroClaw tool definition)
- Security notes: threat model, key isolation strategies, container deployment guide

---

## Open Questions

1. **Export archive security** — the `.tar.gz` includes the raw key, so it must be
   treated as sensitive. Not safe for cloud storage as-is. A v1.1 option: encrypt
   the archive with a passphrase. Out of scope for v1.

2. **Provider binary distribution (v2)** — LastPass, 1Password, Bitwarden providers
   are documented but not bundled. Options: separate repos, a `secretgate-providers`
   monorepo, or community-contributed. Decide before Phase 4.

3. **HMAC agent identity (v2)** — `X-Agent-ID` is trust-based in v1, appropriate for
   loopback deployments. When the gateway is network-exposed (LAN, shared server,
   container network), HMAC-signed requests add meaningful protection against agent
   ID spoofing. Implementation adds ~200–300 lines and requires per-agent key setup.
   Revisit when use cases demand it.
