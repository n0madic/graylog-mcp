# Graylog MCP Server

An [MCP](https://modelcontextprotocol.io/) (Model Context Protocol) server that gives LLMs the ability to search and analyze logs from [Graylog](https://graylog.org/). Works with Claude Desktop, Claude Code, Cursor, and any MCP-compatible client.

Single binary, zero runtime dependencies. Written in Go.

## Features

- **Search logs** with Lucene query syntax, time ranges, pagination, and sorting
- **Aggregate logs** with statistical functions (count, avg, min, max, percentile, etc.) and grouping
- **Stream filtering** to scope searches to specific Graylog streams
- **Log deduplication** to collapse repeated messages and show counts
- **Log template extraction** to discover common patterns using ULP pattern mining
- **Context retrieval** to see messages surrounding a specific log entry
- **Field discovery** to explore available log fields
- **Stream listing** to browse available Graylog streams
- **Automatic response fitting** to keep results within LLM context limits
- **CLI mode** to run any tool once from a terminal or script, without an MCP client

## Installation

### go install

Requires Go 1.23+.

```bash
go install github.com/n0madic/graylog-mcp@latest
```

The binary will be placed in `$GOPATH/bin` (or `$HOME/go/bin` by default).

### Build from source

```bash
git clone https://github.com/n0madic/graylog-mcp.git
cd graylog-mcp
go build -o graylog-mcp .
```

### Docker

Container images are published to GHCR as `ghcr.io/n0madic/graylog-mcp`.

```bash
docker pull ghcr.io/n0madic/graylog-mcp:latest
docker run --rm -p 8090:8090 ghcr.io/n0madic/graylog-mcp:latest
```

The container defaults to `GRAYLOG_MCP_TRANSPORT=http` and listens on `0.0.0.0:8090`.
Override `GRAYLOG_MCP_TRANSPORT=stdio` if you need stdio mode inside the container.
Pass a tool name to run it once instead (see [CLI mode](#cli-mode)).

## Configuration

The server is configured via environment variables or CLI flags. CLI flags take precedence over environment variables. `graylog-mcp --help` lists the flags with their environment variables.

| Environment variable | CLI flag | Required | Default | Description |
|---|---|---|---|---|
| `GRAYLOG_URL` | `--url` | stdio, CLI: yes; http: no | - | Graylog base URL (http mode: if set, the URL is pinned and `X-Graylog-URL` is rejected; if unset, every request must send `X-Graylog-URL`) |
| `GRAYLOG_USERNAME` | `--username` | If no token | - | Username for Basic Auth |
| `GRAYLOG_PASSWORD` | `--password` | If no token | - | Password for Basic Auth |
| `GRAYLOG_TOKEN` | `--token` | If no credentials | - | API access token |
| `GRAYLOG_TLS_SKIP_VERIFY` | `--tls-skip-verify` | No | `false` | Skip TLS certificate verification |
| `GRAYLOG_TIMEOUT` | `--timeout` | No | `30s` | HTTP request timeout (must be positive in http transport: it also sizes the server's write timeout) |
| `GRAYLOG_MCP_TRANSPORT` | `--transport` | No | `stdio` | Transport: `stdio` or `http` (ignored in CLI mode) |
| `GRAYLOG_MCP_HTTP_BIND` | `--bind` | No | `0.0.0.0:8090` | HTTP listen address (http transport only; ignored in CLI mode) |
| `GRAYLOG_MCP_ACCESS_TEAM_DOMAIN` | `--access-team-domain` | No | - | Cloudflare Access team domain, `https://<team>.cloudflareaccess.com` (http transport only; see [Behind Cloudflare Access](#behind-cloudflare-access)) |
| `GRAYLOG_MCP_ACCESS_AUD` | `--access-aud` | With the team domain | - | Application Audience (AUD) tag of the Access application in front of the server |
| `GRAYLOG_MCP_AUTH_TOKENS` | `--auth-tokens` | No | - | Comma-separated shared tokens, at least 16 characters each; every MCP request must send one in `X-Auth-Token` (http transport only; see [Shared token gate](#shared-token-gate)) |
| `GRAYLOG_MCP_OAUTH_KEY` | `--oauth-key` | No | - | Base64 of 32 random bytes (`openssl rand -base64 32`); turns on the [built-in OAuth sign-in](#built-in-oauth-sign-in) (http transport only) |
| `GRAYLOG_MCP_PUBLIC_URL` | `--public-url` | With the OAuth key | - | Origin clients reach the server at, e.g. `https://graylog-mcp.example.com` (`http` only for localhost) |
| `GRAYLOG_MCP_OAUTH_REDIRECT_HOSTS` | `--oauth-redirect-hosts` | No | `claude.ai,claude.com` | https hosts OAuth clients may redirect to; `http` redirects to `localhost`, `127.0.0.1` and `[::1]` are always allowed |
| `GRAYLOG_MCP_OAUTH_ACCESS_TTL` | `--oauth-access-ttl` | No | `1h` | Lifetime of an OAuth access token |
| `GRAYLOG_MCP_OAUTH_REFRESH_TTL` | `--oauth-refresh-ttl` | No | `720h` | Lifetime of an OAuth sign-in, counted from it; refreshing does not extend it. Behind Cloudflare Access too: the Access session does not shorten it |
| `GRAYLOG_MCP_ALLOWED_HOSTS` | `--allowed-hosts` | No | - | Comma-separated `Host` header values (`host` or `host:port`) the MCP endpoint accepts besides loopback ones; when set, any other `Host` gets 403 (http transport only; see [http](#http-streamable-http)) |

As with `GRAYLOG_PASSWORD` and `GRAYLOG_TOKEN`, pass `GRAYLOG_MCP_AUTH_TOKENS` and `GRAYLOG_MCP_OAUTH_KEY` as environment variables: their flags show in process listings.

### Authentication

Two authentication methods are supported (at least one is required):

1. **Username & password** - standard Graylog credentials via Basic Auth
2. **API access token** - a Graylog access token (uses Basic Auth with `your_token:token` convention)

If both are provided, the token takes precedence.

## Transport modes

### stdio (default)

The binary is spawned as a subprocess by the MCP client. Credentials are configured via environment variables at startup. This is the mode used by Claude Desktop, Claude Code, and Cursor.

### http (Streamable HTTP)

The server listens for HTTP connections on `/mcp` using the [MCP Streamable HTTP transport](https://modelcontextprotocol.io/specification/2025-03-26/basic/transports#streamable-http), without sessions, so any replica answers any request. It serves clients of the 2025 protocol versions and of 2026-07-28 from the same endpoint; a reverse proxy must pass the `Mcp-*` request headers through. Designed for containerized deployments and tools like n8n that connect to MCP servers over the network.

The MCP endpoint answers 403 to a request that arrives on a loopback connection with a `Host` that is not a loopback name (protection against DNS rebinding). A proxy in another pod or on another host is not affected. A proxy that reaches the server over loopback, such as a sidecar in the same pod or `cloudflared` on the same host forwarding to `localhost`, is, when it keeps the public `Host` header: list that host in `GRAYLOG_MCP_ALLOWED_HOSTS`, or let the proxy send `Host: localhost`. With `GRAYLOG_MCP_ALLOWED_HOSTS` set, every request with any other non-loopback `Host` gets 403, whatever connection it arrives on.

In http mode the server holds no Graylog credentials: each request carries its own in the `Authorization` header (`Bearer <graylog_api_token>` or `Basic base64(username:password)`), and Graylog enforces that user's permissions. The MCP server only ever returns tool results to the LLM — credentials are never exposed.

The Graylog target is chosen in one of two modes:

| Mode | Server config | `X-Graylog-URL` header | Private/internal Graylog addresses |
|---|---|---|---|
| **Pinned** (recommended for shared deployments) | `GRAYLOG_URL` set | Rejected with HTTP 400 | Allowed — the URL is trusted operator config |
| **Multi-target** | `GRAYLOG_URL` unset | Required on every request | Blocked (SSRF protection: loopback, RFC 1918, link-local, CGNAT, NAT64 and 6to4 to such addresses, Teredo, etc. are refused, including via DNS rebinding) |

In multi-target mode the server connects to the `X-Graylog-URL` target itself and ignores `HTTP_PROXY`/`HTTPS_PROXY`: a proxy would connect to the target in its place, past the address check.

### Shared deployment for a team

Run one instance pinned to your Graylog behind a TLS-terminating reverse proxy. The server itself speaks plain HTTP, so never expose it directly — tokens would travel in cleartext.

```yaml
services:
  graylog-mcp:
    image: ghcr.io/n0madic/graylog-mcp:latest
    environment:
      GRAYLOG_URL: https://graylog.internal:9000
    expose:
      - "8090"   # reachable only by the proxy
  caddy:
    image: caddy:2
    ports:
      - "443:443"
    command: caddy reverse-proxy --from graylog-mcp.example.com --to graylog-mcp:8090
```

Each user creates a personal access token in Graylog (*Profile → Edit Tokens*) and adds the server to their client:

```bash
claude mcp add --transport http graylog https://graylog-mcp.example.com/mcp \
  --header "Authorization: Bearer <your_graylog_token>"
```

Recommendations:

- Restrict network access to the service (VPN or IP allowlist), or require a [shared token](#shared-token-gate). It forwards authentication attempts to Graylog and has no rate limiting of its own — add it at the proxy if the service is widely reachable.
- Make sure the proxy does not log the `Authorization` header.
- Use per-user tokens with minimal Graylog permissions rather than a shared admin account.

### Behind Cloudflare Access

The server can sit behind a [Cloudflare Access](https://developers.cloudflare.com/cloudflare-one/access-controls/) application, for example to be added to a Cloudflare MCP server portal. Users then sign in through your identity provider instead of handling Graylog tokens.

When both `GRAYLOG_MCP_ACCESS_TEAM_DOMAIN` and `GRAYLOG_MCP_ACCESS_AUD` are set (http transport only):

- Every request must carry a valid Access application token in the `Cf-Access-Jwt-Assertion` header. The server checks its RS256 signature against `<team domain>/cdn-cgi/access/certs` (refetched when Access rotates its key), the issuer, the audience, `exp` and `nbf`. Anything else gets HTTP 401; the `Authorization` header is ignored, so a Graylog token alone does not bypass Access. When the server cannot fetch the signing keys, the request gets HTTP 503 instead: the token was never checked, and MCP clients answer 401 by signing in again, which would hide the failure behind a sign-in loop.
- The server calls a pinned `GRAYLOG_URL` (required; `X-Graylog-URL` is rejected) with one of two credentials:
  - **The caller's own Graylog access token**, sent in the `X-Graylog-Token` header (the raw token, no `Bearer`). Graylog then applies that user's permissions; when Graylog rejects the token (HTTP 401: expired or revoked), the tool error says so. Use it when connecting to the server directly; a Cloudflare MCP server portal authenticates to the server the same way for every user and does not send it.
  - **The server's service account** (`GRAYLOG_TOKEN` or `GRAYLOG_USERNAME`/`GRAYLOG_PASSWORD`) for requests without `X-Graylog-Token`. It is optional: without it every request must carry `X-Graylog-Token`, or it gets HTTP 403 (not 401: the Access sign-in succeeded, and MCP clients answer 401 by signing in again). Give that account read-only permissions on the streams the users may see.
  - A blank `X-Graylog-Token` (for example from an unset variable in `--header`) gets HTTP 400; it never falls back to the service account.
- The server writes one line per tool call to stderr: the caller as Access reported it (the user's email, or `service-token:<client ID>` for an Access service token), which Graylog credentials served the call (`user-token` or `service-account`), the tool and its arguments (cut at 4 KiB). With `user-token` the Graylog token is whatever the caller sent; Access proves the identity, not that the token belongs to it.

```
tool call: identity="jane@example.com" graylog="service-account" tool="search_logs" arguments={"query":"level:ERROR","range":3600}
```

A direct connection with your own Graylog token, for example from Claude Code:

```bash
claude mcp add --transport http graylog https://<hostname>/mcp --header "X-Graylog-Token: <your_graylog_token>"
```

Setup:

1. Deploy the server pinned to your Graylog, with a service account token if requests without `X-Graylog-Token` should be served, on a hostname proxied by Cloudflare.
2. In Cloudflare One, create an Access application for that hostname (type *MCP server*, or *self-hosted*) with the Access policies of the users who may query Graylog, and turn on *Managed OAuth* in its advanced settings so that MCP clients can sign in.
3. Copy the application's *Application Audience (AUD) Tag* and set `GRAYLOG_MCP_ACCESS_AUD` to it, and `GRAYLOG_MCP_ACCESS_TEAM_DOMAIN` to `https://<your-team>.cloudflareaccess.com`.
4. Let the server reach `<your-team>.cloudflareaccess.com` on port 443 for the signing keys.
5. Add the server to an MCP server portal, or connect a client to `https://<hostname>/mcp` directly.

To give every user their own Graylog permissions through Access without per-user headers, combine Access with the [built-in OAuth sign-in](#with-cloudflare-access) instead of Managed OAuth.

### Shared token gate

When `GRAYLOG_MCP_AUTH_TOKENS` is set (http transport only), every MCP request must carry one of its comma-separated values in the `X-Auth-Token` header before anything else is checked. A request without it, or with another value, gets HTTP 403 (not 401: MCP clients answer 401 by signing in again, which cannot help). Knowing a Graylog token is then not enough to use the server. Several values let you rotate the token: add the new one, move the clients, remove the old one.

The gate works with every mode above and with OAuth. With OAuth it guards `/mcp` only: the sign-in page, registration, token and metadata endpoints are called by browsers and by Claude's servers, which do not send it.

```bash
claude mcp add --transport http graylog https://graylog-mcp.example.com/mcp \
  --header "X-Auth-Token: <shared token>" --header "Authorization: Bearer <your_graylog_token>"
```

The token is a shared secret, not a user identity: anyone who has it passes the gate, and Graylog still decides what each user may see.

### Built-in OAuth sign-in

Claude connectors (claude.ai, Claude Desktop, mobile) cannot send a per-user header: the request headers of an organization's connector are the same for everyone. With the built-in OAuth server each user connects with their own Graylog token instead: the client opens a sign-in page of this server, the user pastes a Graylog access token, and the client gets OAuth tokens that carry that Graylog token encrypted. The server stores nothing; any replica serves any request.

When `GRAYLOG_MCP_OAUTH_KEY` is set (http transport only; requires `GRAYLOG_URL` and `GRAYLOG_MCP_PUBLIC_URL`):

- The server is also an OAuth 2.1 authorization server for the resource `<PUBLIC_URL>/mcp`:
  - `/.well-known/oauth-protected-resource/mcp` and `/.well-known/oauth-protected-resource`: protected resource metadata (RFC 9728).
  - `/.well-known/oauth-authorization-server`: server metadata (RFC 8414).
  - `/oauth/register`: dynamic client registration (RFC 7591). Every client is public (no secret). Redirect URIs, at most 512 characters, must be `https` on `GRAYLOG_MCP_OAUTH_REDIRECT_HOSTS` or `http` on `localhost`, `127.0.0.1` or `[::1]` (any port, as Claude Code and Codex use). The authorization request, the sign-in, the token endpoint and `/mcp` check them against the current settings too: removing a host from `GRAYLOG_MCP_OAUTH_REDIRECT_HOSTS` stops clients registered with it at once, sign-ins already made included (their refresh gets `invalid_grant` and their access tokens HTTP 401). Tokens issued before the server kept the redirect URI with each sign-in are refused the same way: after that upgrade every user connects again once. Registration and the token endpoint answer browser-based clients from any origin (CORS).
  - `/oauth/authorize`: the sign-in page. PKCE with `S256` is required, and the return to the client carries `iss` (RFC 9207). After the form the browser goes back to the client through a page that loads the redirect URI (the `Refresh` header, and a link), not through a redirect: browsers apply the sign-in page's Content Security Policy `form-action` to every redirect that follows the form, the client's own included.
  - `/oauth/token`: authorization code and refresh token grants.
- The sign-in page accepts only a Graylog access token, never a password; the server checks it with Graylog (`GET /api/system/sessions`), which names the user the token belongs to.
- On `/mcp` (after the [shared token](#shared-token-gate), when set):
  - `Authorization: Bearer <access token>` calls Graylog with the Graylog token it carries, so Graylog applies that user's permissions. An invalid or expired access token gets HTTP 401 with `error="invalid_token"`.
  - Without `Authorization`, the caller's own Graylog token in `X-Graylog-Token` (the raw token) serves scripts and clients without OAuth.
  - Without either, HTTP 401 with `WWW-Authenticate: Bearer resource_metadata="<PUBLIC_URL>/.well-known/oauth-protected-resource/mcp"`, which starts the client's sign-in.
  - Other paths get 404.
- Server credentials (`GRAYLOG_TOKEN`, `GRAYLOG_USERNAME`/`GRAYLOG_PASSWORD`) are ignored with a warning: a service account would answer the requests that must start the sign-in.
- Access tokens last `GRAYLOG_MCP_OAUTH_ACCESS_TTL`. Each refresh issues a new refresh token (the old one stays valid, see below), and a sign-in ends `GRAYLOG_MCP_OAUTH_REFRESH_TTL` after it happened, however often it is refreshed, also behind Cloudflare Access (see [With Cloudflare Access](#with-cloudflare-access)). Each refresh checks the Graylog token again: when Graylog rejects it, the client is asked to connect again; when Graylog is unreachable, the refresh gets HTTP 503 and the sign-in stays.
- When Graylog rejects the token during a tool call (it was revoked), the tool error says to connect again. Tool errors cannot start a sign-in, so the client asks for it at its next refresh, within `GRAYLOG_MCP_OAUTH_ACCESS_TTL`.
- The server writes a line per sign-in, with where the request came from, and per tool call to stderr. The identity is the Graylog user; the client name, which whoever registered the client chose, has a field of its own:

```
oauth: sign-in graylog_user="jdoe" client="Claude" identity="" from 10.0.12.7:51234 (X-Forwarded-For "203.0.113.7")
tool call: identity="jdoe" client="Claude" graylog="oauth" tool="search_logs" arguments={"query":"level:ERROR","range":3600}
```

Modes at a glance (http transport):

| `AUTH_TOKENS` | `OAUTH_KEY` | Access | `/mcp` |
|---|---|---|---|
| - | - | - | Per-request `Authorization` with Graylog credentials (default) |
| - | - | set | Access token, then `X-Graylog-Token` or the service account |
| set | any | any | `X-Auth-Token` first, then as in the other columns |
| - | set | - | OAuth access token or `X-Graylog-Token`; anyone with a Graylog token can sign in |
| set | set | - | Shared token, then OAuth: closed to callers without the shared token |
| - | set | set | Access token (service token for Claude), then OAuth; the sign-in page behind Access SSO |

Connecting clients, with the shared token if the server requires one:

- **Claude** (organization connector): an Owner adds a custom connector with the URL `https://<hostname>/mcp`, leaves the OAuth client ID empty (the client registers itself), and adds the request header `X-Auth-Token`. Each user then clicks *Connect* and pastes their Graylog token.
- **Claude Code**: `claude mcp add --transport http graylog https://<hostname>/mcp --header "X-Auth-Token: <shared token>"`, then `/mcp`, select the server and *Authenticate*.
- **Codex**: add the server to `~/.codex/config.toml` and sign in with `codex mcp login graylog`:

```toml
[mcp_servers.graylog]
url = "https://graylog-mcp.example.com/mcp"
env_http_headers = { "X-Auth-Token" = "GRAYLOG_MCP_AUTH_TOKEN" } # the shared token, from this environment variable
```

Setup:

1. Generate the key with `openssl rand -base64 32` (and a shared token the same way), and give them to the server as `GRAYLOG_MCP_OAUTH_KEY` and `GRAYLOG_MCP_AUTH_TOKENS` from a secret store. All replicas need the same key; give every installation (production, staging) a key of its own. Tokens are also bound to `GRAYLOG_MCP_PUBLIC_URL`, so another installation does not accept them even with the same key, but changing the public URL ends every sign-in like changing the key.
2. Set `GRAYLOG_URL` and `GRAYLOG_MCP_PUBLIC_URL` (the `https` origin clients use), and let the proxy route `/mcp`, `/oauth/` and `/.well-known/` to the server.
3. If clients other than Claude, Claude Code and Codex redirect to other `https` hosts, list them in `GRAYLOG_MCP_OAUTH_REDIRECT_HOSTS`.

What the stateless design means:

- An authorization code lives 60 seconds and could be exchanged twice in that time, but only with the client's PKCE verifier.
- A refresh token stays valid until the sign-in ends, even after it was used: the server cannot remember used tokens.
- To cut off one user, revoke their Graylog token: tool calls fail at once and the next refresh ends the sign-in. To cut off everyone, change `GRAYLOG_MCP_OAUTH_KEY`: every sign-in ends, and the client IDs from registration stop working too, so clients may need the connection removed and added again.
- Without Cloudflare Access the sign-in page is public. It only accepts Graylog tokens, which cannot be guessed, so it does not expose Graylog passwords to guessing, but rate-limit it at the proxy. The Graylog token passes through your TLS proxy and the server, which neither stores nor logs it.

#### With Cloudflare Access

Set the Access variables too to put the server behind Cloudflare Access and still give each user their own Graylog permissions:

- `/mcp` requires a valid Access token, then the OAuth access token. Claude passes Access with an Access service token: a *Service Auth* policy for that token, and the token in a request header of the connector (Access can read a service token from one header, `read_service_tokens_from_header`, configured through the API).
- `/oauth/authorize` requires a valid Access token too: users reach the sign-in page through your identity provider (an *Allow* policy). Access is checked when the user signs in, not for the life of the sign-in: the sign-in lasts `GRAYLOG_MCP_OAUTH_REFRESH_TTL` (30 days by default) whatever the session duration of the Access application, so users do not connect again each time their Access session ends. Someone removed from the *Allow* policy keeps a sign-in made before until then; to cut them off at once, revoke their Graylog token (tool calls fail at once, and the next refresh ends the sign-in), or shorten `GRAYLOG_MCP_OAUTH_REFRESH_TTL` for everyone. The Access identity is kept with the sign-in and written to the audit log as `identity="<email> as <graylog user>"`, which tells apart people who share a Graylog account. The Access identity of each `/mcp` request, usually the service token, gets a field of its own, `access=`:

  ```
  tool call: identity="jane@example.com as jdoe" client="Claude" access="service-token:<client ID>" graylog="oauth" tool="search_logs" arguments={"query":"level:ERROR"}
  ```
- `/.well-known/*`, `/oauth/register` and `/oauth/token` need no Access token: Claude calls them from its servers. Give these paths a *Bypass* policy in a separate Access application.
- Turn *Managed OAuth* off on the Access application: OAuth is this server's job.
- A *Bypass* policy on `/mcp` does not work: Access then sends no token for the server to check.

## CLI mode

Every tool can also run once from a terminal or a script, without an MCP client: pass the tool name as a subcommand and its parameters as flags. The result is the JSON the tool returns to an LLM, pretty-printed to stdout.

```bash
export GRAYLOG_URL=https://graylog.example.com
export GRAYLOG_TOKEN=your_access_token_here

graylog-mcp search_logs --query 'level:ERROR AND service:auth' --range 3600 --limit 20
graylog-mcp search_logs --query FAIL --extract_templates
graylog-mcp aggregate_logs --query '*' --metrics count --group_by source --range 3600
graylog-mcp list_streams --title_filter prod | jq -r '.streams[].id'
graylog-mcp get_log_context --message_id <_id> --index <index> --before 10 --after 10
```

- `graylog-mcp help` lists the tools; `graylog-mcp help <tool>` (or `graylog-mcp <tool> --help`) shows the tool's flags. Help works without any Graylog settings.
- Flags map one-to-one to the tool parameters described in [Tools](#tools); flags you leave out keep the tool defaults.
- Global flags (`--url`, `--token`, ...) and their environment variables work as in stdio mode and can go before or after the tool name. A Graylog URL and credentials are required; `GRAYLOG_MCP_TRANSPORT` and `GRAYLOG_MCP_HTTP_BIND` are ignored.
- Responses are fitted to 50 KB like MCP responses (see [Response fitting](#response-fitting)). For the next page pass `next_offset` as `--offset`, together with `--from`/`--to` from the previous response.
- The exit status is `0` on success and `1` on any error (invalid flags, Graylog or tool error); the error message goes to stderr.

With Docker (the image defaults to http transport, which CLI mode ignores):

```bash
docker run --rm -e GRAYLOG_URL -e GRAYLOG_TOKEN ghcr.io/n0madic/graylog-mcp:latest search_logs --query FAIL
```

## Usage with Claude Desktop

Add the server to your Claude Desktop configuration file (`claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "graylog": {
      "command": "/path/to/graylog-mcp",
      "env": {
        "GRAYLOG_URL": "https://graylog.example.com",
        "GRAYLOG_TOKEN": "your_access_token_here"
      }
    }
  }
}
```

Or with username/password:

```json
{
  "mcpServers": {
    "graylog": {
      "command": "/path/to/graylog-mcp",
      "env": {
        "GRAYLOG_URL": "https://graylog.example.com",
        "GRAYLOG_USERNAME": "admin",
        "GRAYLOG_PASSWORD": "secret"
      }
    }
  }
}
```

## Usage with Claude Code

```bash
claude mcp add graylog \
  --env GRAYLOG_URL=https://graylog.example.com \
  --env GRAYLOG_TOKEN=your_access_token_here \
  -- graylog-mcp
```

## Usage with n8n

Run the server in http mode using Docker Compose. No Graylog-specific config is needed on the server if you pass the URL and credentials per-request from n8n (multi-target mode; the Graylog URL must resolve to a public address):

```yaml
services:
  graylog-mcp:
    image: ghcr.io/n0madic/graylog-mcp:latest
    ports:
      - "8090:8090"
```

Or pin the URL on the server if all pipelines point to the same Graylog instance (internal addresses are allowed in this mode):

```yaml
services:
  graylog-mcp:
    image: ghcr.io/n0madic/graylog-mcp:latest
    environment:
      GRAYLOG_URL: https://graylog.internal
    ports:
      - "8090:8090"
```

**n8n MCP credential configuration:**

| Field | Value |
|---|---|
| MCP Server URL | `http://graylog-mcp:8090/mcp` |
| Header `X-Graylog-URL` | `https://graylog.example.com` (only when the server has no `GRAYLOG_URL`; must be omitted otherwise — the request is rejected) |
| Header `Authorization` | `Bearer <graylog_api_token>` or `Basic base64(username:password)` |

Each n8n pipeline uses its own credential with its own token or username — Graylog enforces per-user access rights on its side. The LLM only ever sees tool results.

## Tools

### `search_logs`

Search Graylog logs using Lucene query syntax.

**Parameters:**

| Name | Type | Required | Description |
|---|---|---|---|
| `query` | string | Yes | Lucene query (e.g. `level:ERROR AND service:auth`) |
| `stream_id` | string | No | Limit search to a specific stream |
| `range` | number | No | Relative time range in seconds (default: 300) |
| `from` | string | No | Absolute start time in ISO 8601 format |
| `to` | string | No | Absolute end time in ISO 8601 format |
| `limit` | number | No | Max messages to return (default: 50, max: 10000) |
| `offset` | number | No | Results to skip for pagination: messages, or groups/templates with `deduplicate`/`extract_templates`. Use `next_offset`, `from` and `to` from the previous response |
| `fields` | string | No | Comma-separated list of fields to return |
| `sort` | string | No | Sort order (e.g. `timestamp:desc`) |
| `deduplicate` | boolean | No | Collapse duplicate messages and show count |
| `extract_templates` | boolean | No | Extract log templates using ULP pattern mining |

> `from` and `to` must be used together. If neither is set, the relative `range` is turned into an absolute window ending now (by the MCP server's clock). Every response includes the `from`/`to` that were searched.
>
> Without `deduplicate`/`extract_templates`, `offset + limit` cannot exceed 10,000 (Elasticsearch's result window): `limit` is shortened to fit, and an `offset` of 10,000 or more is an error. Narrow the query or time range to reach later results.
>
> When `deduplicate=true`, `limit` and `offset` apply to the deduplicated groups returned. Dedup analyzes `(offset + limit) × 3` messages; if they hold too few groups for the page, it retries once with up to 10,000 messages, so `has_more=false` means no reachable message holds a new group.
>
> `extract_templates` and `deduplicate` are mutually exclusive. When `extract_templates=true`, similar messages are grouped into templates with dynamic parts replaced by `<*>` wildcards (e.g. `"Connection to <*> failed: timeout"`). Returns templates sorted by frequency with counts and sample message IDs; `limit` and `offset` apply to templates. Template extraction analyzes up to `limit × 3` messages, and every page analyzes the same batch so pages stay consistent — to cover more messages, request a larger `limit` instead of paging.
>
> Both grouping modes analyze one batch of up to 10,000 raw messages (`messages_analyzed`). When it covers fewer messages than the total match count, narrow the query or time range to see more groups. When the batch would exceed Graylog's 10 MiB response cap, it is shrunk to fit and the response includes `batch_size_capped: true`.
>
> Pagination: when `has_more` is true, the response includes `next_offset`. Pass it as `offset`, together with the `from`/`to` of the response, for the next page — `next_offset` accounts for results dropped by response fitting, so `offset + limit` can skip results, and the fixed window keeps pages from shifting as new logs arrive.

### `list_streams`

List available Graylog streams (excludes disabled streams).

**Parameters:**

| Name | Type | Required | Description |
|---|---|---|---|
| `title_filter` | string | No | Substring filter for stream titles (case-insensitive) |

### `list_fields`

List available log fields. Note: Graylog's API does not return field types.

**Parameters:**

| Name | Type | Required | Description |
|---|---|---|---|
| `name_filter` | string | No | Substring filter for field names (case-insensitive) |

### `aggregate_logs`

Aggregate logs using statistical functions with grouping. Uses Graylog's Scripting API.

**Parameters:**

| Name | Type | Required | Description |
|---|---|---|---|
| `query` | string | Yes | Lucene query (e.g. `level:ERROR AND service:auth`) |
| `metrics` | string | Yes | Comma-separated metrics (e.g. `count`, `avg:took_ms`, `percentile:took_ms:95`) |
| `group_by` | string | Yes | Comma-separated fields to group by (e.g. `source`, `source,level`) |
| `group_limit` | number | No | Max groups per field (default: 10) |
| `stream_id` | string | No | Limit aggregation to a specific stream |
| `range` | number | No | Relative time range in seconds (default: 300) |
| `from` | string | No | Absolute start time in ISO 8601 format |
| `to` | string | No | Absolute end time in ISO 8601 format |
| `sort` | string | No | Sort direction for the first metric: `asc` or `desc` |

> Supported metric functions: `count`, `avg`, `min`, `max`, `sum`, `stddev`, `variance`, `card`, `percentile`, `latest`, `sumofsquares`.
>
> `from`/`to` and `range` are mutually exclusive. If neither is set, a relative range of 300 seconds is used.

### `get_log_context`

Retrieve messages surrounding a specific log entry. Useful for understanding the sequence of events around an incident.

**Parameters:**

| Name | Type | Required | Description |
|---|---|---|---|
| `message_id` | string | Yes | The `_id` of the target message |
| `index` | string | Yes | The Elasticsearch index of the target message |
| `before` | number | No | Messages to fetch before the target (default: 5) |
| `after` | number | No | Messages to fetch after the target (default: 5) |
| `fields` | string | No | Comma-separated list of fields to return |
| `stream_id` | string | No | Restrict context search to a specific stream |

Response includes `context_incomplete: true` when fewer messages were found than requested (e.g. at beginning/end of log stream or due to response size limits). Messages are automatically deduplicated by ID with overfetch to fill context windows.

### Response fitting

All tools automatically fit responses within a 50,000-byte limit. When a response exceeds this limit, the server progressively truncates message text and reduces message count (`list_streams` and `list_fields` shorten their lists and keep the full `total`). A `response_truncated: true` flag is added when any truncation occurs. Use the `fields` parameter to select specific fields and reduce payload size. If a single search result is too large even then, the response carries only metadata and an `error`, and `next_offset` (when `has_more` is true) skips that result.

Graylog responses larger than 10 MiB are rejected with an explicit error that says which parameters to reduce, except in the grouping modes of `search_logs`, which shrink their batch instead.

## Example prompts

Once connected, you can ask your LLM things like:

- "Show me all ERROR logs from the last hour"
- "Search for authentication failures in the auth-service stream"
- "Find logs containing 'OutOfMemoryError' from the last 24 hours"
- "Show me the context around this log message: [message_id]"
- "What fields are available in my Graylog instance?"
- "List all streams related to payments"
- "Show deduplicated error logs from production to find the most common issues"
- "Extract log templates from the last hour to see the most common log patterns"
- "Count logs per source for the last hour and show the top 5"
- "What is the average response time grouped by service over the last 30 minutes?"
- "Show me the 95th percentile of request duration grouped by endpoint"

## License

MIT
