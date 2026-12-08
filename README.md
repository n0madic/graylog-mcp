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

### Authentication

Two authentication methods are supported (at least one is required):

1. **Username & password** - standard Graylog credentials via Basic Auth
2. **API access token** - a Graylog access token (uses Basic Auth with `your_token:token` convention)

If both are provided, the token takes precedence.

## Transport modes

### stdio (default)

The binary is spawned as a subprocess by the MCP client. Credentials are configured via environment variables at startup. This is the mode used by Claude Desktop, Claude Code, and Cursor.

### http (Streamable HTTP)

The server listens for HTTP connections using the [MCP Streamable HTTP transport](https://modelcontextprotocol.io/specification/2025-03-26/basic/transports#streamable-http) (spec 2025-03-26). Designed for containerized deployments and tools like n8n that connect to MCP servers over the network.

In http mode the server holds no Graylog credentials: each request carries its own in the `Authorization` header (`Bearer <graylog_api_token>` or `Basic base64(username:password)`), and Graylog enforces that user's permissions. The MCP server only ever returns tool results to the LLM — credentials are never exposed.

The Graylog target is chosen in one of two modes:

| Mode | Server config | `X-Graylog-URL` header | Private/internal Graylog addresses |
|---|---|---|---|
| **Pinned** (recommended for shared deployments) | `GRAYLOG_URL` set | Rejected with HTTP 400 | Allowed — the URL is trusted operator config |
| **Multi-target** | `GRAYLOG_URL` unset | Required on every request | Blocked (SSRF protection: loopback, RFC 1918, link-local, CGNAT, NAT64 to such addresses, etc. are refused, including via DNS rebinding) |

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

- Restrict network access to the service (VPN or IP allowlist). It forwards authentication attempts to Graylog and has no rate limiting of its own — add it at the proxy if the service is widely reachable.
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
