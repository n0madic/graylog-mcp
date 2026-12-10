# CLAUDE.md — Graylog MCP Server

## What is this project

MCP (Model Context Protocol) server that gives LLMs the ability to search and retrieve logs from Graylog via its REST API. The server runs over stdio transport and is meant to be used with Claude Desktop, Claude Code, or any MCP-compatible client. Each tool can also run once as a CLI subcommand (`graylog-mcp search_logs --query FAIL`).

Written in Go. Single binary, zero runtime dependencies.

## Quick reference

```bash
# Build
go build -o graylog-mcp .

# Run with username/password
export GRAYLOG_URL=https://graylog.example.com
export GRAYLOG_USERNAME=admin
export GRAYLOG_PASSWORD=secret
./graylog-mcp

# Run with API access token (alternative to username/password)
export GRAYLOG_URL=https://graylog.example.com
export GRAYLOG_TOKEN=your_access_token_here
./graylog-mcp

# Run (flag-based config)
./graylog-mcp --url https://graylog.example.com --username admin --password secret
./graylog-mcp --url https://graylog.example.com --token your_access_token_here

# One-shot tool call (CLI mode): JSON result on stdout, exit 1 on error
./graylog-mcp search_logs --query FAIL --range 3600 --limit 20
./graylog-mcp help                 # list tools
./graylog-mcp help search_logs     # tool flags (same as: search_logs --help)

# Verify
go vet ./...
go build ./...
```

Verify changes compile with `go build ./...`, pass `go vet ./...`, and `go test ./... -count=1`.

## Project structure

```
main.go                      Entry point: newApp().Run; runServer (stdio or Streamable HTTP: newMCPHTTPServer, authMiddleware, httpBaseClient, SSRF validation), newStaticClient
access_mode.go               HTTP behind Cloudflare Access: requireAccess (Access JWT -> identity in context), accessMiddleware (client from X-Graylog-Token, else optional service account), graylogTokenClient (X-Graylog-Token handling shared with OAuth mode), auditToolCall hook
oauth_mode.go                newHTTPHandler (picks the http handler per mode), gateMiddleware (X-Auth-Token), OAuth mode: newOAuthHandler/oauthMux (routes /mcp, OAuth endpoints, RFC 9728 metadata), oauthMiddleware (access token -> client with the sealed Graylog token, X-Graylog-Token fallback, 401 with resource_metadata), oauthIdentity; logRejection (in access_mode.go) writes the gate's and Access's refusal lines
oauth/
  seal.go                    Sealer: AES-256-GCM sealing of JSON values with expiry, at most maxSealedSize (4096) encoded; issuer and purpose (client, request, code, access, refresh) are the AEAD additional data
  redirect.go                validRedirectURI (https on allowed hosts, http on localhost/127.0.0.1/[::1]; also checked at authorize and sign-in, since client IDs never expire), matchRedirectURI (loopback port-agnostic and host case-insensitive, RFC 8252), verifyPKCE/validCodeChallenge (S256 only), cleanClientName
  server.go                  Stateless authorization server: metadata (RFC 8414), registration (RFC 7591, sealed client IDs), authorize + sign-in form (Graylog token checked via CurrentUser; the answer is a 200 page with Refresh, sendBack), token (code + PKCE, new refresh token per refresh with an absolute sign-in end, Graylog re-check; issueTokens refuses a grant whose redirect URI is no longer allowed), CORS on metadata/register/token, VerifyAccessToken (also checks the grant's redirect URI), WithIdentity
  page.go                    Sign-in, return and error page template (html/template) and their security headers (CSP form-action 'self' on the form, 'none' elsewhere)
access/access.go             Verifier for Access application tokens (Cf-Access-Jwt-Assertion): go-oidc RS256 against <team>/cdn-cgi/access/certs, iss, aud, exp, nbf; returns email or service-token:<client ID>; ErrKeysUnavailable when the keys cannot be fetched (keySet wrapper)
cli.go                       Command line (urfave/cli v3): root command runs the server, one subcommand per tool (toolCommand, flags from the tool's InputSchema)
config/config.go             Global flags with env var sources (Flags), Load(cmd, oneShot) validation
graylog/
  types.go                   API types: SearchParams, Message (custom JSON), Stream, Field, APIError, Scripting API types
  client.go                  HTTP client: Basic Auth, search (Views API), aggregate (Scripting API), streams, fields, message, CurrentUser (token check)
dedup/dedup.go               SHA256-based log deduplication, custom MarshalJSON (omits _id), CapMessageIDs
tools/
  helpers.go                 toolSuccess/toolSuccessJSON/toolError response builders, param extraction, pagination (setPagination, pageGroups), MaxGraylogCallsPerTool, withSizeHint
  fit_result.go              Generic progressive response fitting (resultAdapter + fitResult, fitListResult for list tools)
  search_logs.go             search_logs tool + executeSearch (optional stream_id for stream filtering, extract_templates for ULP templateization), pinTimeRange, fetchBatch
  templateize.go             ULP-based log templateization: templateizeMessages, capTemplateMessageIDs, fitTemplateSearchResult
  list_streams.go            list_streams tool (filters disabled, optional title substring filter)
  list_fields.go             list_fields tool (optional name substring filter, sorted []string output — no types, API doesn't return them)
  get_log_context.go         get_log_context tool (fetches messages before/after a target by timestamp, optional stream_id filter)
  aggregate_logs.go          aggregate_logs tool (Scripting API aggregations: count, avg, min, max, percentile, etc. with group_by)
  register.go                All — the 5 tools with their handlers (used by the MCP server and the CLI); RegisterAll adds them to the MCP server
```

## Architecture & data flow

```
main.go
  newApp().Run()          urfave/cli parses global flags (env var sources); no subcommand -> root Action
  config.Load(cmd, false) validate, fail if GRAYLOG_URL + auth missing
  newStaticClient()       HTTP client with Basic Auth (credentials or token), TLS config, timeout
  server.NewMCPServer()   MCP server from mark3labs/mcp-go
  tools.RegisterAll()     register all 5 tools with handlers that close over the client
  server.ServeStdio()     blocks, reads JSON-RPC from stdin, writes to stdout
```

HTTP transport (`GRAYLOG_MCP_TRANSPORT=http`):

```
main.go
  httpBaseClient(cfg)     shared transport: plain client if GRAYLOG_URL set, SSRF-safe dialer otherwise
  tools.RegisterAll()     handlers fetch the per-request client via clientFromContext
  newHTTPHandler()        picks the handler per mode:
    gateMiddleware()      GRAYLOG_MCP_AUTH_TOKENS: X-Auth-Token checked first on /mcp (every path without OAuth), 403 otherwise
    authMiddleware()      plain: resolve Graylog URL + Authorization header -> per-request client in context
    accessMiddleware()    GRAYLOG_MCP_ACCESS_*: requireAccess verifies the Access JWT, then a client for the caller's
                          X-Graylog-Token, or the service-account client when the header is absent and server credentials are set
    oauthMux()            GRAYLOG_MCP_OAUTH_KEY: /mcp -> gate -> requireAccess (if Access) -> oauthMiddleware;
                          /oauth/*, /.well-known/oauth-authorization-server -> oauth.Server (Access on /oauth/authorize only);
                          /.well-known/oauth-protected-resource[/mcp] -> mcp-go NewProtectedResourceMetadataHandler; other paths 404
  auditToolCall           hook in Access and OAuth modes: one stderr line per tool call
  newMCPHTTPServer()      NewStreamableHTTPServer: stateless, endpoint /mcp, body bound maxRequestBodySize,
                          no TLS (expects a TLS-terminating proxy); serves the legacy handshake-free protocol
                          and 2026-07-28 from the same endpoint
```

CLI mode (a tool name as subcommand):

```
cli.go
  toolCommand(st)         subcommand per tools.All(clientFromContext) entry, one flag per schema property
  config.Load(cmd, true)  transport/bind ignored; GRAYLOG_URL + auth required
  runTool()               static client into the context (clientContextKey), handler call, indented JSON to stdout
```

Each tool handler:
1. Extracts params from `request.Params.Arguments` (a `map[string]any`)
2. Validates required params, returns `toolError()` (IsError: true) for validation failures
3. Calls `graylog.Client` methods
4. Returns `toolSuccess()` (JSON-serialized result) or `toolError()` for API errors
5. Never returns a Go `error` from the handler — all application errors go through `toolError()`

## Key conventions

### Error handling
- API errors (`*graylog.APIError`) are type-asserted and returned as `toolError()` with status/path/body, plus `Hint` on a 401 from a client made with `WithUnauthorizedHint` (Access mode: the caller's `X-Graylog-Token` client)
- Network/parse errors are returned as `toolError("descriptive message: " + err.Error())`
- Tool handlers always return `(*mcp.CallToolResult, nil)` — never `(nil, error)`
- Config validation is fail-fast: `config.Load` errors (and unparsable env values, reported by urfave/cli) are returned from the command, `main` prints them and exits 1

### Parameter access
- All tool params come from `request.Params.Arguments` (`map[string]any`)
- Use helpers from `tools/helpers.go`: `getStringParam`, `getStrictNonNegativeIntParam`, `getBoolParam`
- JSON numbers arrive as `float64` — `getStrictNonNegativeIntParam` handles `float64`, `int`, and `json.Number`; JSON `null` is treated as absent (default value), since some clients send every optional param
- Defaults are handled in the helper calls or after extraction (e.g. limit defaults to 50)

### Message type
- `graylog.Message` has custom `UnmarshalJSON`/`MarshalJSON` — known fields (_id, timestamp, source, message) are struct fields, everything else goes into `Extra map[string]any`
- This preserves arbitrary Graylog fields while keeping typed access to core fields
- `populateExtra(m *Message, raw map[string]any)` is the shared helper used by both `UnmarshalJSON` and `messageFromMap` to fill `Extra` — update only this one place when adding new hidden/known fields

### Search routing
- `client.Search()` builds a Views API request (`POST /api/views/search/sync`): if `from` AND `to` are set → absolute timerange, otherwise → relative timerange
- Default relative range is `graylog.DefaultRelativeRange` (300 seconds)
- `executeSearch` pins a relative range to the absolute window it covers now (`pinTimeRange`, MCP server clock) before any Graylog request, and every search response includes that `from`/`to`. All requests of one call (dedup retry, batch shrinks) and later pages that pass `from`/`to` back search the same messages; a relative range re-evaluated per call shifts pages as logs arrive
- `search_logs` caps `limit` at `maxSearchLimit` (10000, Elasticsearch max result window); `client.Search` itself does not cap. Plain mode (no dedup/templates) also keeps `offset + limit` within the window: `offset >= 10000` is a tool error, `limit` is shortened, and `has_more` stops at the window
- `client.do` (shared by `doGet`/`doPost`) reads at most 10 MiB of a response; a larger successful response returns `graylog.ErrResponseTooLarge` instead of truncated JSON. The error carries no parameter hint: tools add one that fits their parameters with `withSizeHint`
- Grouped modes fetch through `fetchBatch`: on `ErrResponseTooLarge` it retries with a quarter of the batch, at most `maxBatchShrinks` times, and the response gets `batch_size_capped: true` (a capped batch cannot grow). `MaxGraylogCallsPerTool` (helpers.go) must cover the worst case of every tool — it sizes the HTTP write timeout
- Stream filtering is done via `StreamIDs` field in `SearchParams`, translated to Views filter objects
- Graylog Views API returns HTTP 200 with `results.q1.errors` populated when a query fails (parse error, invalid sort field, stream permission). `client.Search` checks `errors` before the `msgs` search-type lookup and surfaces the description as `Graylog query error: …`; otherwise the missing-`msgs` branch produces a generic, uninformative message that hides the real cause. Empty result sets are NOT this case — Graylog returns `msgs` with empty `messages` and `total_results: 0`.

### Aggregation (Scripting API)
- `client.Aggregate()` posts to `/api/search/aggregate` (Scripting API) — separate from Views API used by search
- `aggregate_logs` accepts metrics as a comma-separated string parsed into `[]ScriptingMetric`: `"count"`, `"avg:field"`, `"percentile:field:value"`
- `group_by` is required — Graylog's Scripting API rejects requests without groupings
- Time range supports two modes: `from`/`to` (absolute ISO8601) or `range` (relative seconds, default 300)
- Tabular response (`schema` + `datarows`) is converted to array of named objects for LLM readability. `tabularToRows` sizes and walks each row by `min(len(schema), len(row))`, never by the schema alone: Graylog (in multi-target mode, any server the caller names) chooses the schema length, and schema-sized work per row costs rows x schema
- Fitting uses `fitResult()` with row-halving reduction; no message truncation phase (aggregation rows have no message bodies)

### Deduplication
- SHA256 hash of message content excluding `_id`, `timestamp`, `index` fields
- Hash is always computed over **all** fields — `fieldList` (the `fields` output filter) is never passed as `hashFields`; `dedup.Deduplicate` is always called with `nil` for `hashFields`
- Map keys are sorted before hashing for determinism
- Result preserves first occurrence order, aggregates count and message IDs
- `DedupResult` has custom `MarshalJSON` that omits `_id` from the message (redundant with `message_ids`)
- `DedupResult.Count` is the authoritative total occurrence count; `message_ids` is capped to 5 but `count` always reflects the full number
- `CapMessageIDs(results, 5)` is applied immediately after `Deduplicate`, before `fitResult` — the cap is always enforced
- Dedup response key is `total_raw_results` (not `total_results`) to signal it is the raw Graylog match count, not the unique-group count
- Dedup response key `unique_in_batch` is the count of unique groups in the fetched batch (not a global unique count); `messages_analyzed` is the batch size
- Dedup and templates page over groups with `pageGroups`: `offset`/`limit` count groups, never raw messages. `has_more` is true when the batch has groups past the page, or (dedup only — groups keep first-occurrence order, so a larger batch only appends) the page is full and a larger batch is still possible (Graylog has more messages, the fetch is below `maxSearchLimit` and not size-capped) — never compare group offsets with the raw `total_results`
- Dedup fetches `(offset + limit) * 3` messages; when they hold fewer than `offset + limit` groups and the batch can grow, it retries once with `maxSearchLimit` messages, so `has_more=false` on a short page means no reachable message holds a new group
- An empty result in dedup/template mode keeps that mode's response shape (`deduplicated: []` / `templates: []`) with the requested `limit`/`offset`

### Templateization (ULP)
- `extract_templates` param on `search_logs` enables ULP-based log pattern mining via `github.com/n0madic/go-ulp`
- Mutually exclusive with `deduplicate` — templateization subsumes dedup (groups similar, not just identical)
- Newlines in messages are replaced with spaces before feeding to ULP (it reads line-by-line), and each line is truncated to `maxTemplateLineBytes` (64 KiB): ULP's scanner fails the whole batch on a line over 1 MiB
- ULP `LineID` is 1-based and ULP skips empty lines: empty messages are replaced with `emptyMessagePlaceholder` so line N always maps to `messages[N-1]`
- `MessageIDs` capped to 5 per template (same convention as dedup)
- Templates sorted by count descending (most frequent patterns first), stable for equal counts; `offset`/`limit` apply to templates
- Fetches `limit * 3` messages, independent of `offset`: template counts (and so their order) depend on the batch, so every page must analyze the same batch or pages would duplicate/skip templates. Unlike dedup, the batch never grows with `offset`, so `pageGroups` gets `canFetchMore = false`
- Fitting: truncate template strings → halve template count → metadata-only last resort

### Tool responses
- `toolSuccess(data)` serializes with `json.Marshal` to JSON text
- `toolSuccessJSON(data []byte)` wraps pre-serialized JSON (avoids double-marshal after fitting)
- `toolError(msg)` sets `IsError: true` with text content
- Search results include `has_more` and, when it is true, `next_offset` (set via `setPagination`). Fitting updates `next_offset` when it drops results, so clients must page with `next_offset`, not `offset + limit`

### Response size fitting
- All tools use hardcoded `defaultMaxResultSize` (50000 bytes) — defined in `tools/helpers.go`
- Generic fitting algorithm in `fitResult()` (`tools/fit_result.go`) with `resultAdapter` callbacks:
  - Phase 1: Progressive message truncation (500 → 200 → 100 → 50 chars)
  - Phase 2: Halve message count repeatedly (`reduceMsgs` returns `false` when can't reduce further)
  - Last resort: metadata-only response. In search/templates it is reached with one oversized result left at `offset`: it keeps the metadata keys (`copyPresent`, including `from`/`to`), keeps the current `has_more` and sets `next_offset = offset + 1` to skip that result
- `list_fields`/`list_streams` use `fitListResult[T]`: halve the list, keep the full `total`, add a `hint` to use the name/title filter; if one item is still too large, the list is returned empty. Both serialize an empty list as `[]`, never `null`
- `response_truncated: true` flag added when any truncation occurs
- Dedup `message_ids` capping (max 5) is done **before** `fitResult`, not inside it — `resultAdapter` has no `capIDs` phase
- `get_log_context` `reduceMsgs` sets `context_incomplete = true` whenever it reduces the message window, so `context_incomplete` and `response_truncated` stay consistent
- `get_log_context` always deduplicates by message ID and overfetches to fill context windows
- `messages_before` is chronological, so the messages closest to the target are at the end: both the `before` cut and `reduceMsgs` keep the tail of `messages_before` and the head of `messages_after`

### CLI mode
- `cli.go` builds the command line with `github.com/urfave/cli/v3`; tool subcommands are generated from `tools.All` — never hand-write a CLI command for a tool
- Schema property types map to flags: `string` → `StringFlag`, `number` → `FloatFlag`, `boolean` → `BoolFlag`; any other type makes `newApp` fail (a test covers every tool). Required properties become required flags, marked `(required)` in help
- Only flags that were set (`cmd.IsSet`) go into `Arguments`, so handlers apply their own defaults; numbers arrive as `float64`, as from a JSON client
- Global flags are persistent: they work before or after the tool name. Tool parameter names must not collide with global flag names (tested)
- The tool gets its client through `clientFromContext`, the same `ClientFunc` as http transport
- The result is the unchanged tool response (50 KB fitting included), pretty-printed with `json.Indent`, with the `<`, `>`, `&` that `json.Marshal` escaped written back as characters (`unescapeHTML`); a tool error (`IsError`) becomes the command error → stderr, exit 1
- `OnUsageError: usageError` stops urfave/cli from printing errors and help itself, so `main` prints each error once
- Only `runTool` installs `signal.NotifyContext`: a process-wide handler would stop Ctrl-C from ending the http server
- Help (`help`, `--help`) runs before any `Action`, so it works without Graylog settings

## MCP SDK

Uses `github.com/mark3labs/mcp-go` v1.8.0:
- `server.NewMCPServer(name, version, opts...)` — creates server
- `s.AddTool(tool, handler)` / `s.AddTools(server.ServerTool{Tool, Handler}...)` — registers tools
- `mcp.NewTool(name, opts...)` — defines tool schema with `mcp.WithString/WithNumber/WithBoolean`
- `mcp.Required()`, `mcp.Description()` — parameter options
- `server.ServeStdio(s)` — stdio transport
- Handler signature: `func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error)`
- `server.WithToolCapabilities(false)`: the tool list never changes; with `listChanged` clients on protocol 2026-07-28 would hold a `subscriptions/listen` stream open until the write timeout cuts it
- The Streamable HTTP server rejects, with 403, a request that arrives on a loopback connection with a non-loopback `Host` (DNS-rebinding protection, on by default in v1). Behind ingress-nginx the connection comes from the pod network, so it does not apply; a sidecar proxy forwarding over 127.0.0.1 with the public `Host` trips it. `GRAYLOG_MCP_ALLOWED_HOSTS` goes to `server.WithAllowedHosts` (`newMCPHTTPServer`): listed hosts pass, and once the list is set every other non-loopback `Host` gets 403 on any connection. It guards `/mcp` only: the OAuth endpoints are not mcp-go's

## Adding a new tool

1. Create `tools/new_tool.go` with:
   - `newToolNameTool() mcp.Tool` — tool definition with params
   - `newToolNameHandler(getClient ClientFunc) func(ctx, request) (*mcp.CallToolResult, error)` — handler factory
2. Add it to `All` in `tools/register.go`: `{Tool: newToolNameTool(), Handler: newToolNameHandler(getClient)}` — this registers it with the MCP server and adds the CLI subcommand
3. If new Graylog API endpoint needed, add method to `graylog/client.go` and types to `graylog/types.go`

Follow the pattern of existing tools — each file is self-contained with tool definition + handler.

## Adding a new Graylog API endpoint

1. Add response types to `graylog/types.go`
2. Add method to `graylog/client.go` using `c.doGet(ctx, path, params)` or `c.doPost(ctx, path, body)`
3. `doGet`/`doPost` delegate to `do`, which handles: Basic Auth, required headers, error status codes → `*APIError`, the 10 MiB response cap → `ErrResponseTooLarge`
4. Path segments built from tool input must be `url.PathEscape`d and must reject `.`/`..` and any `/`, `\`, `%` (see `GetMessage`) — `url.JoinPath` resolves dot segments, and a proxy or Graylog may decode escaped `/`, `\`, `%` back into a path

## Configuration

| Env var | CLI flag | Required | Default | Description |
|---------|----------|----------|---------|-------------|
| `GRAYLOG_URL` | `--url` | stdio, CLI: yes; http: no | — | Graylog base URL (http mode: if set, pinned — `X-Graylog-URL` is rejected; if unset, `X-Graylog-URL` is required per request) |
| `GRAYLOG_USERNAME` | `--username` | stdio and CLI, if no token | — | Basic auth username |
| `GRAYLOG_PASSWORD` | `--password` | stdio and CLI, if no token | — | Basic auth password |
| `GRAYLOG_TOKEN` | `--token` | stdio and CLI, if no user/pass | — | API access token (alternative to username/password) |
| `GRAYLOG_TLS_SKIP_VERIFY` | `--tls-skip-verify` | no | false | Skip TLS verification |
| `GRAYLOG_TIMEOUT` | `--timeout` | no | 30s | HTTP request timeout (must be positive in http transport) |
| `GRAYLOG_MCP_TRANSPORT` | `--transport` | no | stdio | Transport: `stdio` or `http` (ignored in CLI mode) |
| `GRAYLOG_MCP_HTTP_BIND` | `--bind` | no | 0.0.0.0:8090 | HTTP listen address (http transport only) |
| `GRAYLOG_MCP_ACCESS_TEAM_DOMAIN` | `--access-team-domain` | no | — | Cloudflare Access team domain `https://<team>.cloudflareaccess.com` (http transport only; with the AUD tag it turns on Access mode) |
| `GRAYLOG_MCP_ACCESS_AUD` | `--access-aud` | with the team domain | — | Application Audience (AUD) tag of the Access application in front of the server |
| `GRAYLOG_MCP_AUTH_TOKENS` | `--auth-tokens` | no | — | Secret. Comma-separated shared tokens (16+ characters each); every `/mcp` request must send one in `X-Auth-Token` (http transport only) |
| `GRAYLOG_MCP_OAUTH_KEY` | `--oauth-key` | no | — | Secret. Base64 of 32 random bytes; turns on the built-in OAuth server (http transport only) |
| `GRAYLOG_MCP_PUBLIC_URL` | `--public-url` | with the OAuth key | — | Origin clients reach the server at (https; http only for loopback): issuer, resource `<url>/mcp` |
| `GRAYLOG_MCP_OAUTH_REDIRECT_HOSTS` | `--oauth-redirect-hosts` | no | claude.ai,claude.com | https hosts OAuth clients may redirect to; http on localhost, 127.0.0.1 and [::1] is always allowed |
| `GRAYLOG_MCP_OAUTH_ACCESS_TTL` | `--oauth-access-ttl` | no | 1h | Access token lifetime |
| `GRAYLOG_MCP_OAUTH_REFRESH_TTL` | `--oauth-refresh-ttl` | no | 720h | Sign-in lifetime, counted from the sign-in; refreshing does not extend it. Behind Access too: the Access session does not shorten it |
| `GRAYLOG_MCP_ALLOWED_HOSTS` | `--allowed-hosts` | no | — | Comma-separated Host values (`host` or `host:port`) `/mcp` accepts besides loopback ones (mcp-go DNS-rebinding allowlist; http transport only) |

Flags are declared in `config.Flags()` with `cli.EnvVars` sources. CLI flags override env vars. Both `-url` and `--url` work. An empty env var means "not set": urfave/cli reads it as an empty string, so `Load` restores the `transport`/`bind` defaults. The secret flags `--password`/`--token`/`--auth-tokens`/`--oauth-key` are the exception: they have no `Sources`, `Load` reads their env vars itself when the flag is not set (`secret`), so a set flag always came from the command line and gets the process-listing warning (urfave/cli does not expose a value's source; comparing with the env var missed `--token "$GRAYLOG_TOKEN"`). `Load` writes warnings to the root command's `ErrWriter`.

### Authentication modes

Two mutually exclusive authentication methods are supported:

1. **Username/password** — `GRAYLOG_USERNAME` + `GRAYLOG_PASSWORD` → Basic Auth with those credentials
2. **API access token** — `GRAYLOG_TOKEN` → Basic Auth with `token_value:token` (Graylog convention)

If a token is provided, it takes precedence. At least one method must be configured or the server exits immediately.

In plain http mode (no Cloudflare Access, no OAuth), server-side credentials are ignored (a warning is printed at startup); each request sends `Authorization: Bearer <token>` or `Authorization: Basic base64(user:pass)`.

Behind Cloudflare Access (`GRAYLOG_MCP_ACCESS_*`, `newAccessHandler`): `GRAYLOG_URL` is required and validated once at startup, every request needs a valid `Cf-Access-Jwt-Assertion` (401 otherwise; 503 when the signing keys cannot be fetched, `access.ErrKeysUnavailable`, since an MCP client answers 401 by signing in again), `Authorization` is ignored. Graylog is called with the caller's `X-Graylog-Token` or, without the header, with server-side credentials as an optional service account. Missing token without a service account → 403 (an MCP client answers 401 by signing in again), blank `X-Graylog-Token` → 400 (never the service account). The caller's client gets `graylogTokenRejectedHint`, so Graylog's bare 401 to an expired/revoked token says which credentials failed. `auditToolCall` writes one stderr line per tool call: identity, with OAuth `client=` (the registered client name) and, behind Access, `access=` (the Access identity of the request, `accessCallerContextKey`), `graylog=user-token|service-account|oauth`, tool, arguments cut at `maxAuditArgumentsSize`. Every caller-supplied value in a log line is `%q`-quoted or JSON-encoded, the request path in `logRejection` included (Go decodes `%0A` in `r.URL.Path`), so a caller cannot add lines to the log.

Gate token (`GRAYLOG_MCP_AUTH_TOKENS`, `gateMiddleware`): independent of the other modes and off by default. It is the first check on `/mcp` (on every path without OAuth, where every path reaches MCP); missing or wrong `X-Auth-Token` → 403, not 401, since an MCP client answers 401 by signing in again. Values are compared as SHA-256 hashes with `subtle.ConstantTimeCompare`. Without OAuth the OAuth endpoints do not exist; with OAuth they never require it (browsers and Claude's servers do not send it).

OAuth mode (`GRAYLOG_MCP_OAUTH_KEY`, `newOAuthHandler`): `GRAYLOG_URL` and `GRAYLOG_MCP_PUBLIC_URL` are required; server credentials are cleared with a warning (a service account would answer requests that must get 401 to start the sign-in). The `oauth` package keeps no state: client IDs, the sign-in form's request, codes (60 s), access tokens (`OAUTH_ACCESS_TTL`) and refresh tokens (until `AuthTime + OAUTH_REFRESH_TTL`, never extended; each refresh issues a new one, but the used one stays valid, since nothing remembers it) are JSON sealed with AES-256-GCM, so any replica opens them. The issuer is part of the additional data, so another installation with the same key does not open them. `Seal` refuses a result over `maxSealedSize` (`errTooLarge`: registration 400 `invalid_client_metadata`, authorize `invalid_request`); `maxRedirectURILength` (512), `maxStateLength` and `maxGraylogTokenLength` keep the sign-in form and the code under it (a refresh token holds less than a code, an access token less than that), and JSON is sealed without HTML escaping, which would inflate `&<>` sixfold. The sign-in page accepts only a Graylog access token, checked with `GET /api/system/sessions` (`graylog.Client.CurrentUser`); no passwords. A rejected token gets the form again with 400 (not 401, which must carry `WWW-Authenticate`), Graylog unreachable 502; the sign-in log lines carry `RemoteAddr` and the quoted `X-Forwarded-For`. `Grant` carries the redirect URI the sign-in was made for (`RedirectURI`, set by `serveSignIn`; the code holds it only there, and the token endpoint compares `redirect_uri` with it): `issueTokens`, which serves both grants, answers `invalid_grant` (with a log line) and `VerifyAccessToken` `ErrInvalidToken` when `allowedRedirect` refuses it, so removing a host from `OAUTH_REDIRECT_HOSTS` also ends sign-ins already made. Grants sealed before this field existed have an empty URI and are refused the same way: one sign-in again per user after that upgrade, no compatibility path. The access token's expiry is rounded up to a whole second (sealed expiries are Unix seconds) and `expires_in` down, and a sign-in with less than a second left gets `invalid_grant`. The token endpoint answers a foreign `resource` with `invalid_target`, like authorize. Each refresh re-checks the token: `ErrInvalidCredentials` → `invalid_grant` (the client asks the user to connect again), other errors → 503 `temporarily_unavailable`. On `/mcp`, `oauthMiddleware` takes `Authorization: Bearer <access token>` (invalid → 401 `error="invalid_token"`), else `X-Graylog-Token`, else 401 with `WWW-Authenticate: Bearer resource_metadata="<PUBLIC_URL>/.well-known/oauth-protected-resource/mcp"`. The client from an access token gets `oauthTokenRejectedHint`. CIMD (client ID metadata documents) is not advertised, so Claude, Claude Code and Codex fall back to dynamic registration and the server never fetches URLs from clients. OAuth and Access combine: Access is required on `/mcp` and `/oauth/authorize` (its identity goes into the grant and the audit identity `"<email> as <user>"`; the registered client name goes into a separate `client=` field of the audit line, since the registrant chose it), not on the metadata, `/oauth/register` or `/oauth/token`, which Claude calls from its servers. The Access session does not bound the sign-in, by decision: it lasts `OAUTH_REFRESH_TTL`, so users do not reconnect each time their Access session ends, and someone removed from the Access policy keeps it until then or until their Graylog token is revoked. Do not cap the grant at the Access token's `exp`.

### HTTP mode target URL & SSRF

Two mutually exclusive modes, decided by whether `GRAYLOG_URL` is set:

- **Pinned** (`GRAYLOG_URL` set): `authMiddleware` rejects any `X-Graylog-URL` header with 400, so the server can't be used as a proxy to arbitrary hosts. The URL is trusted operator config, so `httpBaseClient` uses a plain transport and private/internal addresses are reachable.
- **Multi-target** (`GRAYLOG_URL` unset): `X-Graylog-URL` is required and untrusted. It is checked by `validateGraylogOverrideURL` up front, and `httpBaseClient` returns `NewSSRFSafeClient` whose dialer re-checks every resolved IP (DNS rebinding protection). Its transport has `Proxy = nil`: with `HTTP(S)_PROXY` the transport would dial the proxy, which then connects to the target unchecked; without it every hop, redirects included, goes through the checked dialer.

`isPrivateOrSpecialIP` combines the `net.IP` predicates with `blockedNets` (0.0.0.0/8, CGNAT, 192.0.0.0/24, 198.18.0.0/15, 240.0.0.0/4, local-use NAT64 64:ff9b:1::/48). `blockedNets` also holds Teredo (2001::/32), blocked whole. Well-known NAT64 addresses (64:ff9b::/96) and 6to4 addresses (2002::/16, `sixToFourNet`, IPv4 in bytes 2–5) are judged by their embedded IPv4 address.

Other HTTP server limits: request bodies are capped at `maxRequestBodySize` (1 MiB) because any bearer token passes the middleware. mcp-go enforces it via `WithMaxRequestBodyBytes` and answers 413 to a body whose `Content-Length` is larger; `authMiddleware`, `requireAccess` and `oauthMiddleware` also wrap the body in `http.MaxBytesReader` for bodies sent without a length (mcp-go then answers 400 parse error), and the OAuth endpoints cap theirs at 64 KiB (`oauth.maxBodySize`); `WriteTimeout` is `httpWriteTimeout(cfg.Timeout)` (`tools.MaxGraylogCallsPerTool` sequential Graylog calls + margin) so the slowest tool call can finish. It is always positive — it also stops clients that never read responses from holding connections — so `config.Load` rejects a non-positive `GRAYLOG_TIMEOUT` in http transport.

Don't reintroduce "header overrides server URL" — mixing a trusted URL with untrusted overrides on one transport is what broke internal Graylog access (SSRF dialer blocked the trusted private URL).

## Graylog API endpoints used

| Method | Path | Used by |
|--------|------|---------|
| POST | `/api/views/search/sync` | search_logs, get_log_context |
| POST | `/api/search/aggregate` | aggregate_logs |
| GET | `/api/streams` | list_streams |
| GET | `/api/system/fields` | list_fields |
| GET | `/api/messages/{index}/{messageId}` | get_log_context |
| GET | `/api/system/sessions` | OAuth sign-in and refresh (`CurrentUser`): `{"is_valid", "session_id", "username"}`. Accepted credentials → `username` set; rejected → 200 without `username` (or 401). `is_valid` only says whether a session exists: token auth creates none, so an accepted token gets `is_valid=false` (Graylog 5.2 `SessionsResource.validateSession`, `authenticatedWithNoSession`) |

All requests include: `Accept: application/json`, `X-Requested-By: XMLHttpRequest`, Basic Auth header.

## Common pitfalls

- `from` and `to` must both be set or both empty — partial is a validation error
- Graylog's `/api/system/fields` returns `{"fields": ["name1", "name2", ...]}` (stringArrayMap — array of strings, no types) — `GetFields` builds a `FieldsResponse` map with only `FieldName`, `PhysicalType` is absent
- `Message.Extra` is `json:"-"` — custom marshal/unmarshal handles it, don't add json tags
- Stream filtering via optional `stream_id` param in `search_logs`, `get_log_context`, and `aggregate_logs` — Views tools use `StreamIDs` in `SearchParams` (filter objects), `aggregate_logs` uses `Streams` field in `ScriptingAggregateRequest`
- `get_log_context` uses epoch boundaries (`1970-01-01` / `2099-12-31`) for before/after searches and filters out the target message by ID; optional `stream_id` restricts context to a specific stream. A target without a timestamp is a tool error: an empty `from`/`to` would make `client.Search` fall back to a relative range
- `/api/messages/{index}/{id}` returns `{"message": {"fields": {actual data including _id}, ...metadata...}, "index": "..."}` — real message fields are nested inside `message.fields`, not at the top level; `GetMessage` extracts and re-unmarshals them into `Message`
- Token auth uses Basic Auth with `token_value` as username and literal `"token"` as password — this is a Graylog convention, not a custom scheme
- Do not answer the sign-in form with a redirect: browsers apply the form page's CSP `form-action` to every redirect that follows the submission, the client's own after its callback included, which the server cannot list. `sendBack` answers 200 with `Refresh: 0; url=<redirect URI>` and a link, so `form-action 'self'` is enough. GET errors of `/oauth/authorize` still redirect (302): no form, no `form-action`
- An OAuth access token is only as fresh as its last refresh: a Graylog token revoked mid-hour fails tool calls (with `oauthTokenRejectedHint`) until the next refresh ends the sign-in; tool errors are HTTP 200, so they cannot trigger the client's sign-in
- If both `GRAYLOG_TOKEN` and `GRAYLOG_USERNAME`/`GRAYLOG_PASSWORD` are set, token takes precedence
- `DedupResult.Message` is `graylog.Message` internally but `MarshalJSON` omits `_id` — don't rely on `_id` in serialized dedup output
- `ToFilteredMap(fieldSet)` takes a set (`map[string]bool`, empty = every field) that `executeSearch` builds once per call — never rebuild it per message, the field list is caller-sized. It always includes core fields (`_id`, `timestamp`, `source`, `message`) regardless of the set — extra fields are filtered; this makes non-dedup field filtering consistent with the dedup path (`filterDedupResultFields` takes the same set)
- Non-dedup search results always use `ToFilteredMap(fieldSet)` for uniform `map[string]any` — enables post-processing in `truncateMessagesInResult`
- `resultAdapter.reduceMsgs` must return `false` when no further reduction is possible to prevent infinite loops in `fitResult`
- Scripting API's `/api/search/aggregate` requires at least one grouping — `group_by` is mandatory in `aggregate_logs`
- `aggregate_logs` metrics string parsing: `"count"` (no field), `"avg:field"` (function:field), `"percentile:field:value"` (function:field:config) — validated against a known function set
