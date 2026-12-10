package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/mark3labs/mcp-go/server"
	"github.com/n0madic/graylog-mcp/access"
	"github.com/n0madic/graylog-mcp/config"
	"github.com/n0madic/graylog-mcp/graylog"
	"github.com/n0madic/graylog-mcp/oauth"
	"github.com/n0madic/graylog-mcp/tools"
)

// maxRequestBodySize bounds MCP request bodies: the middlewares accept any
// bearer token without verifying it, so the bound applies before Graylog sees
// the caller. mcp-go enforces the same bound and answers 413 to a body that
// declares a larger Content-Length; the middlewares also cap bodies sent
// without one.
const maxRequestBodySize = 1 << 20

var (
	// blockedNets lists special-use ranges not covered by the net.IP predicates.
	blockedNets = mustParseCIDRs(
		"0.0.0.0/8",      // "this network"
		"100.64.0.0/10",  // CGNAT (also Alibaba Cloud metadata)
		"192.0.0.0/24",   // IETF protocol assignments
		"198.18.0.0/15",  // benchmarking
		"240.0.0.0/4",    // reserved, including broadcast
		"64:ff9b:1::/48", // local-use NAT64: IPv4 embedding varies, so block it all
		"2001::/32",      // Teredo: relays reach the embedded client address, block it all
	)
	// nat64Net is the well-known NAT64 prefix; the IPv4 target is in the last 4 bytes.
	nat64Net = mustParseCIDRs("64:ff9b::/96")[0]
	// sixToFourNet is the 6to4 prefix; the IPv4 target is in bytes 2-5.
	sixToFourNet = mustParseCIDRs("2002::/16")[0]
)

func mustParseCIDRs(cidrs ...string) []*net.IPNet {
	nets := make([]*net.IPNet, len(cidrs))
	for i, cidr := range cidrs {
		_, n, err := net.ParseCIDR(cidr)
		if err != nil {
			panic(err)
		}
		nets[i] = n
	}
	return nets
}

type contextKey string

// ClientContextKey is the context key used to store a per-request Graylog client.
// Used by HTTP transport to pass credentials extracted from the Authorization header.
const clientContextKey contextKey = "graylog-client"

// ClientFromContext returns the Graylog client stored in ctx, or nil if none.
func clientFromContext(ctx context.Context) *graylog.Client {
	c, _ := ctx.Value(clientContextKey).(*graylog.Client)
	return c
}

func main() {
	app, err := newApp(os.Stdout, os.Stderr)
	if err == nil {
		err = app.Run(context.Background(), os.Args)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// runServer serves MCP over the configured transport until it fails.
func runServer(cfg *config.Config) error {
	// The tool list never changes: with listChanged clients on protocol
	// 2026-07-28 would hold a subscriptions/listen stream open for nothing.
	opts := []server.ServerOption{server.WithToolCapabilities(false)}
	accessMode := cfg.Transport == "http" && cfg.AccessAuth()
	oauthMode := cfg.Transport == "http" && cfg.OAuthAuth()
	if accessMode || oauthMode {
		// Record who called which tool with which Graylog credentials: with the
		// service account or a shared Graylog account Graylog cannot tell
		// callers apart.
		hooks := &server.Hooks{}
		hooks.AddBeforeCallTool(auditToolCall(os.Stderr))
		opts = append(opts, server.WithHooks(hooks))
	}
	s := server.NewMCPServer("graylog-mcp", "1.0.0", opts...)

	if cfg.Transport == "http" {
		// HTTP mode: a middleware injects a graylog.Client into the request context
		// before the MCP server sees the request. In plain http mode the
		// credentials come per request in the Authorization header; behind Access
		// the middleware verifies the Access token and uses the caller's
		// X-Graylog-Token or the server's own service account; with OAuth the
		// access token carries the caller's Graylog token. The LLM only ever
		// sees tool results.
		tools.RegisterAll(s, clientFromContext)

		handler, err := newHTTPHandler(cfg, newMCPHTTPServer(s, cfg.AllowedHosts))
		if err != nil {
			return err
		}

		fmt.Fprintf(os.Stderr, "Graylog MCP server listening on %s (Streamable HTTP /mcp)\n", cfg.Bind)
		if cfg.GraylogURL != "" {
			fmt.Fprintf(os.Stderr, "Graylog URL pinned to %s; X-Graylog-URL header is rejected\n", cfg.GraylogURL)
		}
		fmt.Fprintf(os.Stderr, "WARNING: HTTP transport runs without TLS. Credentials and tokens in request headers are transmitted in plaintext. Use a TLS-terminating reverse proxy in production.\n")
		if len(cfg.AuthTokens) > 0 {
			fmt.Fprintf(os.Stderr, "%s: MCP requests need one of %d shared tokens\n", authTokenHeader, len(cfg.AuthTokens))
		}
		if len(cfg.AllowedHosts) > 0 {
			fmt.Fprintf(os.Stderr, "MCP requests need a loopback Host or one of %s\n", strings.Join(cfg.AllowedHosts, ", "))
		}
		if oauthMode {
			fmt.Fprintf(os.Stderr, "OAuth: issuer %s; users sign in at %s%s with their own Graylog token\n", cfg.PublicURL, cfg.PublicURL, oauth.AuthorizePath)
		}
		if accessMode {
			fmt.Fprintf(os.Stderr, "Cloudflare Access: requests need a valid %s token from %s\n", access.Header, cfg.AccessTeamDomain)
			if oauthMode {
				fmt.Fprintf(os.Stderr, "Cloudflare Access also guards the OAuth sign-in page %s\n", oauth.AuthorizePath)
			} else if cfg.HasCredentials() {
				fmt.Fprintf(os.Stderr, "Graylog is called with the caller's %s, or with the server's own credentials without it\n", graylogTokenHeader)
			} else {
				fmt.Fprintf(os.Stderr, "Graylog is called with the caller's %s, which every request must carry\n", graylogTokenHeader)
			}
		}

		srv := &http.Server{
			Addr:              cfg.Bind,
			Handler:           handler,
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       30 * time.Second,
			WriteTimeout:      httpWriteTimeout(cfg.Timeout),
			IdleTimeout:       120 * time.Second,
		}
		if err := srv.ListenAndServe(); err != nil {
			return fmt.Errorf("HTTP server error: %w", err)
		}
		return nil
	}

	// stdio mode: static client from startup credentials.
	client := newStaticClient(cfg)
	tools.RegisterAll(s, func(_ context.Context) *graylog.Client { return client })

	if err := server.ServeStdio(s); err != nil {
		return fmt.Errorf("stdio server error: %w", err)
	}
	return nil
}

// newMCPHTTPServer serves s over Streamable HTTP without sessions, so any
// replica can answer any request. mcp-go protects it against DNS rebinding:
// without allowedHosts it refuses requests that arrive over loopback with a
// Host that is not a loopback one; with them, every request whose Host is
// neither a loopback one nor listed.
func newMCPHTTPServer(s *server.MCPServer, allowedHosts []string) *server.StreamableHTTPServer {
	return server.NewStreamableHTTPServer(s,
		server.WithEndpointPath("/mcp"),
		server.WithStateLess(true),
		server.WithMaxRequestBodyBytes(maxRequestBodySize),
		server.WithAllowedHosts(allowedHosts...),
	)
}

// newStaticClient builds the Graylog client from startup credentials, used by
// the stdio server and one-shot tool calls. A token takes precedence.
func newStaticClient(cfg *config.Config) *graylog.Client {
	if cfg.Token != "" {
		return graylog.NewClient(cfg.GraylogURL, cfg.Token, "token", cfg.TLSSkipVerify, cfg.Timeout)
	}
	return graylog.NewClient(cfg.GraylogURL, cfg.Username, cfg.Password, cfg.TLSSkipVerify, cfg.Timeout)
}

// httpWriteTimeout returns the HTTP server write timeout for a given Graylog
// client timeout: long enough for the slowest tool call to finish and respond.
// It is always positive: the write timeout also stops clients that never read
// their responses from holding connections forever (config.Load rejects a
// non-positive timeout in http transport).
func httpWriteTimeout(graylogTimeout time.Duration) time.Duration {
	return max(tools.MaxGraylogCallsPerTool*graylogTimeout, 0) + 10*time.Second
}

// graylogURLHeader names the Graylog server of a plain http request, when the
// server has no GRAYLOG_URL of its own.
const graylogURLHeader = "X-Graylog-URL"

// rejectGraylogURLHeader answers 400 and returns true when r names a Graylog
// server to a server with a pinned GRAYLOG_URL.
func rejectGraylogURLHeader(w http.ResponseWriter, r *http.Request) bool {
	if r.Header.Get(graylogURLHeader) == "" {
		return false
	}
	writeJSONError(w, graylogURLHeader+" is not allowed: server has a fixed Graylog URL", http.StatusBadRequest)
	return true
}

// writeJSONError writes a JSON error response. The message is JSON-encoded to
// prevent injection of special characters (", \, newlines) from untrusted input.
func writeJSONError(w http.ResponseWriter, msg string, code int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	b, _ := json.Marshal(map[string]string{"error": msg})
	w.Write(b) //nolint:errcheck
}

// httpBaseClient returns the shared transport client for http mode.
//
// When the operator configures GRAYLOG_URL, that URL is trusted: it is the only
// target (X-Graylog-URL is rejected by authMiddleware), so private addresses are
// allowed and an internal Graylog is reachable. Without GRAYLOG_URL the target
// comes from an untrusted header, so every connection goes through the
// SSRF-safe dialer that blocks private and special-use addresses.
func httpBaseClient(cfg *config.Config) *graylog.Client {
	if cfg.GraylogURL != "" {
		return graylog.NewClient("", "", "", cfg.TLSSkipVerify, cfg.Timeout)
	}
	return graylog.NewSSRFSafeClient(cfg.TLSSkipVerify, cfg.Timeout, isPrivateOrSpecialIP)
}

// authMiddleware resolves the Graylog URL and credentials from request headers and
// injects a per-request *graylog.Client into the context. The MCP server and LLM
// never see credentials or the target URL — both are fully transparent to the protocol.
//
// Headers:
//
//	X-Graylog-URL:  https://graylog.example.com   (required if GRAYLOG_URL is not set; rejected if it is)
//	Authorization:  Bearer <graylog_api_token>
//	Authorization:  Basic base64(username:password)
func authMiddleware(cfg *config.Config, baseClient *graylog.Client) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodySize)

			rawGraylogURL := r.Header.Get(graylogURLHeader)
			graylogURL := cfg.GraylogURL

			if graylogURL != "" {
				// Pinned URL: the server is not an open proxy to arbitrary hosts.
				if rejectGraylogURLHeader(w, r) {
					return
				}
				if err := validateGraylogURL(graylogURL); err != nil {
					writeJSONError(w, "invalid GRAYLOG_URL: "+err.Error(), http.StatusBadRequest)
					return
				}
			} else {
				if rawGraylogURL == "" {
					writeJSONError(w, "Graylog URL required: set X-Graylog-URL header", http.StatusBadRequest)
					return
				}
				if err := validateGraylogURL(rawGraylogURL); err != nil {
					writeJSONError(w, "invalid X-Graylog-URL: "+err.Error(), http.StatusBadRequest)
					return
				}
				if err := validateGraylogOverrideURL(rawGraylogURL); err != nil {
					writeJSONError(w, "invalid X-Graylog-URL: "+err.Error(), http.StatusBadRequest)
					return
				}
				graylogURL = rawGraylogURL
			}

			authHeader := r.Header.Get("Authorization")
			if authHeader == "" {
				writeJSONError(w, "Authorization header required", http.StatusUnauthorized)
				return
			}
			client := clientFromAuthHeader(authHeader, graylogURL, baseClient)
			if client == nil {
				writeJSONError(w, "invalid Authorization header: use Bearer <token> or Basic base64(user:pass)", http.StatusUnauthorized)
				return
			}

			ctx := context.WithValue(r.Context(), clientContextKey, client)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

func validateGraylogURL(raw string) error {
	p, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if p.Scheme != "http" && p.Scheme != "https" {
		return fmt.Errorf("must use http or https scheme, got %q", p.Scheme)
	}
	if p.Hostname() == "" {
		return fmt.Errorf("host is required")
	}
	if p.User != nil {
		return fmt.Errorf("userinfo is not allowed")
	}
	if p.Fragment != "" {
		return fmt.Errorf("fragment is not allowed")
	}
	return nil
}

func validateGraylogOverrideURL(raw string) error {
	p, err := url.Parse(raw)
	if err != nil {
		return err
	}
	host := p.Hostname()
	if host == "" {
		return fmt.Errorf("host is required")
	}

	if ip := net.ParseIP(host); ip != nil {
		if isPrivateOrSpecialIP(ip) {
			return fmt.Errorf("host resolves to a private or special-use address")
		}
		return nil
	}

	ips, err := net.LookupIP(host)
	if err != nil {
		return fmt.Errorf("unable to resolve host")
	}
	for _, ip := range ips {
		if isPrivateOrSpecialIP(ip) {
			return fmt.Errorf("host resolves to a private or special-use address")
		}
	}
	return nil
}

func isPrivateOrSpecialIP(ip net.IP) bool {
	if nat64Net.Contains(ip) {
		// Judge a NAT64 address by the IPv4 address it is translated to.
		return isPrivateOrSpecialIP(ip.To16()[12:16])
	}
	if sixToFourNet.Contains(ip) {
		// A 6to4 relay delivers to the embedded IPv4 address.
		return isPrivateOrSpecialIP(ip.To16()[2:6])
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() ||
		ip.IsMulticast() || ip.IsInterfaceLocalMulticast() {
		return true
	}
	for _, n := range blockedNets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// clientFromAuthHeader builds a graylog.Client from an Authorization header value.
// Bearer tokens use Graylog's token auth convention (Basic token_value:"token").
func clientFromAuthHeader(authHeader, graylogURL string, baseClient *graylog.Client) *graylog.Client {
	authHeader = strings.TrimSpace(authHeader)
	scheme, credentials, found := strings.Cut(authHeader, " ")
	if !found {
		return nil
	}
	credentials = strings.TrimSpace(credentials)
	if credentials == "" {
		return nil
	}

	switch {
	case strings.EqualFold(scheme, "Bearer"):
		return baseClient.CloneWithAuth(graylogURL, credentials, "token")

	case strings.EqualFold(scheme, "Basic"):
		decoded, err := base64.StdEncoding.DecodeString(credentials)
		if err != nil {
			return nil
		}
		parts := strings.SplitN(string(decoded), ":", 2)
		if len(parts) != 2 || parts[0] == "" {
			return nil
		}
		// Empty password is permitted — some Graylog setups allow it.
		return baseClient.CloneWithAuth(graylogURL, parts[0], parts[1])
	}
	return nil
}
