package main

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	"github.com/n0madic/graylog-mcp/access"
	"github.com/n0madic/graylog-mcp/config"
	"github.com/n0madic/graylog-mcp/graylog"
	"github.com/n0madic/graylog-mcp/tools"
)

func TestValidateGraylogURL(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		wantErr bool
	}{
		{name: "https", input: "https://graylog.example.com", wantErr: false},
		{name: "http", input: "http://graylog.example.com", wantErr: false},
		{name: "with port", input: "https://graylog.example.com:9000", wantErr: false},
		{name: "invalid scheme", input: "ftp://graylog.example.com", wantErr: true},
		{name: "empty", input: "", wantErr: true},
		{name: "not url", input: "not-a-url", wantErr: true},
		{name: "missing host", input: "https:///api", wantErr: true},
		{name: "userinfo", input: "https://user:pass@graylog.example.com", wantErr: true},
		{name: "fragment", input: "https://graylog.example.com/#frag", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateGraylogURL(tt.input)
			if (err != nil) != tt.wantErr {
				t.Errorf("validateGraylogURL(%q) error = %v, wantErr %v", tt.input, err, tt.wantErr)
			}
		})
	}
}

func TestValidateGraylogOverrideURL(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		wantErr bool
	}{
		{name: "public ip", input: "https://8.8.8.8", wantErr: false},
		{name: "loopback", input: "http://127.0.0.1", wantErr: true},
		{name: "private", input: "http://10.0.0.1", wantErr: true},
		{name: "link-local", input: "http://169.254.1.1", wantErr: true},
		{name: "unspecified", input: "http://0.0.0.0", wantErr: true},
		{name: "localhost hostname", input: "http://localhost", wantErr: true},
		{name: "ipv6 loopback", input: "http://[::1]", wantErr: true},
		{name: "ipv6 private", input: "http://[fd00::1]", wantErr: true},
		{name: "cgnat", input: "http://100.100.1.1", wantErr: true},
		{name: "nat64 metadata", input: "http://[64:ff9b::a9fe:a9fe]", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateGraylogOverrideURL(tt.input)
			if (err != nil) != tt.wantErr {
				t.Errorf("validateGraylogOverrideURL(%q) error = %v, wantErr %v", tt.input, err, tt.wantErr)
			}
		})
	}
}

// Regression: NAT64 (64:ff9b::/96) addresses and several special-use IPv4
// ranges passed the SSRF check; 64:ff9b::a9fe:a9fe reaches 169.254.169.254
// on hosts with NAT64.
func TestIsPrivateOrSpecialIP(t *testing.T) {
	tests := []struct {
		ip   string
		want bool
	}{
		{"8.8.8.8", false},
		{"2001:4860:4860::8888", false},
		{"64:ff9b::808:808", false}, // NAT64 to a public address
		{"64:ff9b::a9fe:a9fe", true},
		{"64:ff9b::a00:1", true},
		{"64:ff9b:1::1", true},
		{"::ffff:10.0.0.1", true},
		{"100.64.0.1", true},
		{"0.1.2.3", true},
		{"192.0.0.8", true},
		{"198.18.0.1", true},
		{"240.0.0.1", true},
		{"255.255.255.255", true},
		// 6to4: judged by the embedded IPv4 address, like NAT64.
		{"2002:a9fe:a9fe::1", true}, // 169.254.169.254
		{"2002:0a00:0001::1", true}, // 10.0.0.1
		{"2002:0808:0808::1", false},
		// Teredo: the embedded IPv4 server and client are not the target, block it all.
		{"2001:0:4136:e378::1", true},
	}
	for _, tt := range tests {
		t.Run(tt.ip, func(t *testing.T) {
			ip := net.ParseIP(tt.ip)
			if ip == nil {
				t.Fatalf("invalid test IP %q", tt.ip)
			}
			if got := isPrivateOrSpecialIP(ip); got != tt.want {
				t.Fatalf("isPrivateOrSpecialIP(%s) = %v, want %v", tt.ip, got, tt.want)
			}
		})
	}
}

// Regression: mcp-go reads the whole request body into memory and the
// middleware accepts any bearer token, so unauthenticated clients could
// exhaust memory with huge bodies.
func TestAuthMiddlewareLimitsRequestBody(t *testing.T) {
	cfg := &config.Config{GraylogURL: "https://graylog.example.com"}
	var readErr error
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, readErr = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusNoContent)
	})
	handler := authMiddleware(cfg, httpBaseClient(cfg))(next)

	body := strings.NewReader(strings.Repeat("x", maxRequestBodySize+1))
	req := httptest.NewRequest(http.MethodPost, "/mcp", body)
	req.Header.Set("Authorization", "Bearer token")
	handler.ServeHTTP(httptest.NewRecorder(), req)

	var maxErr *http.MaxBytesError
	if !errors.As(readErr, &maxErr) {
		t.Fatalf("expected *http.MaxBytesError reading an oversized body, got %v", readErr)
	}
}

// Regression: WriteTimeout was a fixed 60s while one tool call makes several
// sequential Graylog calls, each bounded only by GRAYLOG_TIMEOUT.
func TestHTTPWriteTimeoutCoversSequentialGraylogCalls(t *testing.T) {
	for _, timeout := range []time.Duration{30 * time.Second, 2 * time.Minute} {
		if got := httpWriteTimeout(timeout); got <= tools.MaxGraylogCallsPerTool*timeout {
			t.Errorf("httpWriteTimeout(%v) = %v, want > %v", timeout, got, tools.MaxGraylogCallsPerTool*timeout)
		}
	}
}

// Regression: a non-positive GRAYLOG_TIMEOUT disabled the write timeout, so
// clients that never read responses held connections and goroutines forever.
func TestHTTPWriteTimeoutAlwaysFinite(t *testing.T) {
	for _, timeout := range []time.Duration{0, -time.Hour} {
		if got := httpWriteTimeout(timeout); got <= 0 {
			t.Errorf("httpWriteTimeout(%v) = %v, want a positive timeout", timeout, got)
		}
	}
}

func TestClientFromAuthHeader(t *testing.T) {
	baseClient := graylog.NewClient("", "", "", false, 30*time.Second)
	graylogURL := "https://graylog.example.com"

	// Bearer token — valid
	c := clientFromAuthHeader("Bearer mytoken", graylogURL, baseClient)
	if c == nil {
		t.Error("expected non-nil client for valid Bearer token")
	}

	// Bearer token — lowercase scheme should be accepted
	c = clientFromAuthHeader("bearer mytoken", graylogURL, baseClient)
	if c == nil {
		t.Error("expected non-nil client for lowercase bearer scheme")
	}

	// Bearer token — empty token
	c = clientFromAuthHeader("Bearer ", graylogURL, baseClient)
	if c != nil {
		t.Error("expected nil client for empty Bearer token")
	}

	// Basic auth — valid base64
	encoded := base64.StdEncoding.EncodeToString([]byte("user:pass"))
	c = clientFromAuthHeader("Basic "+encoded, graylogURL, baseClient)
	if c == nil {
		t.Error("expected non-nil client for valid Basic auth")
	}

	// Basic auth — mixed case scheme should be accepted
	c = clientFromAuthHeader("bAsIc "+encoded, graylogURL, baseClient)
	if c == nil {
		t.Error("expected non-nil client for mixed-case Basic scheme")
	}

	// Basic auth — invalid base64
	c = clientFromAuthHeader("Basic not-valid-base64!!!", graylogURL, baseClient)
	if c != nil {
		t.Error("expected nil client for invalid base64")
	}

	// Basic auth — missing username (only colon)
	encodedEmpty := base64.StdEncoding.EncodeToString([]byte(":password"))
	c = clientFromAuthHeader("Basic "+encodedEmpty, graylogURL, baseClient)
	if c != nil {
		t.Error("expected nil client when username is empty")
	}

	// Unknown scheme
	c = clientFromAuthHeader("Digest something", graylogURL, baseClient)
	if c != nil {
		t.Error("expected nil client for unknown auth scheme")
	}

	// Empty header
	c = clientFromAuthHeader("", graylogURL, baseClient)
	if c != nil {
		t.Error("expected nil client for empty auth header")
	}
}

func TestAuthMiddlewareRejectsPrivateLoopbackAndLinkLocalOverrides(t *testing.T) {
	// No server URL: X-Graylog-URL is the only source and must pass SSRF checks.
	cfg := &config.Config{}
	baseClient := graylog.NewClient("", "", "", false, 2*time.Second)

	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	handler := authMiddleware(cfg, baseClient)(next)

	tests := []struct {
		name        string
		overrideURL string
	}{
		{name: "loopback", overrideURL: "http://127.0.0.1"},
		{name: "private", overrideURL: "http://10.1.2.3"},
		{name: "link-local", overrideURL: "http://169.254.1.2"},
		{name: "ipv6 loopback", overrideURL: "http://[::1]"},
		{name: "cgnat", overrideURL: "http://100.64.0.1"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
			req.Header.Set("Authorization", "Bearer token")
			req.Header.Set("X-Graylog-URL", tt.overrideURL)
			rr := httptest.NewRecorder()

			handler.ServeHTTP(rr, req)
			if rr.Code != http.StatusBadRequest {
				t.Fatalf("expected 400 for %s override, got %d", tt.overrideURL, rr.Code)
			}
		})
	}
}

// When the operator pins GRAYLOG_URL, clients must not be able to redirect the
// server (and their credentials) to another host via X-Graylog-URL.
func TestAuthMiddlewareRejectsOverrideWhenServerURLConfigured(t *testing.T) {
	cfg := &config.Config{GraylogURL: "https://graylog.internal"}
	baseClient := httpBaseClient(cfg)

	called := false
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusNoContent)
	})
	handler := authMiddleware(cfg, baseClient)(next)

	for _, override := range []string{"https://8.8.8.8", "https://graylog.internal"} {
		t.Run(override, func(t *testing.T) {
			called = false
			req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
			req.Header.Set("Authorization", "Bearer token")
			req.Header.Set("X-Graylog-URL", override)
			rr := httptest.NewRecorder()

			handler.ServeHTTP(rr, req)
			if rr.Code != http.StatusBadRequest {
				t.Fatalf("expected 400, got %d", rr.Code)
			}
			if called {
				t.Fatal("next handler must not be called")
			}
		})
	}
}

// A server-configured URL pointing at a private address must be accepted by the
// middleware (no SSRF rejection) and the request must reach the MCP handler.
func TestAuthMiddlewareAcceptsPrivateServerURL(t *testing.T) {
	cfg := &config.Config{GraylogURL: "http://10.0.0.5:9000"}
	baseClient := httpBaseClient(cfg)

	var got *graylog.Client
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = clientFromContext(r.Context())
		w.WriteHeader(http.StatusNoContent)
	})
	handler := authMiddleware(cfg, baseClient)(next)

	req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	req.Header.Set("Authorization", "Bearer token")
	rr := httptest.NewRecorder()

	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusNoContent {
		t.Fatalf("expected 204, got %d: %s", rr.Code, rr.Body.String())
	}
	if got == nil {
		t.Fatal("expected per-request client in context")
	}
}

// Regression: in http mode the SSRF-safe dialer blocked every private address,
// including the operator-configured GRAYLOG_URL, so an internal Graylog was
// unreachable. The trusted server URL must connect; header-only mode must not.
func TestHTTPBaseClientPrivateAddressHandling(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"total":0,"streams":[]}`)) //nolint:errcheck
	}))
	defer srv.Close()

	t.Run("server URL configured allows loopback", func(t *testing.T) {
		cfg := &config.Config{GraylogURL: srv.URL, Timeout: 2 * time.Second}
		c := httpBaseClient(cfg).CloneWithAuth(srv.URL, "token", "token")
		if _, err := c.GetStreams(context.Background()); err != nil {
			t.Fatalf("expected success against configured private URL, got %v", err)
		}
	})

	t.Run("no server URL blocks loopback", func(t *testing.T) {
		cfg := &config.Config{Timeout: 2 * time.Second}
		c := httpBaseClient(cfg).CloneWithAuth(srv.URL, "token", "token")
		_, err := c.GetStreams(context.Background())
		if err == nil || !strings.Contains(err.Error(), "blocked") {
			t.Fatalf("expected SSRF block error, got %v", err)
		}
	})
}

// keysDownToken makes fakeVerifier fail as if the Access signing keys could not
// be fetched.
const keysDownToken = "keys-down"

// fakeVerifier accepts one token and reports a fixed identity for it.
type fakeVerifier struct {
	token, identity string
}

func (f *fakeVerifier) Verify(_ context.Context, raw string) (string, error) {
	if raw == keysDownToken {
		return "", access.ErrKeysUnavailable
	}
	if raw == "" || raw != f.token {
		return "", errors.New("invalid token")
	}
	return f.identity, nil
}

const testGraylogURL = "https://graylog.example.com"

// accessSeen records what accessMiddleware passed on to the MCP server.
type accessSeen struct {
	called      bool
	identity    string
	graylogAuth string
	client      *graylog.Client
}

func accessHandler(t *testing.T, service *graylog.Client) (http.Handler, *accessSeen) {
	t.Helper()
	seen := &accessSeen{}
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.called = true
		seen.identity = identityFromContext(r.Context())
		seen.graylogAuth = graylogAuthFromContext(r.Context())
		seen.client = clientFromContext(r.Context())
		w.WriteHeader(http.StatusNoContent)
	})
	v := &fakeVerifier{token: "good", identity: "user@example.com"}
	base := graylog.NewClient("", "", "", false, time.Second)
	return accessMiddleware(v, testGraylogURL, base, service)(next), seen
}

func newServiceClient() *graylog.Client {
	return graylog.NewClient(testGraylogURL, "service-token", "token", false, time.Second)
}

func TestAccessMiddlewareUsesServiceAccount(t *testing.T) {
	service := newServiceClient()
	handler, seen := accessHandler(t, service)

	req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	req.Header.Set("Cf-Access-Jwt-Assertion", "good")
	// Managed OAuth clients send an opaque Access token here; it must not matter.
	req.Header.Set("Authorization", "Bearer oauth:opaque")
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusNoContent || !seen.called {
		t.Fatalf("expected the request to pass, got %d: %s", rr.Code, rr.Body.String())
	}
	if seen.identity != "user@example.com" {
		t.Errorf("identity in context = %q", seen.identity)
	}
	if seen.client != service || seen.graylogAuth != graylogAuthService {
		t.Errorf("expected the service account, got graylog auth %q", seen.graylogAuth)
	}
}

// A caller's own Graylog token in X-Graylog-Token replaces the service account,
// so Graylog applies that user's permissions.
func TestAccessMiddlewareUsesCallerGraylogToken(t *testing.T) {
	var gotUser, gotPass string
	graylogSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUser, gotPass, _ = r.BasicAuth()
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"total":0,"streams":[]}`)
	}))
	defer graylogSrv.Close()

	for name, service := range map[string]*graylog.Client{"with service account": newServiceClient(), "without service account": nil} {
		t.Run(name, func(t *testing.T) {
			gotUser, gotPass = "", ""
			var callErr error
			var graylogAuth string
			next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				graylogAuth = graylogAuthFromContext(r.Context())
				_, callErr = clientFromContext(r.Context()).GetStreams(r.Context())
				w.WriteHeader(http.StatusNoContent)
			})
			v := &fakeVerifier{token: "good", identity: "user@example.com"}
			base := graylog.NewClient("", "", "", false, time.Second)
			handler := accessMiddleware(v, graylogSrv.URL, base, service)(next)

			req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
			req.Header.Set("Cf-Access-Jwt-Assertion", "good")
			req.Header.Set("X-Graylog-Token", " user-graylog-token ")
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)

			if rr.Code != http.StatusNoContent {
				t.Fatalf("status = %d: %s", rr.Code, rr.Body.String())
			}
			if callErr != nil {
				t.Fatalf("GetStreams: %v", callErr)
			}
			if gotUser != "user-graylog-token" || gotPass != "token" {
				t.Errorf("Graylog got basic auth %q:%q, want the caller's token", gotUser, gotPass)
			}
			if graylogAuth != graylogAuthUserToken {
				t.Errorf("graylog auth in context = %q", graylogAuth)
			}
		})
	}
}

// Regression: Graylog's 401 to an expired X-Graylog-Token surfaced as a bare
// "status=401 path=... body=" tool error that did not say which credentials
// Graylog had rejected. The service account's 401 is not the caller's to fix,
// so it gets no such hint.
func TestAccessMiddlewareHintsRejectedGraylogToken(t *testing.T) {
	graylogSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer graylogSrv.Close()

	tests := map[string]struct {
		graylogToken string
		wantHint     bool
	}{
		"caller token":    {graylogToken: "expired-token", wantHint: true},
		"service account": {wantHint: false},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			var callErr error
			next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, callErr = clientFromContext(r.Context()).GetStreams(r.Context())
				w.WriteHeader(http.StatusNoContent)
			})
			v := &fakeVerifier{token: "good", identity: "user@example.com"}
			base := graylog.NewClient("", "", "", false, time.Second)
			service := graylog.NewClient(graylogSrv.URL, "service-token", "token", false, time.Second)
			handler := accessMiddleware(v, graylogSrv.URL, base, service)(next)

			req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
			req.Header.Set("Cf-Access-Jwt-Assertion", "good")
			if tt.graylogToken != "" {
				req.Header.Set("X-Graylog-Token", tt.graylogToken)
			}
			handler.ServeHTTP(httptest.NewRecorder(), req)

			var apiErr *graylog.APIError
			if !errors.As(callErr, &apiErr) || apiErr.StatusCode != http.StatusUnauthorized {
				t.Fatalf("expected *graylog.APIError with status 401, got %v", callErr)
			}
			if got := strings.Contains(callErr.Error(), "X-Graylog-Token"); got != tt.wantHint {
				t.Errorf("error %q: mentions X-Graylog-Token = %v, want %v", callErr, got, tt.wantHint)
			}
		})
	}
}

func TestAccessMiddlewareRejects(t *testing.T) {
	tests := []struct {
		name    string
		service *graylog.Client
		headers map[string]string
		code    int
	}{
		{"no access token", newServiceClient(), nil, http.StatusUnauthorized},
		// A Graylog token alone must not bypass Access, in either header.
		{"graylog bearer only", newServiceClient(), map[string]string{"Authorization": "Bearer graylog-token"}, http.StatusUnauthorized},
		{"graylog token header only", nil, map[string]string{"X-Graylog-Token": "graylog-token"}, http.StatusUnauthorized},
		{"invalid access token", newServiceClient(), map[string]string{"Cf-Access-Jwt-Assertion": "forged"}, http.StatusUnauthorized},
		// Regression: the token was never checked, so 503, not 401: MCP clients
		// answer 401 by signing in again, which hid the outage behind a sign-in loop.
		{"signing keys unavailable", newServiceClient(), map[string]string{"Cf-Access-Jwt-Assertion": keysDownToken}, http.StatusServiceUnavailable},
		{"graylog url override", newServiceClient(), map[string]string{"Cf-Access-Jwt-Assertion": "good", "X-Graylog-URL": "https://other.example.com"}, http.StatusBadRequest},
		// Access is checked first: an unauthenticated caller learns nothing about the configuration.
		{"graylog url override without access token", newServiceClient(), map[string]string{"X-Graylog-URL": "https://other.example.com"}, http.StatusUnauthorized},
		// Without a service account every caller brings a Graylog token. 403, not
		// 401: the Access sign-in succeeded, and MCP clients answer 401 by signing in again.
		{"no graylog token and no service account", nil, map[string]string{"Cf-Access-Jwt-Assertion": "good"}, http.StatusForbidden},
		// A blank header is a client mistake (an unset variable), not a request
		// for the service account.
		{"blank graylog token and no service account", nil, map[string]string{"Cf-Access-Jwt-Assertion": "good", "X-Graylog-Token": "  "}, http.StatusBadRequest},
		{"blank graylog token with service account", newServiceClient(), map[string]string{"Cf-Access-Jwt-Assertion": "good", "X-Graylog-Token": ""}, http.StatusBadRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			handler, seen := accessHandler(t, tt.service)
			req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
			for k, val := range tt.headers {
				req.Header.Set(k, val)
			}
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)
			if rr.Code != tt.code {
				t.Errorf("status = %d, want %d", rr.Code, tt.code)
			}
			if seen.called {
				t.Error("the request reached the MCP server")
			}
		})
	}
}

func TestAccessMiddlewareLimitsRequestBody(t *testing.T) {
	var readErr error
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, readErr = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusNoContent)
	})
	v := &fakeVerifier{token: "good", identity: "user@example.com"}
	handler := accessMiddleware(v, testGraylogURL, graylog.NewClient("", "", "", false, time.Second), newServiceClient())(next)

	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(strings.Repeat("x", maxRequestBodySize+1)))
	req.Header.Set("Cf-Access-Jwt-Assertion", "good")
	handler.ServeHTTP(httptest.NewRecorder(), req)

	var maxErr *http.MaxBytesError
	if !errors.As(readErr, &maxErr) {
		t.Fatalf("expected *http.MaxBytesError reading an oversized body, got %v", readErr)
	}
}

func TestAuditToolCallLogsIdentityToolAndArguments(t *testing.T) {
	var out strings.Builder
	hook := auditToolCall(&out)

	ctx := context.WithValue(context.Background(), identityContextKey, "user@example.com")
	ctx = context.WithValue(ctx, graylogAuthContextKey, graylogAuthUserToken)
	req := &mcp.CallToolRequest{}
	req.Params.Name = "search_logs"
	req.Params.Arguments = map[string]any{"query": "level:ERROR\nforged line"}
	hook(ctx, 1, req)

	line := out.String()
	for _, want := range []string{`identity="user@example.com"`, `graylog="user-token"`, `tool="search_logs"`, `"query":"level:ERROR\nforged line"`} {
		if !strings.Contains(line, want) {
			t.Errorf("audit line %q lacks %s", line, want)
		}
	}
	// Arguments come from the caller: they must not be able to start a new log line.
	if strings.Count(line, "\n") != 1 {
		t.Errorf("audit entry spans several lines: %q", line)
	}
}

// Arguments come from the caller and a request body may hold up to
// maxRequestBodySize, so one audit line must stay bounded.
func TestAuditToolCallBoundsArguments(t *testing.T) {
	var out strings.Builder
	req := &mcp.CallToolRequest{}
	req.Params.Name = "search_logs"
	// Multi-byte runes: the cut must not split one.
	req.Params.Arguments = map[string]any{"query": strings.Repeat("я", maxRequestBodySize/4)}
	auditToolCall(&out)(context.Background(), 1, req)

	line := out.String()
	if len(line) > maxAuditArgumentsSize+256 {
		t.Errorf("audit line is %d bytes, want at most about %d", len(line), maxAuditArgumentsSize)
	}
	if !strings.Contains(line, "(truncated, ") || !strings.HasSuffix(line, " bytes)\n") {
		t.Errorf("audit line does not say it was truncated: ...%s", line[max(0, len(line)-80):])
	}
	if !utf8.ValidString(line) {
		t.Error("truncation split a multi-byte rune")
	}
	if strings.Count(line, "\n") != 1 {
		t.Error("audit entry spans several lines")
	}
}

// newAccessHandler validates the pinned Graylog URL once, at startup, where
// authMiddleware checks it per request.
func TestNewAccessHandlerValidatesGraylogURL(t *testing.T) {
	cfg := &config.Config{
		AccessTeamDomain: "https://team.cloudflareaccess.com",
		AccessAUD:        "aud-tag",
		Timeout:          time.Second,
	}
	for _, bad := range []string{"https://", "https://user:pass@graylog.example.com", "https://graylog.example.com/#frag"} {
		cfg.GraylogURL = bad
		if _, err := newAccessHandler(cfg, http.NotFoundHandler()); err == nil {
			t.Errorf("GRAYLOG_URL %q: expected an error", bad)
		}
	}
	cfg.GraylogURL = testGraylogURL
	if _, err := newAccessHandler(cfg, http.NotFoundHandler()); err != nil {
		t.Errorf("valid configuration: %v", err)
	}
}

// The identity accessMiddleware puts into the request context must reach the
// audit hook through mcp-go's stateless Streamable HTTP server, the same
// composition runServer builds in Access mode.
func TestAccessModeAuditsCallerThroughMCPServer(t *testing.T) {
	var audit strings.Builder
	hooks := &server.Hooks{}
	hooks.AddBeforeCallTool(auditToolCall(&audit))
	s := server.NewMCPServer("graylog-mcp", "test", server.WithToolCapabilities(true), server.WithHooks(hooks))
	s.AddTool(mcp.NewTool("echo"), func(ctx context.Context, _ mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return mcp.NewToolResultText("identity " + identityFromContext(ctx)), nil
	})
	httpSrv := newMCPHTTPServer(s, nil)
	v := &fakeVerifier{token: "good", identity: "user@example.com"}
	ts := httptest.NewServer(accessMiddleware(v, testGraylogURL, graylog.NewClient("", "", "", false, time.Second), newServiceClient())(httpSrv))
	defer ts.Close()

	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"query":"level:ERROR"}}}`
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Cf-Access-Jwt-Assertion", "good")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d: %s", resp.StatusCode, respBody)
	}
	if !strings.Contains(string(respBody), "identity user@example.com") {
		t.Errorf("the tool handler did not see the caller identity: %s", respBody)
	}
	want := `tool call: identity="user@example.com" graylog="service-account" tool="echo" arguments={"query":"level:ERROR"}` + "\n"
	if audit.String() != want {
		t.Errorf("audit log = %q, want %q", audit.String(), want)
	}
}

// postMCP sends one JSON-RPC message to the /mcp endpoint of ts with the
// headers a Streamable HTTP client sends, plus extra.
func postMCP(t *testing.T, ts *httptest.Server, body string, extra map[string]string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	for k, v := range extra {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(respBody)
}

// Both MCP protocol eras must reach the tool handler through each http
// middleware: the legacy one without a handshake (stateless) and 2026-07-28,
// which mcp-go v1 serves from the same endpoint.
func TestHTTPModesServeBothProtocolEras(t *testing.T) {
	s := server.NewMCPServer("graylog-mcp", "test", server.WithToolCapabilities(false))
	s.AddTool(mcp.NewTool("echo"), func(ctx context.Context, _ mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		if clientFromContext(ctx) == nil {
			return mcp.NewToolResultText("no graylog client"), nil
		}
		return mcp.NewToolResultText("graylog client present"), nil
	})
	httpSrv := newMCPHTTPServer(s, nil)

	plainCfg := &config.Config{GraylogURL: testGraylogURL}
	middlewares := map[string]struct {
		handler http.Handler
		auth    map[string]string
	}{
		"plain": {
			handler: authMiddleware(plainCfg, httpBaseClient(plainCfg))(httpSrv),
			auth:    map[string]string{"Authorization": "Bearer graylog-token"},
		},
		"access": {
			handler: accessMiddleware(&fakeVerifier{token: "good", identity: "user@example.com"}, testGraylogURL,
				graylog.NewClient("", "", "", false, time.Second), newServiceClient())(httpSrv),
			auth: map[string]string{"Cf-Access-Jwt-Assertion": "good"},
		},
		"oauth": {
			handler: oauthAuthHandler(t, httpSrv),
			auth:    map[string]string{graylogTokenHeader: "graylog-token", authTokenHeader: "gate-token-0123456789"},
		},
	}
	eras := map[string]struct {
		body    string
		headers map[string]string
	}{
		"legacy": {
			body: `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{}}}`,
		},
		"2026-07-28": {
			body: `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{},` +
				`"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28",` +
				`"io.modelcontextprotocol/clientInfo":{"name":"test","version":"1"},` +
				`"io.modelcontextprotocol/clientCapabilities":{}}}}`,
			headers: map[string]string{
				"Mcp-Protocol-Version": "2026-07-28",
				"Mcp-Method":           "tools/call",
				"Mcp-Name":             "echo",
			},
		},
	}
	for mwName, mw := range middlewares {
		ts := httptest.NewServer(mw.handler)
		for eraName, era := range eras {
			t.Run(mwName+"/"+eraName, func(t *testing.T) {
				headers := map[string]string{}
				for k, v := range mw.auth {
					headers[k] = v
				}
				for k, v := range era.headers {
					headers[k] = v
				}
				status, body := postMCP(t, ts, era.body, headers)
				if status != http.StatusOK {
					t.Fatalf("status %d: %s", status, body)
				}
				if !strings.Contains(body, "graylog client present") {
					t.Errorf("the tool handler did not get a Graylog client: %s", body)
				}
			})
		}
		ts.Close()
	}
}

// An oversized body that declares its length is refused with 413 by mcp-go
// before it is read, instead of the 400 parse error the middleware's own
// limit produces.
func TestMCPHTTPServerRefusesOversizedBody(t *testing.T) {
	cfg := &config.Config{GraylogURL: testGraylogURL}
	s := server.NewMCPServer("graylog-mcp", "test")
	ts := httptest.NewServer(authMiddleware(cfg, httpBaseClient(cfg))(newMCPHTTPServer(s, nil)))
	defer ts.Close()

	status, body := postMCP(t, ts, strings.Repeat("x", maxRequestBodySize+1), map[string]string{"Authorization": "Bearer graylog-token"})
	if status != http.StatusRequestEntityTooLarge {
		t.Errorf("status %d, want 413: %s", status, body)
	}
}

// mcp-go refuses a request that arrives over loopback with a Host that is not
// a loopback one, as a proxy on the same host that keeps the public Host header
// sends it. Listing the host lets it through; any other Host is then refused.
func TestMCPHTTPServerAllowedHosts(t *testing.T) {
	const ping = `{"jsonrpc":"2.0","id":1,"method":"ping"}`
	tests := []struct {
		name    string
		allowed []string
		host    string
		want    int
	}{
		{"public host by default", nil, "graylog-mcp.example.com", http.StatusForbidden},
		{"allowed public host", []string{"graylog-mcp.example.com"}, "graylog-mcp.example.com", http.StatusOK},
		{"other host", []string{"graylog-mcp.example.com"}, "evil.example.com", http.StatusForbidden},
		{"loopback host", []string{"graylog-mcp.example.com"}, "localhost:8090", http.StatusOK},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ts := httptest.NewServer(newMCPHTTPServer(server.NewMCPServer("graylog-mcp", "test"), tc.allowed))
			defer ts.Close()
			req, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(ping))
			req.Host = tc.host
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Accept", "application/json, text/event-stream")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != tc.want {
				t.Errorf("status %d, want %d", resp.StatusCode, tc.want)
			}
		})
	}
}
