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
