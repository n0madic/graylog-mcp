package graylog

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestSearchSurfacesQueryErrors verifies that when Graylog returns HTTP 200
// with a populated errors array in the query result (e.g., query parse error,
// invalid sort field, stream permission issue), the Search method surfaces
// the Graylog error description instead of producing a generic
// "missing search type 'msgs'" message that hides the real cause.
func TestSearchSurfacesQueryErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"execution": map[string]any{
				"completed_exceptionally": true,
				"done":                    true,
				"cancelled":               false,
			},
			"results": map[string]any{
				"q1": map[string]any{
					"search_types": map[string]any{},
					"errors": []map[string]any{
						{
							"description":    "Unable to parse query: foo:bar::",
							"search_type_id": "msgs",
							"type":           "QUERY_ERROR",
						},
					},
				},
			},
		})
	}))
	defer srv.Close()

	c := NewClient(srv.URL, "user", "pass", false, 5*time.Second)
	_, err := c.Search(context.Background(), SearchParams{Query: "foo:bar::", Limit: 10})
	if err == nil {
		t.Fatal("expected error from Search when Graylog returns query errors, got nil")
	}
	msg := err.Error()
	if !strings.Contains(msg, "Unable to parse query: foo:bar::") {
		t.Errorf("expected error to contain Graylog description, got: %q", msg)
	}
	if strings.Contains(msg, "missing search type") {
		t.Errorf("error should not fall through to generic missing-msgs message, got: %q", msg)
	}
}

// Regression: responses over the 10 MiB read cap were silently truncated and
// then failed with an opaque "unexpected end of JSON input" parse error.
func TestOversizedResponseReturnsExplicitError(t *testing.T) {
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		w.Write(bytes.Repeat([]byte("a"), maxResponseBodySize+1)) //nolint:errcheck
	}))
	defer srv.Close()

	c := NewClient(srv.URL, "user", "pass", false, 10*time.Second)

	t.Run("GET", func(t *testing.T) {
		_, err := c.GetStreams(context.Background())
		if !errors.Is(err, ErrResponseTooLarge) {
			t.Fatalf("expected ErrResponseTooLarge, got %v", err)
		}
	})
	t.Run("POST", func(t *testing.T) {
		_, err := c.Search(context.Background(), SearchParams{Query: "*", Limit: 10})
		if !errors.Is(err, ErrResponseTooLarge) {
			t.Fatalf("expected ErrResponseTooLarge, got %v", err)
		}
	})
	t.Run("error status stays APIError", func(t *testing.T) {
		status = http.StatusInternalServerError
		_, err := c.GetStreams(context.Background())
		var apiErr *APIError
		if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusInternalServerError {
			t.Fatalf("expected *APIError with status 500, got %v", err)
		}
	})
}

// A 401 error carries the client's hint, which says which credentials Graylog
// rejected; other statuses and clients without a hint get none.
func TestUnauthorizedHint(t *testing.T) {
	const hint = "the token was rejected"
	tests := []struct {
		name     string
		status   int
		hinted   bool
		wantHint string
	}{
		{"401 with hint", http.StatusUnauthorized, true, hint},
		{"403 with hint", http.StatusForbidden, true, ""},
		{"401 without hint", http.StatusUnauthorized, false, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var gotUser string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotUser, _, _ = r.BasicAuth()
				w.WriteHeader(tt.status)
			}))
			defer srv.Close()

			c := NewClient(srv.URL, "user", "pass", false, 10*time.Second)
			if tt.hinted {
				c = c.WithUnauthorizedHint(hint)
			}
			_, err := c.GetStreams(context.Background())
			var apiErr *APIError
			if !errors.As(err, &apiErr) || apiErr.StatusCode != tt.status {
				t.Fatalf("expected *APIError with status %d, got %v", tt.status, err)
			}
			if gotUser != "user" {
				t.Errorf("Graylog got user %q, want the client's credentials", gotUser)
			}
			if apiErr.Hint != tt.wantHint {
				t.Errorf("Hint = %q, want %q", apiErr.Hint, tt.wantHint)
			}
			if shown := strings.Contains(err.Error(), hint); shown != (tt.wantHint != "") {
				t.Errorf("error %q: hint shown = %v", err, shown)
			}
		})
	}
}

// Regression: url.PathEscape keeps "." and "..", and url.JoinPath resolves them,
// so index=".." turned /api/messages/../X into a request to /api/X.
func TestGetMessageRejectsDotSegments(t *testing.T) {
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		w.Write([]byte(`{}`)) //nolint:errcheck
	}))
	defer srv.Close()

	c := NewClient(srv.URL, "user", "pass", false, 2*time.Second)
	for _, tc := range []struct{ index, id string }{
		{"..", "users"},
		{".", "users"},
		{"graylog_0", ".."},
		{"graylog_0", "."},
		// A proxy or Graylog may decode %2F, %5C or %2e, which would move the
		// request outside /api/messages again.
		{"a/../../system", "users"},
		{"graylog_0", "a/../../system"},
		{"a\\b", "users"},
		{"graylog_0", "%2e%2e"},
	} {
		if _, err := c.GetMessage(context.Background(), tc.index, tc.id); err == nil {
			t.Errorf("GetMessage(%q, %q): expected error", tc.index, tc.id)
		}
	}
	if requests != 0 {
		t.Fatalf("expected no requests to Graylog, got %d", requests)
	}
}

// TestSearchEmptyResults verifies that an empty result set (msgs present with
// zero messages) succeeds and returns an empty response — this is NOT the case
// that triggers the "missing search type" error.
func TestSearchEmptyResults(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"results": map[string]any{
				"q1": map[string]any{
					"search_types": map[string]any{
						"msgs": map[string]any{
							"total_results": 0,
							"messages":      []any{},
						},
					},
				},
			},
		})
	}))
	defer srv.Close()

	c := NewClient(srv.URL, "user", "pass", false, 5*time.Second)
	resp, err := c.Search(context.Background(), SearchParams{Query: "*", Limit: 10})
	if err != nil {
		t.Fatalf("empty results should not produce error, got: %v", err)
	}
	if resp.TotalResults != 0 {
		t.Errorf("expected total_results=0, got %d", resp.TotalResults)
	}
	if len(resp.Messages) != 0 {
		t.Errorf("expected 0 messages, got %d", len(resp.Messages))
	}
}

// CurrentUser checks credentials against GET /api/system/sessions, which
// Graylog answers 200 with is_valid=false for credentials it rejects.
func TestCurrentUser(t *testing.T) {
	tests := []struct {
		name         string
		status       int
		body         string
		wantUser     string
		wantRejected bool
		wantErr      bool
	}{
		// What Graylog 5.2 answers to an accepted token: is_valid only says
		// whether a session exists, and token requests get none.
		{name: "token accepted, no session", status: http.StatusOK, body: `{"is_valid":false,"session_id":null,"username":"jdoe"}`, wantUser: "jdoe"},
		{name: "accepted with a session", status: http.StatusOK, body: `{"is_valid":true,"session_id":"s1","username":"jdoe"}`, wantUser: "jdoe"},
		{name: "rejected with 200", status: http.StatusOK, body: `{"is_valid":false,"session_id":null,"username":null}`, wantRejected: true, wantErr: true},
		{name: "valid session without username", status: http.StatusOK, body: `{"is_valid":true,"session_id":null,"username":null}`, wantRejected: true, wantErr: true},
		{name: "rejected with 401", status: http.StatusUnauthorized, wantRejected: true, wantErr: true},
		{name: "server error", status: http.StatusInternalServerError, wantErr: true},
		{name: "not json", status: http.StatusOK, body: `<html>`, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var gotMethod, gotPath, gotUser, gotPass string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotMethod, gotPath = r.Method, r.URL.Path
				gotUser, gotPass, _ = r.BasicAuth()
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tt.status)
				w.Write([]byte(tt.body)) //nolint:errcheck
			}))
			defer srv.Close()

			user, err := NewClient(srv.URL, "graylog-token", "token", false, 5*time.Second).CurrentUser(context.Background())
			if gotMethod != http.MethodGet || gotPath != "/api/system/sessions" {
				t.Errorf("request = %s %s, want GET /api/system/sessions", gotMethod, gotPath)
			}
			if gotUser != "graylog-token" || gotPass != "token" {
				t.Errorf("Basic auth = %q:%q, want the token convention", gotUser, gotPass)
			}
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if rejected := errors.Is(err, ErrInvalidCredentials); rejected != tt.wantRejected {
				t.Errorf("errors.Is(err, ErrInvalidCredentials) = %v, want %v (err %v)", rejected, tt.wantRejected, err)
			}
			if user != tt.wantUser {
				t.Errorf("user = %q, want %q", user, tt.wantUser)
			}
		})
	}
}

// Regression: the SSRF-safe transport kept ProxyFromEnvironment, so with
// HTTP(S)_PROXY set it dialed the proxy, never the checked target, and the
// proxy fetched the caller's X-Graylog-URL, private addresses included.
func TestSSRFSafeClientIgnoresProxy(t *testing.T) {
	c := NewSSRFSafeClient(false, time.Second, func(net.IP) bool { return false })
	transport, ok := c.httpClient.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("unexpected transport type %T", c.httpClient.Transport)
	}
	if transport.Proxy != nil {
		t.Fatal("SSRF-safe transport must not use a proxy: every connection must go through the checked dialer")
	}
}
