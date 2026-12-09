package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	"github.com/n0madic/graylog-mcp/config"
	"github.com/n0madic/graylog-mcp/graylog"
	"github.com/n0madic/graylog-mcp/oauth"
)

const (
	testPublicURL     = "https://graylog-mcp.example.com"
	testGateToken     = "gate-token-0123456789"
	testUserToken     = "user-graylog-token"
	testRedirectURI   = "https://claude.ai/api/mcp/auth_callback"
	testPKCEVerifier  = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	testPKCEChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
)

// newSessionsGraylog fakes the Graylog check of a token: GET
// /api/system/sessions knows testUserToken as jdoe, and answers 401 to
// everything once revoked is set.
func newSessionsGraylog(t *testing.T) (*httptest.Server, *atomic.Bool) {
	t.Helper()
	revoked := &atomic.Bool{}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, _, _ := r.BasicAuth()
		w.Header().Set("Content-Type", "application/json")
		if revoked.Load() {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Path != "/api/system/sessions" || token != testUserToken {
			w.Write([]byte(`{"is_valid":false,"session_id":null,"username":null}`)) //nolint:errcheck
			return
		}
		// Graylog 5.2 answers an accepted token with is_valid=false: no session.
		w.Write([]byte(`{"is_valid":false,"session_id":null,"username":"jdoe"}`)) //nolint:errcheck
	}))
	t.Cleanup(ts.Close)
	return ts, revoked
}

// sessionsGraylogURL is newSessionsGraylog for tests that never revoke.
func sessionsGraylogURL(t *testing.T) string {
	t.Helper()
	ts, _ := newSessionsGraylog(t)
	return ts.URL
}

// oauthConfig returns a valid OAuth mode configuration against graylogURL.
func oauthConfig(graylogURL string, gateTokens ...string) *config.Config {
	return &config.Config{
		Transport:          "http",
		GraylogURL:         graylogURL,
		Timeout:            5 * time.Second,
		AuthTokens:         gateTokens,
		OAuthKey:           bytes.Repeat([]byte{3}, oauth.KeySize),
		PublicURL:          testPublicURL,
		OAuthRedirectHosts: []string{"claude.ai"},
		OAuthAccessTTL:     time.Hour,
		OAuthRefreshTTL:    24 * time.Hour,
	}
}

// stubMCP stands in for the MCP server in routing tests.
var stubMCP = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	io.WriteString(w, "mcp") //nolint:errcheck
})

func request(t *testing.T, h http.Handler, method, path string, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(`{}`))
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestGateMiddleware(t *testing.T) {
	h := gateMiddleware([]string{testGateToken, "second-gate-token-abcdef"})(stubMCP)
	for name, tc := range map[string]struct {
		token string
		want  int
	}{
		"missing":       {"", http.StatusForbidden},
		"wrong":         {"gate-token-0123456780", http.StatusForbidden},
		"prefix":        {testGateToken[:10], http.StatusForbidden},
		"longer":        {testGateToken + "x", http.StatusForbidden},
		"first token":   {testGateToken, http.StatusOK},
		"rotated token": {"second-gate-token-abcdef", http.StatusOK},
	} {
		t.Run(name, func(t *testing.T) {
			headers := map[string]string{}
			if tc.token != "" {
				headers[authTokenHeader] = tc.token
			}
			if rec := request(t, h, http.MethodPost, "/mcp", headers); rec.Code != tc.want {
				t.Errorf("status %d, want %d: %s", rec.Code, tc.want, rec.Body)
			}
		})
	}
}

// Every combination of the gate token, Cloudflare Access and OAuth answers
// /mcp as the mode table in the README says. Without the new settings the
// server behaves as before: no X-Auth-Token, every path reaches MCP.
func TestNewHTTPHandlerModes(t *testing.T) {
	graylogURL := sessionsGraylogURL(t)
	accessCfg := func(gateTokens ...string) *config.Config {
		return &config.Config{Transport: "http", GraylogURL: testGraylogURL, Timeout: time.Second, AuthTokens: gateTokens,
			AccessTeamDomain: "https://team.cloudflareaccess.com", AccessAUD: "aud-tag"}
	}
	bearer := map[string]string{"Authorization": "Bearer graylog-token"}
	gateAndBearer := map[string]string{"Authorization": "Bearer graylog-token", authTokenHeader: testGateToken}
	tests := []struct {
		name    string
		cfg     *config.Config
		path    string
		headers map[string]string
		want    int
	}{
		{"plain", &config.Config{Transport: "http", GraylogURL: testGraylogURL}, "/mcp", bearer, http.StatusOK},
		{"plain, any path", &config.Config{Transport: "http", GraylogURL: testGraylogURL}, "/", bearer, http.StatusOK},
		{"plain without credentials", &config.Config{Transport: "http", GraylogURL: testGraylogURL}, "/mcp", nil, http.StatusUnauthorized},
		{"plain + gate, no token", &config.Config{Transport: "http", GraylogURL: testGraylogURL, AuthTokens: []string{testGateToken}}, "/mcp", bearer, http.StatusForbidden},
		{"plain + gate", &config.Config{Transport: "http", GraylogURL: testGraylogURL, AuthTokens: []string{testGateToken}}, "/mcp", gateAndBearer, http.StatusOK},
		{"access, no jwt", accessCfg(), "/mcp", nil, http.StatusUnauthorized},
		{"access + gate, no token", accessCfg(testGateToken), "/mcp", nil, http.StatusForbidden},
		{"access + gate, no jwt", accessCfg(testGateToken), "/mcp", map[string]string{authTokenHeader: testGateToken}, http.StatusUnauthorized},
		{"oauth, no credentials", oauthConfig(graylogURL), "/mcp", nil, http.StatusUnauthorized},
		{"oauth, other path", oauthConfig(graylogURL), "/", nil, http.StatusNotFound},
		{"oauth, graylog token header", oauthConfig(graylogURL), "/mcp", map[string]string{graylogTokenHeader: testUserToken}, http.StatusOK},
		{"oauth, raw graylog token as bearer", oauthConfig(graylogURL), "/mcp", bearer, http.StatusUnauthorized},
		{"oauth, basic auth", oauthConfig(graylogURL), "/mcp", map[string]string{"Authorization": "Basic dXNlcjpwYXNz"}, http.StatusUnauthorized},
		// A rejected access token is not retried with X-Graylog-Token: the 401 starts a new sign-in.
		{"oauth, bad bearer with graylog token", oauthConfig(graylogURL), "/mcp", map[string]string{"Authorization": "Bearer forged", graylogTokenHeader: testUserToken}, http.StatusUnauthorized},
		{"oauth + gate, no token", oauthConfig(graylogURL, testGateToken), "/mcp", map[string]string{graylogTokenHeader: testUserToken}, http.StatusForbidden},
		{"oauth + gate, no credentials", oauthConfig(graylogURL, testGateToken), "/mcp", map[string]string{authTokenHeader: testGateToken}, http.StatusUnauthorized},
		{"oauth + gate, metadata without token", oauthConfig(graylogURL, testGateToken), "/.well-known/oauth-protected-resource/mcp", nil, http.StatusOK},
		{"oauth + gate, root metadata", oauthConfig(graylogURL, testGateToken), "/.well-known/oauth-protected-resource", nil, http.StatusOK},
		{"oauth + gate, server metadata", oauthConfig(graylogURL, testGateToken), oauth.MetadataPath, nil, http.StatusOK},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, err := newHTTPHandler(tt.cfg, stubMCP)
			if err != nil {
				t.Fatal(err)
			}
			method := http.MethodPost
			if strings.HasPrefix(tt.path, "/.well-known/") {
				method = http.MethodGet
			}
			rec := request(t, h, method, tt.path, tt.headers)
			if rec.Code != tt.want {
				t.Errorf("status %d, want %d: %s", rec.Code, tt.want, rec.Body)
			}
		})
	}
}

// A 401 from OAuth mode points the client at the protected resource metadata,
// which names this server as the authorization server.
func TestOAuthModeChallenge(t *testing.T) {
	h, err := newHTTPHandler(oauthConfig(sessionsGraylogURL(t)), stubMCP)
	if err != nil {
		t.Fatal(err)
	}
	const metadataURL = testPublicURL + "/.well-known/oauth-protected-resource/mcp"

	rec := request(t, h, http.MethodPost, "/mcp", nil)
	if got := rec.Header().Get("WWW-Authenticate"); got != `Bearer resource_metadata="`+metadataURL+`"` {
		t.Errorf("WWW-Authenticate = %q", got)
	}
	rec = request(t, h, http.MethodPost, "/mcp", map[string]string{"Authorization": "Bearer forged"})
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Header().Get("WWW-Authenticate"), `error="invalid_token"`) ||
		!strings.Contains(rec.Header().Get("WWW-Authenticate"), metadataURL) {
		t.Errorf("forged token: %d, WWW-Authenticate %q", rec.Code, rec.Header().Get("WWW-Authenticate"))
	}

	rec = request(t, h, http.MethodGet, "/.well-known/oauth-protected-resource/mcp", nil)
	var meta struct {
		Resource             string   `json:"resource"`
		AuthorizationServers []string `json:"authorization_servers"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &meta); err != nil {
		t.Fatal(err)
	}
	if meta.Resource != testPublicURL+"/mcp" || len(meta.AuthorizationServers) != 1 || meta.AuthorizationServers[0] != testPublicURL {
		t.Errorf("resource metadata = %+v", meta)
	}
	if rec := request(t, h, http.MethodPost, "/mcp", map[string]string{graylogTokenHeader: testUserToken, "X-Graylog-URL": "https://other.example.com"}); rec.Code != http.StatusBadRequest {
		t.Errorf("X-Graylog-URL: status %d, want 400", rec.Code)
	}
}

var signInFormRe = regexp.MustCompile(`name="request" value="([^"]+)"`)

var noRedirectClient = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

// oauthSignIn signs in through the endpoints of ts, as an MCP client and its
// user do, and returns the access token. headers go on the sign-in page
// requests only, as a browser behind Cloudflare Access would send them.
func oauthSignIn(t *testing.T, ts *httptest.Server, pageHeaders map[string]string) string {
	t.Helper()
	send := func(req *http.Request) (*http.Response, string) {
		t.Helper()
		resp, err := noRedirectClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp, string(body)
	}

	req, _ := http.NewRequest(http.MethodPost, ts.URL+oauth.RegisterPath, strings.NewReader(`{"redirect_uris":["`+testRedirectURI+`"],"client_name":"Claude"}`))
	req.Header.Set("Content-Type", "application/json")
	resp, body := send(req)
	var reg struct {
		ClientID string `json:"client_id"`
	}
	if json.Unmarshal([]byte(body), &reg); resp.StatusCode != http.StatusCreated || reg.ClientID == "" {
		t.Fatalf("register: %d %s", resp.StatusCode, body)
	}

	params := url.Values{"response_type": {"code"}, "client_id": {reg.ClientID}, "redirect_uri": {testRedirectURI},
		"state": {"s"}, "code_challenge": {testPKCEChallenge}, "code_challenge_method": {"S256"}, "resource": {testPublicURL + "/mcp"}}
	req, _ = http.NewRequest(http.MethodGet, ts.URL+oauth.AuthorizePath+"?"+params.Encode(), nil)
	for k, v := range pageHeaders {
		req.Header.Set(k, v)
	}
	resp, body = send(req)
	m := signInFormRe.FindStringSubmatch(body)
	if resp.StatusCode != http.StatusOK || m == nil {
		t.Fatalf("authorize: %d %s", resp.StatusCode, body)
	}

	form := url.Values{"request": {m[1]}, "graylog_token": {testUserToken}, "action": {"allow"}}
	req, _ = http.NewRequest(http.MethodPost, ts.URL+oauth.AuthorizePath, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for k, v := range pageHeaders {
		req.Header.Set(k, v)
	}
	resp, body = send(req)
	// The answer is a page that sends the browser back with the Refresh header.
	target, _ := strings.CutPrefix(resp.Header.Get("Refresh"), "0; url=")
	loc, _ := url.Parse(target)
	if resp.StatusCode != http.StatusOK || loc == nil || loc.Query().Get("code") == "" {
		t.Fatalf("sign-in: %d %s", resp.StatusCode, body)
	}

	form = url.Values{"grant_type": {"authorization_code"}, "code": {loc.Query().Get("code")}, "client_id": {reg.ClientID},
		"redirect_uri": {testRedirectURI}, "code_verifier": {testPKCEVerifier}}
	req, _ = http.NewRequest(http.MethodPost, ts.URL+oauth.TokenPath, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, body = send(req)
	var tok struct {
		AccessToken string `json:"access_token"`
	}
	if json.Unmarshal([]byte(body), &tok); resp.StatusCode != http.StatusOK || tok.AccessToken == "" {
		t.Fatalf("token: %d %s", resp.StatusCode, body)
	}
	return tok.AccessToken
}

// syncBuilder is an audit writer shared by the server goroutines and the test.
type syncBuilder struct {
	mu sync.Mutex
	b  strings.Builder
}

func (s *syncBuilder) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuilder) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// newWhoamiMCP returns the MCP server of the end-to-end tests: one tool asks
// Graylog whose credentials the request carries, and calls are audited.
func newWhoamiMCP(audit io.Writer) http.Handler {
	hooks := &server.Hooks{}
	hooks.AddBeforeCallTool(auditToolCall(audit))
	s := server.NewMCPServer("graylog-mcp", "test", server.WithToolCapabilities(false), server.WithHooks(hooks))
	s.AddTool(mcp.NewTool("whoami"), func(ctx context.Context, _ mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		user, err := clientFromContext(ctx).CurrentUser(ctx)
		if err != nil {
			return mcp.NewToolResultError(err.Error()), nil
		}
		return mcp.NewToolResultText("graylog user " + user), nil
	})
	return newMCPHTTPServer(s, nil)
}

const whoamiCall = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"whoami","arguments":{}}}`

// The whole OAuth mode: a client signs in through the endpoints, then calls a
// tool with the access token and the gate token, and Graylog sees the user's
// own token.
func TestOAuthModeEndToEnd(t *testing.T) {
	audit := &syncBuilder{}
	graylogServer, revoked := newSessionsGraylog(t)
	h, err := newHTTPHandler(oauthConfig(graylogServer.URL, testGateToken), newWhoamiMCP(audit))
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(h)
	defer ts.Close()

	accessToken := oauthSignIn(t, ts, nil)
	status, body := postMCP(t, ts, whoamiCall, map[string]string{"Authorization": "Bearer " + accessToken, authTokenHeader: testGateToken})
	if status != http.StatusOK || !strings.Contains(body, "graylog user jdoe") {
		t.Fatalf("tool call: %d %s", status, body)
	}
	if want := `tool call: identity="jdoe" client="Claude" graylog="oauth" tool="whoami"`; !strings.Contains(audit.String(), want) {
		t.Errorf("audit log = %q, want %q", audit.String(), want)
	}

	if status, body := postMCP(t, ts, whoamiCall, map[string]string{"Authorization": "Bearer " + accessToken}); status != http.StatusForbidden {
		t.Errorf("access token without the gate token: %d %s, want 403", status, body)
	}

	// Scripts without OAuth send their own Graylog token.
	status, body = postMCP(t, ts, whoamiCall, map[string]string{graylogTokenHeader: testUserToken, authTokenHeader: testGateToken})
	if status != http.StatusOK || !strings.Contains(body, "graylog user jdoe") {
		t.Errorf("X-Graylog-Token call: %d %s", status, body)
	}

	// A token revoked in Graylog fails the tool call with a hint to reconnect.
	revoked.Store(true)
	status, body = postMCP(t, ts, whoamiCall, map[string]string{"Authorization": "Bearer " + accessToken, authTokenHeader: testGateToken})
	if status != http.StatusOK || !strings.Contains(body, "connect again with a new Graylog token") {
		t.Errorf("tool call with a revoked token: %d %s, want the reconnect hint", status, body)
	}
}

// With Cloudflare Access too, Access guards /mcp and the sign-in page, and its
// identity at sign-in goes into the audit log; Claude calls registration and
// the token endpoint from its servers, without Access.
func TestOAuthModeWithAccess(t *testing.T) {
	audit := &syncBuilder{}
	cfg := oauthConfig(sessionsGraylogURL(t))
	srv, err := oauth.New(oauth.Config{
		PublicURL: cfg.PublicURL, RedirectHosts: cfg.OAuthRedirectHosts, AccessTTL: cfg.OAuthAccessTTL, RefreshTTL: cfg.OAuthRefreshTTL,
		Graylog: httpBaseClient(cfg), GraylogURL: cfg.GraylogURL, Key: cfg.OAuthKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	// The browser signs in to Access as the user; Claude's servers call /mcp
	// with a service token.
	v := tokenVerifier{"browser": "user@example.com", "service": "service-token:claude"}
	ts := httptest.NewServer(oauthMux(cfg, srv, httpBaseClient(cfg), v, newWhoamiMCP(audit)))
	defer ts.Close()

	for _, method := range []string{http.MethodGet, http.MethodPost} {
		if rec := request(t, ts.Config.Handler, method, oauth.AuthorizePath, nil); rec.Code != http.StatusUnauthorized {
			t.Errorf("%s sign-in page without an Access token: %d, want 401", method, rec.Code)
		}
	}
	accessToken := oauthSignIn(t, ts, map[string]string{"Cf-Access-Jwt-Assertion": "browser"})

	if status, body := postMCP(t, ts, whoamiCall, map[string]string{"Authorization": "Bearer " + accessToken}); status != http.StatusUnauthorized {
		t.Errorf("tool call without an Access token: %d %s, want 401", status, body)
	}
	status, body := postMCP(t, ts, whoamiCall, map[string]string{"Authorization": "Bearer " + accessToken, "Cf-Access-Jwt-Assertion": "service"})
	if status != http.StatusOK || !strings.Contains(body, "graylog user jdoe") {
		t.Fatalf("tool call: %d %s", status, body)
	}
	// Who signed in, and who sent this request: an access token copied to
	// someone else keeps the first, the second tells them apart.
	if want := `identity="user@example.com as jdoe" client="Claude" access="service-token:claude" graylog="oauth"`; !strings.Contains(audit.String(), want) {
		t.Errorf("audit log = %q, want %q", audit.String(), want)
	}
}

// tokenVerifier knows several Cloudflare Access tokens, each issued to the
// identity it maps to.
type tokenVerifier map[string]string

func (v tokenVerifier) Verify(_ context.Context, raw string) (string, error) {
	if identity, ok := v[raw]; ok && raw != "" {
		return identity, nil
	}
	return "", errors.New("invalid token")
}

func TestOAuthIdentity(t *testing.T) {
	if got := oauthIdentity(oauth.Grant{Username: "jdoe", ClientName: "Codex"}); got != "jdoe" {
		t.Errorf("oauthIdentity = %q", got)
	}
	if got := oauthIdentity(oauth.Grant{Username: "shared", ClientName: "Claude", Identity: "a@example.com"}); got != "a@example.com as shared" {
		t.Errorf("oauthIdentity = %q", got)
	}
}

// The client name is chosen by whoever registered the client, so the audit
// line keeps it in a field of its own: it cannot pass for an identity.
func TestAuditKeepsClientNameApart(t *testing.T) {
	var buf strings.Builder
	ctx := context.WithValue(context.Background(), identityContextKey, "mallory")
	ctx = context.WithValue(ctx, clientNameContextKey, `x) as admin@example.com (Claude`)
	ctx = context.WithValue(ctx, graylogAuthContextKey, graylogAuthOAuth)
	auditToolCall(&buf)(ctx, nil, &mcp.CallToolRequest{Params: mcp.CallToolParams{Name: "list_streams"}})
	if want := `tool call: identity="mallory" client="x) as admin@example.com (Claude" graylog="oauth" tool="list_streams"`; !strings.HasPrefix(buf.String(), want) {
		t.Errorf("audit = %q, want prefix %q", buf.String(), want)
	}
}

// A blank X-Graylog-Token is refused, not passed on as empty credentials.
func TestOAuthMiddlewareRejectsBlankGraylogToken(t *testing.T) {
	cfg := oauthConfig(testGraylogURL)
	srv, err := oauth.New(oauth.Config{PublicURL: cfg.PublicURL, AccessTTL: time.Hour, RefreshTTL: time.Hour,
		Graylog: graylog.NewClient("", "", "", false, time.Second), GraylogURL: testGraylogURL, Key: cfg.OAuthKey})
	if err != nil {
		t.Fatal(err)
	}
	var seen *graylog.Client
	h := oauthMiddleware(srv, "https://example.com/meta", testGraylogURL, graylog.NewClient("", "", "", false, time.Second))(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { seen = clientFromContext(r.Context()) }))
	if rec := request(t, h, http.MethodPost, "/mcp", map[string]string{graylogTokenHeader: "  "}); rec.Code != http.StatusBadRequest {
		t.Errorf("status %d, want 400", rec.Code)
	}
	if seen != nil {
		t.Error("a blank X-Graylog-Token reached the MCP server")
	}
}

// A path with an encoded newline cannot add a line, such as a forged tool
// call, to the log of refused requests.
func TestLogRejectionQuotesPath(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet,
		"/x%0Atool%20call:%20identity=%22ceo@example.com%22%20graylog=%22service-account%22%0A", nil)
	var buf strings.Builder
	logRejection(&buf, "gate", req, "missing or wrong "+authTokenHeader)
	if got := strings.Count(buf.String(), "\n"); got != 1 || !strings.HasPrefix(buf.String(), "gate: rejected GET \"/x\\ntool call:") {
		t.Errorf("log = %q, want one line with the path quoted", buf.String())
	}
}

// oauthAuthHandler is next behind the checks of OAuth mode with a gate token.
func oauthAuthHandler(t *testing.T, next http.Handler) http.Handler {
	t.Helper()
	h, err := newHTTPHandler(oauthConfig(testGraylogURL, testGateToken), next)
	if err != nil {
		t.Fatal(err)
	}
	return h
}
