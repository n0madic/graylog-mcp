package oauth

import (
	"bytes"
	"encoding/json"
	"html"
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

	"github.com/n0madic/graylog-mcp/graylog"
)

const (
	testIssuer      = "https://graylog-mcp.example.com"
	testRedirectURI = "https://claude.ai/api/mcp/auth_callback"
	testGoodToken   = "good-graylog-token"
	// RFC 7636 appendix B.
	testVerifier  = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	testChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
)

// fakeGraylog answers GET /api/system/sessions for the tokens it knows.
type fakeGraylog struct {
	mu    sync.Mutex
	users map[string]string // token -> username
	down  bool
}

func (f *fakeGraylog) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.URL.Path != "/api/system/sessions" {
		http.NotFound(w, r)
		return
	}
	if f.down {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	token, pass, _ := r.BasicAuth()
	username, ok := f.users[token]
	w.Header().Set("Content-Type", "application/json")
	if pass != "token" || !ok {
		w.Write([]byte(`{"is_valid":false,"session_id":null,"username":null}`)) //nolint:errcheck
		return
	}
	// Graylog 5.2 answers an accepted token with is_valid=false: no session.
	json.NewEncoder(w).Encode(map[string]any{"is_valid": false, "session_id": nil, "username": username}) //nolint:errcheck
}

func (f *fakeGraylog) set(fn func(*fakeGraylog)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(f)
}

// syncBuffer is a log writer the server goroutines and the test share.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type testEnv struct {
	srv     *Server
	ts      *httptest.Server
	graylog *fakeGraylog
	log     *syncBuffer
	clock   *atomic.Int64 // offset from the real time, in nanoseconds
}

// advance moves the server's clock forward.
func (e *testEnv) advance(d time.Duration) { e.clock.Add(int64(d)) }

// newTestEnv starts a Server; wrap, when set, sits in front of it.
func newTestEnv(t *testing.T, wrap func(http.Handler) http.Handler) *testEnv {
	t.Helper()
	fg := &fakeGraylog{users: map[string]string{testGoodToken: "jdoe"}}
	gl := httptest.NewServer(fg)
	t.Cleanup(gl.Close)
	log := &syncBuffer{}
	srv, err := New(Config{
		PublicURL:     testIssuer + "/",
		RedirectHosts: []string{"claude.ai", "claude.com"},
		AccessTTL:     time.Hour,
		RefreshTTL:    30 * 24 * time.Hour,
		Graylog:       graylog.NewClient("", "", "", false, 5*time.Second),
		GraylogURL:    gl.URL,
		Key:           bytes.Repeat([]byte{9}, KeySize),
		Log:           log,
	})
	if err != nil {
		t.Fatal(err)
	}
	clock := &atomic.Int64{}
	srv.now = func() time.Time { return time.Now().Add(time.Duration(clock.Load())) }
	var h http.Handler = srv
	if wrap != nil {
		h = wrap(srv)
	}
	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)
	return &testEnv{srv: srv, ts: ts, graylog: fg, log: log, clock: clock}
}

// noRedirect returns redirects instead of following them.
var noRedirect = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func do(t *testing.T, req *http.Request) (*http.Response, string) {
	t.Helper()
	resp, err := noRedirect.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp, string(body)
}

func (e *testEnv) postJSON(t *testing.T, path, body string) (*http.Response, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, e.ts.URL+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp, raw := do(t, req)
	var out map[string]any
	json.Unmarshal([]byte(raw), &out) //nolint:errcheck
	return resp, out
}

func (e *testEnv) postForm(t *testing.T, path string, form url.Values) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, e.ts.URL+path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return do(t, req)
}

func (e *testEnv) token(t *testing.T, form url.Values) (int, map[string]any) {
	t.Helper()
	resp, raw := e.postForm(t, TokenPath, form)
	var out map[string]any
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		t.Fatalf("token endpoint answered %d with non-JSON %q", resp.StatusCode, raw)
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Errorf("token response Cache-Control = %q, want no-store", cc)
	}
	return resp.StatusCode, out
}

func (e *testEnv) register(t *testing.T, redirectURIs ...string) string {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"redirect_uris": redirectURIs, "client_name": "Claude", "token_endpoint_auth_method": "none"})
	resp, out := e.postJSON(t, RegisterPath, string(body))
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("register: %d %v", resp.StatusCode, out)
	}
	return out["client_id"].(string)
}

func authorizeParams(clientID, redirectURI string) url.Values {
	return url.Values{
		"response_type":         {"code"},
		"client_id":             {clientID},
		"redirect_uri":          {redirectURI},
		"state":                 {"state-123"},
		"code_challenge":        {testChallenge},
		"code_challenge_method": {"S256"},
		"resource":              {testIssuer + "/mcp"},
	}
}

func (e *testEnv) authorize(t *testing.T, params url.Values) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, e.ts.URL+AuthorizePath+"?"+params.Encode(), nil)
	return do(t, req)
}

var (
	formRequestRe = regexp.MustCompile(`name="request" value="([^"]+)"`)
	hrefRe        = regexp.MustCompile(`href="([^"]+)"`)
)

// formRequest returns the sealed request of the sign-in form in page.
func formRequest(t *testing.T, page string) string {
	t.Helper()
	m := formRequestRe.FindStringSubmatch(page)
	if m == nil {
		t.Fatalf("no sign-in form in page:\n%s", page)
	}
	return m[1]
}

// signIn opens the sign-in form and posts graylogToken; it returns the redirect.
func (e *testEnv) signIn(t *testing.T, clientID, redirectURI, graylogToken string) *url.URL {
	t.Helper()
	resp, page := e.authorize(t, authorizeParams(clientID, redirectURI))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("authorize: %d\n%s", resp.StatusCode, page)
	}
	resp, page = e.postForm(t, AuthorizePath, url.Values{"request": {formRequest(t, page)}, "graylog_token": {graylogToken}, "action": {"allow"}})
	return returnURL(t, resp, page)
}

// returnURL checks that resp answers the sign-in form with a page that sends
// the browser back to the client, and returns where. A redirect would make the
// browser apply the page's CSP form-action to the client's own redirects.
func returnURL(t *testing.T, resp *http.Response, page string) *url.URL {
	t.Helper()
	target, ok := strings.CutPrefix(resp.Header.Get("Refresh"), "0; url=")
	if resp.StatusCode != http.StatusOK || !ok || resp.Header.Get("Location") != "" {
		t.Fatalf("sign-in: %d, Refresh %q, Location %q; want 200 with Refresh\n%s",
			resp.StatusCode, resp.Header.Get("Refresh"), resp.Header.Get("Location"), page)
	}
	if m := hrefRe.FindStringSubmatch(page); m == nil || html.UnescapeString(m[1]) != target {
		t.Errorf("the page has no link to %s:\n%s", target, page)
	}
	if csp := resp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "form-action 'none'") {
		t.Errorf("return page CSP = %q", csp)
	}
	u, err := url.Parse(target)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func (e *testEnv) exchange(t *testing.T, clientID, code string) (int, map[string]any) {
	t.Helper()
	return e.token(t, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"client_id":     {clientID},
		"redirect_uri":  {testRedirectURI},
		"code_verifier": {testVerifier},
	})
}

// fullSignIn registers a client and signs in; it returns the client ID and
// the token response.
func (e *testEnv) fullSignIn(t *testing.T) (string, map[string]any) {
	t.Helper()
	clientID := e.register(t, testRedirectURI)
	loc := e.signIn(t, clientID, testRedirectURI, testGoodToken)
	status, out := e.exchange(t, clientID, loc.Query().Get("code"))
	if status != http.StatusOK {
		t.Fatalf("code exchange: %d %v", status, out)
	}
	return clientID, out
}

func TestMetadata(t *testing.T) {
	e := newTestEnv(t, nil)
	req, _ := http.NewRequest(http.MethodGet, e.ts.URL+MetadataPath, nil)
	resp, raw := do(t, req)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"issuer":                 testIssuer,
		"authorization_endpoint": testIssuer + AuthorizePath,
		"token_endpoint":         testIssuer + TokenPath,
		"registration_endpoint":  testIssuer + RegisterPath,
		"authorization_response_iss_parameter_supported": true,
	}
	for k, v := range want {
		if m[k] != v {
			t.Errorf("%s = %v, want %v", k, m[k], v)
		}
	}
	for k, v := range map[string]string{"code_challenge_methods_supported": "S256", "token_endpoint_auth_methods_supported": "none"} {
		if list, _ := m[k].([]any); len(list) != 1 || list[0] != v {
			t.Errorf("%s = %v, want [%s]", k, m[k], v)
		}
	}
	// Advertising client ID metadata documents would make clients send URLs
	// the server would have to fetch: they must fall back to registration.
	if _, ok := m["client_id_metadata_document_supported"]; ok {
		t.Error("metadata advertises client ID metadata documents")
	}
}

func TestRegister(t *testing.T) {
	e := newTestEnv(t, nil)
	resp, out := e.postJSON(t, RegisterPath, `{"redirect_uris":["https://claude.ai/api/mcp/auth_callback","http://127.0.0.1:4321/callback"],"client_name":" Codex\n","token_endpoint_auth_method":"client_secret_basic"}`)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("status %d: %v", resp.StatusCode, out)
	}
	if out["client_id"] == "" || out["client_secret"] != nil {
		t.Errorf("want a client ID without a secret, got %v", out)
	}
	if out["token_endpoint_auth_method"] != "none" || out["client_name"] != "Codex" {
		t.Errorf("registration = %v", out)
	}

	for name, body := range map[string]string{
		"not json":         `redirect_uris=x`,
		"no redirect uris": `{"client_name":"x"}`,
		"foreign host":     `{"redirect_uris":["https://evil.example.com/cb"]}`,
		"one bad of two":   `{"redirect_uris":["https://claude.ai/cb","http://10.0.0.1/cb"]}`,
		"too many":         `{"redirect_uris":["https://claude.ai/1","https://claude.ai/2","https://claude.ai/3","https://claude.ai/4","https://claude.ai/5","https://claude.ai/6","https://claude.ai/7","https://claude.ai/8","https://claude.ai/9","https://claude.ai/10","https://claude.ai/11"]}`,
		"oversized body":   `{"client_name":"` + strings.Repeat("x", maxBodySize) + `"}`,
		"client id too large": func() string {
			uris := make([]string, 8)
			for i := range uris {
				uris[i] = "https://claude.ai/" + strings.Repeat(string(rune('a'+i)), 480)
			}
			body, _ := json.Marshal(map[string]any{"redirect_uris": uris})
			return string(body)
		}(),
	} {
		t.Run(name, func(t *testing.T) {
			resp, out := e.postJSON(t, RegisterPath, body)
			if resp.StatusCode != http.StatusBadRequest || out["error"] == nil {
				t.Errorf("status %d: %v, want 400 with an OAuth error", resp.StatusCode, out)
			}
		})
	}
}

func TestEndpointMethods(t *testing.T) {
	e := newTestEnv(t, nil)
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, RegisterPath},
		{http.MethodGet, TokenPath},
		{http.MethodPost, MetadataPath},
		{http.MethodDelete, AuthorizePath},
	} {
		req, _ := http.NewRequest(tc.method, e.ts.URL+tc.path, nil)
		if resp, _ := do(t, req); resp.StatusCode != http.StatusMethodNotAllowed {
			t.Errorf("%s %s: status %d, want 405", tc.method, tc.path, resp.StatusCode)
		}
	}
	req, _ := http.NewRequest(http.MethodGet, e.ts.URL+"/oauth/other", nil)
	if resp, _ := do(t, req); resp.StatusCode != http.StatusNotFound {
		t.Errorf("unknown path: status %d, want 404", resp.StatusCode)
	}
}

func TestFullFlow(t *testing.T) {
	e := newTestEnv(t, nil)
	clientID := e.register(t, testRedirectURI)

	resp, page := e.authorize(t, authorizeParams(clientID, testRedirectURI))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("authorize: %d\n%s", resp.StatusCode, page)
	}
	h := resp.Header
	if h.Get("X-Frame-Options") != "DENY" || h.Get("Cache-Control") != "no-store" ||
		!strings.Contains(h.Get("Content-Security-Policy"), "frame-ancestors 'none'") ||
		!strings.HasSuffix(h.Get("Content-Security-Policy"), "form-action 'self'") {
		t.Errorf("sign-in page headers: %v", h)
	}
	if !strings.Contains(page, "Connect Claude to Graylog") || !strings.Contains(page, "claude.ai") {
		t.Errorf("sign-in page does not name the client and its host:\n%s", page)
	}

	resp, page = e.postForm(t, AuthorizePath, url.Values{"request": {formRequest(t, page)}, "graylog_token": {" " + testGoodToken + "\n"}, "action": {"allow"}})
	loc := returnURL(t, resp, page)
	if got := loc.Scheme + "://" + loc.Host + loc.Path; got != testRedirectURI {
		t.Errorf("redirect to %s, want %s", got, testRedirectURI)
	}
	q := loc.Query()
	if q.Get("state") != "state-123" || q.Get("iss") != testIssuer || q.Get("code") == "" {
		t.Errorf("redirect query = %v", q)
	}
	if strings.Contains(page, testGoodToken) || strings.Contains(loc.String(), testGoodToken) {
		t.Error("the return page reveals the Graylog token")
	}
	if !strings.Contains(e.log.String(), `oauth: sign-in graylog_user="jdoe" client="Claude"`) {
		t.Errorf("no sign-in log line: %q", e.log.String())
	}

	status, tok := e.exchange(t, clientID, q.Get("code"))
	if status != http.StatusOK {
		t.Fatalf("code exchange: %d %v", status, tok)
	}
	if tok["token_type"] != "Bearer" || tok["expires_in"] != float64(3600) || tok["refresh_token"] == "" {
		t.Errorf("token response = %v", tok)
	}
	access := tok["access_token"].(string)
	if strings.Contains(access, testGoodToken) {
		t.Error("the access token shows the Graylog token in clear")
	}
	g, err := e.srv.VerifyAccessToken(access)
	if err != nil {
		t.Fatalf("VerifyAccessToken: %v", err)
	}
	if g.GraylogToken != testGoodToken || g.Username != "jdoe" || g.ClientName != "Claude" || g.Identity != "" {
		t.Errorf("grant = %+v", g)
	}

	// Refresh rotates the refresh token; Graylog may rename the user.
	e.graylog.set(func(f *fakeGraylog) { f.users[testGoodToken] = "john.doe" })
	refresh := tok["refresh_token"].(string)
	status, tok2 := e.token(t, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}, "client_id": {clientID}})
	if status != http.StatusOK {
		t.Fatalf("refresh: %d %v", status, tok2)
	}
	if tok2["refresh_token"] == refresh || tok2["access_token"] == access {
		t.Error("refresh did not issue new tokens")
	}
	if g, _ := e.srv.VerifyAccessToken(tok2["access_token"].(string)); g.Username != "john.doe" {
		t.Errorf("refreshed grant username = %q, want the current Graylog name", g.Username)
	}

	// A token revoked in Graylog ends the sign-in at the next refresh.
	e.graylog.set(func(f *fakeGraylog) { delete(f.users, testGoodToken) })
	status, out := e.token(t, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok2["refresh_token"].(string)}, "client_id": {clientID}})
	if status != http.StatusBadRequest || out["error"] != "invalid_grant" {
		t.Errorf("refresh after revocation: %d %v, want invalid_grant", status, out)
	}
}

// Graylog being down is not a reason to end the sign-in: the client retries.
func TestRefreshWhileGraylogDown(t *testing.T) {
	e := newTestEnv(t, nil)
	clientID, tok := e.fullSignIn(t)
	e.graylog.set(func(f *fakeGraylog) { f.down = true })
	status, out := e.token(t, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok["refresh_token"].(string)}, "client_id": {clientID}})
	if status != http.StatusServiceUnavailable || out["error"] == "invalid_grant" {
		t.Errorf("refresh with Graylog down: %d %v, want 503 without invalid_grant", status, out)
	}
}

// The sign-in ends RefreshTTL after it happened, however often it is refreshed.
func TestSignInExpiresAbsolutely(t *testing.T) {
	e := newTestEnv(t, nil)
	clientID, tok := e.fullSignIn(t)
	refresh := tok["refresh_token"].(string)
	for range 3 {
		e.advance(9 * 24 * time.Hour)
		status, out := e.token(t, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}, "client_id": {clientID}})
		if status != http.StatusOK {
			t.Fatalf("refresh: %d %v", status, out)
		}
		refresh = out["refresh_token"].(string)
	}
	// Half an hour before the 30-day sign-in ends, the access token must not
	// outlive it.
	e.advance(3*24*time.Hour - 30*time.Minute)
	status, out := e.token(t, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}, "client_id": {clientID}})
	if status != http.StatusOK {
		t.Fatalf("refresh: %d %v", status, out)
	}
	if exp := out["expires_in"].(float64); exp > 1800 || exp < 1700 {
		t.Errorf("expires_in = %v half an hour before the end of the sign-in, want about 1800", exp)
	}
	e.advance(30 * time.Minute)
	if status, out := e.token(t, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {out["refresh_token"].(string)}, "client_id": {clientID}}); status != http.StatusBadRequest || out["error"] != "invalid_grant" {
		t.Errorf("refresh after 30 days: %d %v, want invalid_grant", status, out)
	}
}

func TestVerifyAccessTokenRejects(t *testing.T) {
	e := newTestEnv(t, nil)
	_, tok := e.fullSignIn(t)
	if _, err := e.srv.VerifyAccessToken(tok["refresh_token"].(string)); err == nil {
		t.Error("a refresh token was accepted as an access token")
	}
	if _, err := e.srv.VerifyAccessToken(testGoodToken); err == nil {
		t.Error("a raw Graylog token was accepted as an access token")
	}
	// The expiry is rounded up to a whole second.
	e.advance(time.Hour + time.Second)
	if _, err := e.srv.VerifyAccessToken(tok["access_token"].(string)); err == nil {
		t.Error("an expired access token was accepted")
	}
}

func TestSignInRejectsGraylogToken(t *testing.T) {
	e := newTestEnv(t, nil)
	clientID := e.register(t, testRedirectURI)
	_, page := e.authorize(t, authorizeParams(clientID, testRedirectURI))
	request := formRequest(t, page)

	for _, tc := range []struct {
		name, token string
		down        bool
		status      int
		message     string
	}{
		{"empty", "  ", false, http.StatusBadRequest, "Paste a Graylog access token"},
		// 400, not 401: a 401 must carry WWW-Authenticate (RFC 9110).
		{"rejected", "wrong-token", false, http.StatusBadRequest, "Graylog did not accept this token"},
		{"graylog down", testGoodToken, true, http.StatusBadGateway, "could not reach Graylog"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e.graylog.set(func(f *fakeGraylog) { f.down = tc.down })
			resp, page := e.postForm(t, AuthorizePath, url.Values{"request": {request}, "graylog_token": {tc.token}, "action": {"allow"}})
			if resp.StatusCode != tc.status || resp.Header.Get("Location") != "" {
				t.Fatalf("status %d, Location %q; want %d and the form again", resp.StatusCode, resp.Header.Get("Location"), tc.status)
			}
			if !strings.Contains(page, tc.message) || formRequest(t, page) != request {
				t.Errorf("page does not show %q with the same form:\n%s", tc.message, page)
			}
		})
	}
}

func TestSignInCancel(t *testing.T) {
	e := newTestEnv(t, nil)
	clientID := e.register(t, testRedirectURI)
	_, page := e.authorize(t, authorizeParams(clientID, testRedirectURI))
	resp, page := e.postForm(t, AuthorizePath, url.Values{"request": {formRequest(t, page)}, "action": {"deny"}})
	loc := returnURL(t, resp, page)
	if loc.Query().Get("error") != "access_denied" || loc.Query().Get("state") != "state-123" || loc.Query().Get("iss") != testIssuer {
		t.Errorf("cancel returns to %s, want access_denied", loc)
	}
}

func TestSignInExpiredForm(t *testing.T) {
	e := newTestEnv(t, nil)
	clientID := e.register(t, testRedirectURI)
	_, page := e.authorize(t, authorizeParams(clientID, testRedirectURI))
	e.advance(requestTTL)
	resp, page := e.postForm(t, AuthorizePath, url.Values{"request": {formRequest(t, page)}, "graylog_token": {testGoodToken}})
	if resp.StatusCode != http.StatusBadRequest || resp.Header.Get("Location") != "" || !strings.Contains(page, "expired") {
		t.Errorf("expired form: %d %q\n%s", resp.StatusCode, resp.Header.Get("Location"), page)
	}
	if !strings.Contains(resp.Header.Get("Content-Security-Policy"), "form-action 'none'") {
		t.Errorf("error page CSP = %q", resp.Header.Get("Content-Security-Policy"))
	}
}

// Requests with an unknown client or redirect URI end on the server's page;
// once the redirect URI is trusted, errors go back to the client.
func TestAuthorizeRequestErrors(t *testing.T) {
	e := newTestEnv(t, nil)
	clientID := e.register(t, testRedirectURI, "http://127.0.0.1/callback")
	otherClient := newTestEnv(t, nil).register(t, testRedirectURI) // sealed with the same key, other server instance

	pageErrors := map[string]url.Values{
		"unknown client":          {"client_id": {"not-a-client"}},
		"unregistered redirect":   {"redirect_uri": {"https://claude.com/api/mcp/auth_callback"}},
		"missing redirect of two": {"redirect_uri": {""}},
	}
	for name, override := range pageErrors {
		t.Run(name, func(t *testing.T) {
			params := authorizeParams(clientID, testRedirectURI)
			for k, v := range override {
				params[k] = v
			}
			resp, page := e.authorize(t, params)
			if resp.StatusCode != http.StatusBadRequest || resp.Header.Get("Location") != "" || !strings.Contains(page, "Cannot sign in") {
				t.Errorf("status %d, Location %q; want 400 on the server's page", resp.StatusCode, resp.Header.Get("Location"))
			}
		})
	}

	redirectErrors := map[string]struct {
		override url.Values
		code     string
	}{
		"response type token": {url.Values{"response_type": {"token"}}, "unsupported_response_type"},
		"no code challenge":   {url.Values{"code_challenge": {""}}, "invalid_request"},
		"plain pkce":          {url.Values{"code_challenge_method": {"plain"}}, "invalid_request"},
		"no pkce method":      {url.Values{"code_challenge_method": {""}}, "invalid_request"},
		"other resource":      {url.Values{"resource": {"https://other.example.com/mcp"}}, "invalid_target"},
		"state too long":      {url.Values{"state": {strings.Repeat("s", maxStateLength+1)}}, "invalid_request"},
	}
	for name, tc := range redirectErrors {
		t.Run(name, func(t *testing.T) {
			params := authorizeParams(clientID, testRedirectURI)
			for k, v := range tc.override {
				params[k] = v
			}
			resp, _ := e.authorize(t, params)
			loc, _ := url.Parse(resp.Header.Get("Location"))
			if resp.StatusCode != http.StatusFound || loc.Query().Get("error") != tc.code || loc.Query().Get("iss") != testIssuer {
				t.Errorf("status %d, Location %s; want a redirect with error=%s", resp.StatusCode, loc, tc.code)
			}
		})
	}

	accepted := map[string]url.Values{
		"loopback on another port": {"redirect_uri": {"http://127.0.0.1:53682/callback"}},
		"resource is the origin":   {"resource": {testIssuer}},
		"no resource":              {"resource": nil},
		"client of a replica":      {"client_id": {otherClient}},
	}
	for name, override := range accepted {
		t.Run(name, func(t *testing.T) {
			params := authorizeParams(clientID, testRedirectURI)
			for k, v := range override {
				if v == nil {
					delete(params, k)
				} else {
					params[k] = v
				}
			}
			if resp, page := e.authorize(t, params); resp.StatusCode != http.StatusOK {
				t.Errorf("status %d\n%s", resp.StatusCode, page)
			}
		})
	}
}

func TestTokenRejects(t *testing.T) {
	e := newTestEnv(t, nil)
	clientID := e.register(t, testRedirectURI)
	otherClient := e.register(t, testRedirectURI)
	code := func() string { return e.signIn(t, clientID, testRedirectURI, testGoodToken).Query().Get("code") }
	_, tok := e.exchange(t, clientID, code())

	tests := []struct {
		name   string
		form   url.Values
		status int
		error  string
	}{
		{"wrong verifier", url.Values{"grant_type": {"authorization_code"}, "code": {code()}, "client_id": {clientID}, "code_verifier": {strings.Repeat("v", 43)}}, 400, "invalid_grant"},
		{"no verifier", url.Values{"grant_type": {"authorization_code"}, "code": {code()}, "client_id": {clientID}}, 400, "invalid_grant"},
		{"code of another client", url.Values{"grant_type": {"authorization_code"}, "code": {code()}, "client_id": {otherClient}, "code_verifier": {testVerifier}}, 400, "invalid_grant"},
		{"other redirect uri", url.Values{"grant_type": {"authorization_code"}, "code": {code()}, "client_id": {clientID}, "code_verifier": {testVerifier}, "redirect_uri": {"https://claude.ai/other"}}, 400, "invalid_grant"},
		{"refresh token as code", url.Values{"grant_type": {"authorization_code"}, "code": {tok["refresh_token"].(string)}, "client_id": {clientID}, "code_verifier": {testVerifier}}, 400, "invalid_grant"},
		{"access token as refresh", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok["access_token"].(string)}, "client_id": {clientID}}, 400, "invalid_grant"},
		{"refresh of another client", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok["refresh_token"].(string)}, "client_id": {otherClient}}, 400, "invalid_grant"},
		{"no client id", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok["refresh_token"].(string)}}, 401, "invalid_client"},
		{"unknown client id", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok["refresh_token"].(string)}, "client_id": {"x"}}, 401, "invalid_client"},
		{"client credentials grant", url.Values{"grant_type": {"client_credentials"}, "client_id": {clientID}}, 400, "unsupported_grant_type"},
		{"foreign resource", url.Values{"grant_type": {"authorization_code"}, "code": {code()}, "client_id": {clientID}, "code_verifier": {testVerifier}, "resource": {"https://other.example.com/mcp"}}, 400, "invalid_target"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			status, out := e.token(t, tt.form)
			if status != tt.status || out["error"] != tt.error {
				t.Errorf("%d %v, want %d %s", status, out, tt.status, tt.error)
			}
		})
	}

	t.Run("expired code", func(t *testing.T) {
		c := code()
		e.advance(codeTTL)
		defer e.advance(-codeTTL)
		if status, out := e.exchange(t, clientID, c); status != 400 || out["error"] != "invalid_grant" {
			t.Errorf("%d %v, want invalid_grant", status, out)
		}
	})

	t.Run("json body", func(t *testing.T) {
		req, _ := http.NewRequest(http.MethodPost, e.ts.URL+TokenPath, strings.NewReader(`{"grant_type":"refresh_token"}`))
		req.Header.Set("Content-Type", "application/json")
		resp, raw := do(t, req)
		if resp.StatusCode != http.StatusBadRequest || !strings.Contains(raw, "invalid_request") {
			t.Errorf("%d %s, want invalid_request", resp.StatusCode, raw)
		}
	})
}

// Behind Cloudflare Access the identity in the request context is kept with
// the sign-in for the audit log.
func TestSignInKeepsAccessIdentity(t *testing.T) {
	e := newTestEnv(t, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(w, r.WithContext(WithIdentity(r.Context(), "user@example.com")))
		})
	})
	clientID := e.register(t, testRedirectURI)
	resp, page := e.authorize(t, authorizeParams(clientID, testRedirectURI))
	if resp.StatusCode != http.StatusOK || !strings.Contains(page, "Signed in to Cloudflare Access as user@example.com") {
		t.Errorf("sign-in page does not show the Access identity:\n%s", page)
	}
	_, tok := e.fullSignIn(t)
	g, err := e.srv.VerifyAccessToken(tok["access_token"].(string))
	if err != nil {
		t.Fatal(err)
	}
	if g.Identity != "user@example.com" {
		t.Errorf("grant identity = %q", g.Identity)
	}
}

// The client name comes from anyone who registers: the page must escape it.
func TestSignInPageEscapesClientName(t *testing.T) {
	e := newTestEnv(t, nil)
	resp, out := e.postJSON(t, RegisterPath, `{"redirect_uris":["`+testRedirectURI+`"],"client_name":"<script>alert(1)</script>"}`)
	if resp.StatusCode != http.StatusCreated {
		t.Fatal(out)
	}
	_, page := e.authorize(t, authorizeParams(out["client_id"].(string), testRedirectURI))
	if strings.Contains(page, "<script>") {
		t.Errorf("client name not escaped:\n%s", page)
	}
}

// The longest redirect URI and state the server accepts still fit in the
// client ID, the sign-in form, the code and the tokens.
func TestLongestRedirectURIAndState(t *testing.T) {
	e := newTestEnv(t, nil)
	redirectURI := "https://claude.ai/" + strings.Repeat("a&<", (maxRedirectURILength-len("https://claude.ai/"))/3)
	clientID := e.register(t, redirectURI)
	params := authorizeParams(clientID, redirectURI)
	params.Set("state", strings.Repeat("s", maxStateLength))
	resp, page := e.authorize(t, params)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("authorize: %d\n%s", resp.StatusCode, page)
	}
	resp, page = e.postForm(t, AuthorizePath, url.Values{"request": {formRequest(t, page)}, "graylog_token": {testGoodToken}, "action": {"allow"}})
	loc := returnURL(t, resp, page)
	status, out := e.token(t, url.Values{"grant_type": {"authorization_code"}, "code": {loc.Query().Get("code")},
		"client_id": {clientID}, "redirect_uri": {redirectURI}, "code_verifier": {testVerifier}})
	if status != http.StatusOK {
		t.Fatalf("code exchange: %d %v", status, out)
	}
	// The tokens carry the redirect URI too.
	status, out = e.token(t, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {out["refresh_token"].(string)}, "client_id": {clientID}})
	if status != http.StatusOK {
		t.Errorf("refresh: %d %v", status, out)
	}
}

// A token request may name this server as the resource (RFC 8707).
func TestTokenAcceptsOwnResource(t *testing.T) {
	e := newTestEnv(t, nil)
	clientID := e.register(t, testRedirectURI)
	code := e.signIn(t, clientID, testRedirectURI, testGoodToken).Query().Get("code")
	status, out := e.token(t, url.Values{"grant_type": {"authorization_code"}, "code": {code}, "client_id": {clientID},
		"code_verifier": {testVerifier}, "resource": {testIssuer + "/mcp"}})
	if status != http.StatusOK {
		t.Errorf("%d %v, want tokens", status, out)
	}
}

// An authorization request may leave out redirect_uri when the client
// registered only one.
func TestAuthorizeDefaultsToOnlyRedirectURI(t *testing.T) {
	e := newTestEnv(t, nil)
	clientID := e.register(t, testRedirectURI)
	params := authorizeParams(clientID, testRedirectURI)
	params.Del("redirect_uri")
	resp, page := e.authorize(t, params)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("authorize: %d\n%s", resp.StatusCode, page)
	}
	resp, page = e.postForm(t, AuthorizePath, url.Values{"request": {formRequest(t, page)}, "action": {"deny"}})
	if loc := returnURL(t, resp, page).String(); !strings.HasPrefix(loc, testRedirectURI+"?") {
		t.Errorf("returns to %q, want the registered redirect URI", loc)
	}
}

// A redirect host removed from RedirectHosts stops working at once: client IDs
// registered before never expire and carry their redirect URIs, so the
// authorization request and the sign-in check them against the current list,
// and so do the token endpoint and VerifyAccessToken for sign-ins made before.
func TestRedirectHostNoLongerAllowed(t *testing.T) {
	e := newTestEnv(t, nil)
	const removed = "https://claude.com/api/mcp/auth_callback"
	clientID := e.register(t, removed)
	_, page := e.authorize(t, authorizeParams(clientID, removed))
	request := formRequest(t, page)

	// Before the removal: a full sign-in, and a code not exchanged yet.
	exchange := func(code string) (int, map[string]any) {
		return e.token(t, url.Values{"grant_type": {"authorization_code"}, "code": {code},
			"client_id": {clientID}, "redirect_uri": {removed}, "code_verifier": {testVerifier}})
	}
	status, tok := exchange(e.signIn(t, clientID, removed, testGoodToken).Query().Get("code"))
	if status != http.StatusOK {
		t.Fatalf("code exchange before the removal: %d %v", status, tok)
	}
	pendingCode := e.signIn(t, clientID, removed, testGoodToken).Query().Get("code")

	e.srv.cfg.RedirectHosts = []string{"claude.ai"}
	resp, page := e.authorize(t, authorizeParams(clientID, removed))
	if resp.StatusCode != http.StatusBadRequest || resp.Header.Get("Location") != "" || !strings.Contains(page, "no longer allows") {
		t.Errorf("authorize: %d, Location %q; want 400 on the server's page\n%s", resp.StatusCode, resp.Header.Get("Location"), page)
	}
	resp, page = e.postForm(t, AuthorizePath, url.Values{"request": {request}, "graylog_token": {testGoodToken}, "action": {"allow"}})
	if resp.StatusCode != http.StatusBadRequest || resp.Header.Get("Refresh") != "" || !strings.Contains(page, "no longer allows") {
		t.Errorf("sign-in with an earlier form: %d, Refresh %q; want 400 on the server's page\n%s", resp.StatusCode, resp.Header.Get("Refresh"), page)
	}

	if status, out := exchange(pendingCode); status != http.StatusBadRequest || out["error"] != "invalid_grant" {
		t.Errorf("code exchange after the removal: %d %v, want invalid_grant", status, out)
	}
	status, out := e.token(t, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok["refresh_token"].(string)}, "client_id": {clientID}})
	if status != http.StatusBadRequest || out["error"] != "invalid_grant" {
		t.Errorf("refresh after the removal: %d %v, want invalid_grant", status, out)
	}
	if _, err := e.srv.VerifyAccessToken(tok["access_token"].(string)); err == nil {
		t.Error("an access token for a removed redirect host was accepted")
	}
	if !strings.Contains(e.log.String(), "oauth: tokens refused: the redirect URI is no longer allowed") {
		t.Errorf("no log line for the refused tokens: %q", e.log.String())
	}
}

// Grants sealed before they carried their redirect URI cannot be checked
// against the current redirect hosts: they are refused, and the user signs in
// again once.
func TestGrantWithoutRedirectURIRefused(t *testing.T) {
	e := newTestEnv(t, nil)
	clientID := e.register(t, testRedirectURI)
	legacy := Grant{GraylogToken: testGoodToken, Username: "jdoe", ClientName: "Claude", AuthTime: e.srv.now().Unix()}

	refresh, err := e.srv.sealer.Seal(purposeRefresh, refreshGrant{Grant: legacy, Client: clientHash(clientID)}, e.srv.now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	status, out := e.token(t, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}, "client_id": {clientID}})
	if status != http.StatusBadRequest || out["error"] != "invalid_grant" {
		t.Errorf("refresh of a grant without a redirect URI: %d %v, want invalid_grant", status, out)
	}

	access, err := e.srv.sealer.Seal(purposeAccess, legacy, e.srv.now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.srv.VerifyAccessToken(access); err == nil {
		t.Error("an access token without a redirect URI was accepted")
	}
}

// Every sign-in line says where the request came from, so that someone trying
// tokens can be found in the log.
func TestSignInLogsSource(t *testing.T) {
	e := newTestEnv(t, nil)
	clientID := e.register(t, testRedirectURI)
	_, page := e.authorize(t, authorizeParams(clientID, testRedirectURI))
	request := formRequest(t, page)
	for _, tc := range []struct {
		name, token, line string
		down              bool
	}{
		{"refused", "wrong-token", "oauth: sign-in refused", false},
		{"failed", testGoodToken, "oauth: sign-in failed", true},
		{"signed in", testGoodToken, "oauth: sign-in graylog_user=", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e.graylog.set(func(f *fakeGraylog) { f.down = tc.down })
			form := url.Values{"request": {request}, "graylog_token": {tc.token}, "action": {"allow"}}
			req, _ := http.NewRequest(http.MethodPost, e.ts.URL+AuthorizePath, strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("X-Forwarded-For", `203.0.113.7", forged="x`)
			do(t, req)
			var line string
			for l := range strings.Lines(e.log.String()) {
				if strings.HasPrefix(l, tc.line) {
					line = l
				}
			}
			if !strings.Contains(line, " from 127.0.0.1:") || !strings.Contains(line, `(X-Forwarded-For "203.0.113.7\", forged=\"x")`) {
				t.Errorf("log line %q does not say where the request came from", line)
			}
		})
	}
}

// Browser-based clients, such as MCP Inspector, call registration and the
// token endpoint from another origin.
func TestCORS(t *testing.T) {
	e := newTestEnv(t, nil)
	for _, path := range []string{RegisterPath, TokenPath, MetadataPath} {
		req, _ := http.NewRequest(http.MethodOptions, e.ts.URL+path, nil)
		req.Header.Set("Origin", "http://localhost:6274")
		req.Header.Set("Access-Control-Request-Method", http.MethodPost)
		req.Header.Set("Access-Control-Request-Headers", "content-type,mcp-protocol-version")
		resp, _ := do(t, req)
		h := resp.Header
		if resp.StatusCode != http.StatusNoContent || h.Get("Access-Control-Allow-Origin") != "*" ||
			!strings.Contains(h.Get("Access-Control-Allow-Headers"), "Content-Type") ||
			!strings.Contains(h.Get("Access-Control-Allow-Headers"), "MCP-Protocol-Version") {
			t.Errorf("preflight of %s: %d %v", path, resp.StatusCode, h)
		}
	}
	resp, _ := e.postJSON(t, RegisterPath, `{"redirect_uris":["`+testRedirectURI+`"]}`)
	if resp.Header.Get("Access-Control-Allow-Origin") != "*" {
		t.Errorf("registration response headers: %v", resp.Header)
	}
	resp, _ = e.postForm(t, TokenPath, url.Values{"grant_type": {"refresh_token"}})
	if resp.Header.Get("Access-Control-Allow-Origin") != "*" {
		t.Errorf("token error response headers: %v", resp.Header)
	}
}

// expires_in never promises more than the access token holds: the token's
// expiry has whole seconds, and a sign-in about to end gets no token at all.
func TestExpiresInNeverOverstatesTheToken(t *testing.T) {
	e := newTestEnv(t, nil)
	clock := &atomic.Int64{}
	start := time.Unix(1_900_000_000, 700_000_000)
	clock.Store(start.UnixNano())
	e.srv.now = func() time.Time { return time.Unix(0, clock.Load()) }

	clientID, tok := e.fullSignIn(t)
	expiresIn := time.Duration(tok["expires_in"].(float64)) * time.Second
	if expiresIn != time.Hour {
		t.Errorf("expires_in = %s, want 1h", expiresIn)
	}
	clock.Store(start.Add(expiresIn - time.Nanosecond).UnixNano())
	if _, err := e.srv.VerifyAccessToken(tok["access_token"].(string)); err != nil {
		t.Errorf("the access token expired before expires_in: %v", err)
	}

	// The sign-in ends 30 days after it happened, in whole seconds.
	end := time.Unix(start.Unix(), 0).Add(30 * 24 * time.Hour)
	clock.Store(end.Add(-300 * time.Millisecond).UnixNano())
	status, out := e.token(t, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok["refresh_token"].(string)}, "client_id": {clientID}})
	if status != http.StatusBadRequest || out["error"] != "invalid_grant" {
		t.Errorf("refresh 300ms before the sign-in ends: %d %v, want invalid_grant", status, out)
	}
}
