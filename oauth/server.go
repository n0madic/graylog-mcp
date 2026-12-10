package oauth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/n0madic/graylog-mcp/graylog"
)

// Endpoint paths. The protected resource metadata (RFC 9728) is served by the
// MCP server's own mux, not here.
const (
	MetadataPath  = "/.well-known/oauth-authorization-server"
	RegisterPath  = "/oauth/register"
	AuthorizePath = "/oauth/authorize"
	TokenPath     = "/oauth/token"
)

const (
	// codeTTL bounds an authorization code: the client exchanges it at once.
	codeTTL = time.Minute
	// requestTTL bounds how long the sign-in form stays usable.
	requestTTL = 10 * time.Minute
	// graylogCheckTimeout bounds the Graylog call that checks a token. Claude
	// gives up on a refresh after 30 seconds.
	graylogCheckTimeout = 10 * time.Second
	// maxBodySize bounds the forms and JSON the endpoints read.
	maxBodySize = 64 << 10
	// maxRedirectURIs bounds the redirect URIs of one client.
	maxRedirectURIs = 10
	// maxStateLength bounds the state the server carries back to the client.
	maxStateLength = 1024
	// maxGraylogTokenLength bounds the Graylog token pasted into the form.
	maxGraylogTokenLength = 1024
)

// Config configures a Server.
type Config struct {
	// PublicURL is the origin clients reach the server at: the issuer and the
	// base of the endpoints. The protected resource is PublicURL + "/mcp".
	PublicURL string
	// RedirectHosts are the https hosts clients may redirect to; http redirect
	// URIs on localhost or 127.0.0.1 are always allowed.
	RedirectHosts []string
	// AccessTTL bounds an access token; RefreshTTL bounds a sign-in, counted
	// from it: refreshing does not extend it.
	AccessTTL, RefreshTTL time.Duration
	// Graylog checks tokens against GraylogURL; its transport is reused.
	Graylog    *graylog.Client
	GraylogURL string
	// Key seals everything the server hands out.
	Key []byte
	// Log gets a line per sign-in and per refused refresh; nil discards them.
	Log io.Writer
}

// Grant is a sign-in: whose Graylog token, from which client. Codes, access
// and refresh tokens carry it sealed.
type Grant struct {
	GraylogToken string `json:"t"`
	Username     string `json:"u"`
	ClientName   string `json:"n"`
	// RedirectURI is the redirect URI the sign-in was made for. A grant whose
	// URI the server no longer allows gets no tokens and passes no
	// VerifyAccessToken; a grant without one, sealed before grants carried
	// it, is refused alike.
	RedirectURI string `json:"r"`
	// Identity is who Cloudflare Access said signed in, when the sign-in page
	// is behind Access (see WithIdentity). The Access session does not bound
	// the sign-in: RefreshTTL does.
	Identity string `json:"i,omitempty"`
	// AuthTime is when the user signed in, in Unix seconds.
	AuthTime int64 `json:"at"`
}

// registeredClient is what a client ID carries.
type registeredClient struct {
	RedirectURIs []string `json:"r"`
	Name         string   `json:"n"`
}

// authRequest is a checked authorization request, carried by the sign-in form.
type authRequest struct {
	Client        string `json:"c"` // clientHash of the client ID
	ClientName    string `json:"n"`
	RedirectURI   string `json:"r"`
	State         string `json:"s,omitempty"`
	CodeChallenge string `json:"p"`
}

// authCode is what an authorization code carries. The redirect URI of the
// authorization request is Grant.RedirectURI.
type authCode struct {
	Grant         Grant  `json:"g"`
	Client        string `json:"c"`
	CodeChallenge string `json:"p"`
}

// refreshGrant is what a refresh token carries.
type refreshGrant struct {
	Grant  Grant  `json:"g"`
	Client string `json:"c"`
}

// Server is a stateless OAuth 2.1 authorization server: clients register
// dynamically, users sign in with their own Graylog token, and the tokens the
// server issues carry that Graylog token sealed.
type Server struct {
	cfg      Config
	issuer   string
	resource string
	sealer   *Sealer
	log      io.Writer
	mux      *http.ServeMux
	now      func() time.Time
}

// New returns a Server for cfg.
func New(cfg Config) (*Server, error) {
	issuer := strings.TrimSuffix(cfg.PublicURL, "/")
	sealer, err := NewSealer(cfg.Key, issuer)
	if err != nil {
		return nil, err
	}
	if cfg.PublicURL == "" || cfg.Graylog == nil || cfg.GraylogURL == "" || cfg.AccessTTL <= 0 || cfg.RefreshTTL <= 0 {
		return nil, errors.New("oauth: PublicURL, Graylog, GraylogURL and positive TTLs are required")
	}
	s := &Server{
		cfg:    cfg,
		issuer: issuer,
		sealer: sealer,
		log:    cfg.Log,
		now:    time.Now,
	}
	s.resource = s.issuer + "/mcp"
	if s.log == nil {
		s.log = io.Discard
	}
	sealer.now = func() time.Time { return s.now() }

	s.mux = http.NewServeMux()
	s.mux.HandleFunc("GET "+MetadataPath, allowCORS(s.serveMetadata))
	s.mux.HandleFunc("OPTIONS "+MetadataPath, preflight("GET"))
	s.mux.HandleFunc("POST "+RegisterPath, allowCORS(s.serveRegister))
	s.mux.HandleFunc("OPTIONS "+RegisterPath, preflight("POST"))
	s.mux.HandleFunc("GET "+AuthorizePath, s.serveAuthorize)
	s.mux.HandleFunc("POST "+AuthorizePath, s.serveSignIn)
	s.mux.HandleFunc("POST "+TokenPath, allowCORS(s.serveToken))
	s.mux.HandleFunc("OPTIONS "+TokenPath, preflight("POST"))
	return s, nil
}

// allowCORS lets browser-based clients, such as MCP Inspector, read the
// answers of the endpoints a client calls itself from any origin: they take no
// cookies, and every client is public.
func allowCORS(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		next(w, r)
	}
}

// preflight answers a CORS preflight request for an endpoint that allowCORS
// serves with method.
func preflight(method string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		h := w.Header()
		h.Set("Access-Control-Allow-Origin", "*")
		h.Set("Access-Control-Allow-Methods", method+", OPTIONS")
		h.Set("Access-Control-Allow-Headers", "Authorization, Content-Type, MCP-Protocol-Version")
		h.Set("Access-Control-Max-Age", "86400")
		w.WriteHeader(http.StatusNoContent)
	}
}

// ServeHTTP serves the endpoints at MetadataPath, RegisterPath, AuthorizePath
// and TokenPath.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

// VerifyAccessToken returns the sign-in an access token carries, or
// ErrInvalidToken for anything but a current access token of this server and
// for a sign-in whose redirect URI the server no longer allows.
func (s *Server) VerifyAccessToken(token string) (Grant, error) {
	var g Grant
	if err := s.sealer.Open(purposeAccess, token, &g); err != nil {
		return Grant{}, err
	}
	if !s.allowedRedirect(g.RedirectURI) {
		return Grant{}, ErrInvalidToken
	}
	return g, nil
}

type identityKey struct{}

// WithIdentity records in ctx who signed in to Cloudflare Access in front of
// the sign-in page; the grant keeps it for the audit log.
func WithIdentity(ctx context.Context, identity string) context.Context {
	return context.WithValue(ctx, identityKey{}, identity)
}

func identityFrom(ctx context.Context) string {
	id, _ := ctx.Value(identityKey{}).(string)
	return id
}

// clientHash binds codes and refresh tokens to a client ID without carrying
// the whole sealed ID.
func clientHash(clientID string) string {
	sum := sha256.Sum256([]byte(clientID))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// What the server supports, in its metadata and in every registration.
var (
	responseTypes = []string{"code"}
	grantTypes    = []string{"authorization_code", "refresh_token"}
)

// tokenEndpointAuthMethod is how every client authenticates at the token
// endpoint: it does not, it is public.
const tokenEndpointAuthMethod = "none"

// serverMetadata is the authorization server metadata (RFC 8414). It leaves
// out client ID metadata documents: a client that sent one would make the
// server fetch a URL of its choosing, so clients register instead.
type serverMetadata struct {
	Issuer                            string   `json:"issuer"`
	AuthorizationEndpoint             string   `json:"authorization_endpoint"`
	TokenEndpoint                     string   `json:"token_endpoint"`
	RegistrationEndpoint              string   `json:"registration_endpoint"`
	ResponseTypesSupported            []string `json:"response_types_supported"`
	GrantTypesSupported               []string `json:"grant_types_supported"`
	CodeChallengeMethodsSupported     []string `json:"code_challenge_methods_supported"`
	TokenEndpointAuthMethodsSupported []string `json:"token_endpoint_auth_methods_supported"`
	AuthorizationResponseISSSupported bool     `json:"authorization_response_iss_parameter_supported"`
}

// registration is the answer to a client registration (RFC 7591 section 3.2.1).
type registration struct {
	ClientID                string   `json:"client_id"`
	ClientIDIssuedAt        int64    `json:"client_id_issued_at"`
	ClientName              string   `json:"client_name"`
	RedirectURIs            []string `json:"redirect_uris"`
	GrantTypes              []string `json:"grant_types"`
	ResponseTypes           []string `json:"response_types"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
}

func (s *Server) serveMetadata(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, serverMetadata{
		Issuer:                            s.issuer,
		AuthorizationEndpoint:             s.issuer + AuthorizePath,
		TokenEndpoint:                     s.issuer + TokenPath,
		RegistrationEndpoint:              s.issuer + RegisterPath,
		ResponseTypesSupported:            responseTypes,
		GrantTypesSupported:               grantTypes,
		CodeChallengeMethodsSupported:     []string{"S256"},
		TokenEndpointAuthMethodsSupported: []string{tokenEndpointAuthMethod},
		AuthorizationResponseISSSupported: true,
	})
}

// serveRegister is dynamic client registration (RFC 7591) without storage:
// the client ID is the sealed registration. Every client is public.
func (s *Server) serveRegister(w http.ResponseWriter, r *http.Request) {
	var req struct {
		RedirectURIs []string `json:"redirect_uris"`
		ClientName   string   `json:"client_name"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBodySize)).Decode(&req); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_client_metadata", "the body must be a JSON client registration")
		return
	}
	if len(req.RedirectURIs) == 0 || len(req.RedirectURIs) > maxRedirectURIs {
		writeOAuthError(w, http.StatusBadRequest, "invalid_redirect_uri", fmt.Sprintf("register 1 to %d redirect_uris", maxRedirectURIs))
		return
	}
	for _, uri := range req.RedirectURIs {
		if !validRedirectURI(uri, s.cfg.RedirectHosts) {
			writeOAuthError(w, http.StatusBadRequest, "invalid_redirect_uri",
				"redirect URIs must be https on an allowed host, or http on localhost or 127.0.0.1, at most "+
					strconv.Itoa(maxRedirectURILength)+" characters: "+uri)
			return
		}
	}
	c := registeredClient{RedirectURIs: req.RedirectURIs, Name: cleanClientName(req.ClientName)}
	clientID, err := s.sealer.Seal(purposeClient, c, time.Time{})
	if errors.Is(err, errTooLarge) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_client_metadata", "the registration is too large: register fewer or shorter redirect_uris")
		return
	}
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "")
		return
	}
	writeJSON(w, http.StatusCreated, registration{
		ClientID:                clientID,
		ClientIDIssuedAt:        s.now().Unix(),
		ClientName:              c.Name,
		RedirectURIs:            c.RedirectURIs,
		GrantTypes:              grantTypes,
		ResponseTypes:           responseTypes,
		TokenEndpointAuthMethod: tokenEndpointAuthMethod,
	})
}

// serveAuthorize checks an authorization request and shows the sign-in form.
// Errors before the redirect URI is trusted are shown on the page; later ones
// go back to the client (RFC 6749 section 4.1.2.1).
func (s *Server) serveAuthorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	var c registeredClient
	clientID := q.Get("client_id")
	if s.sealer.Open(purposeClient, clientID, &c) != nil {
		s.renderError(w, http.StatusBadRequest, "This client is not registered with the server. Remove the connection in your client and add it again.")
		return
	}
	redirectURI := q.Get("redirect_uri")
	if redirectURI == "" && len(c.RedirectURIs) == 1 {
		redirectURI = c.RedirectURIs[0]
	}
	if !matchRedirectURI(redirectURI, c.RedirectURIs) {
		s.renderError(w, http.StatusBadRequest, "The redirect URI is not registered for this client.")
		return
	}
	// A client ID never expires, so the host its redirect URI names may have
	// been removed from RedirectHosts since it registered.
	if !s.allowedRedirect(redirectURI) {
		s.renderError(w, http.StatusBadRequest, redirectNoLongerAllowed)
		return
	}

	state := q.Get("state")
	switch {
	case len(state) > maxStateLength:
		s.redirectError(w, r, redirectURI, "", "invalid_request", "state is too long")
	case q.Get("response_type") != "code":
		s.redirectError(w, r, redirectURI, state, "unsupported_response_type", "only response_type=code is supported")
	case q.Get("code_challenge_method") != "S256" || !validCodeChallenge(q.Get("code_challenge")):
		s.redirectError(w, r, redirectURI, state, "invalid_request", "PKCE with code_challenge_method=S256 is required")
	case q.Has("resource") && !s.validResource(q.Get("resource")):
		s.redirectError(w, r, redirectURI, state, "invalid_target", "the resource is not this server")
	default:
		req := authRequest{
			Client:        clientHash(clientID),
			ClientName:    c.Name,
			RedirectURI:   redirectURI,
			State:         state,
			CodeChallenge: q.Get("code_challenge"),
		}
		sealed, err := s.sealer.Seal(purposeRequest, req, s.now().Add(requestTTL))
		if errors.Is(err, errTooLarge) {
			s.redirectError(w, r, redirectURI, "", "invalid_request", "the authorization request is too large")
			return
		}
		if err != nil {
			s.renderError(w, http.StatusInternalServerError, "The server could not start the sign-in.")
			return
		}
		s.renderSignIn(w, r, http.StatusOK, req, sealed, "")
	}
}

// redirectNoLongerAllowed ends a sign-in whose redirect URI the server's
// current RedirectHosts no longer allow.
const redirectNoLongerAllowed = "The server no longer allows this client's redirect URI. Ask the server's administrator."

// allowedRedirect reports whether the server may send a browser to uri under
// its current settings.
func (s *Server) allowedRedirect(uri string) bool {
	return validRedirectURI(uri, s.cfg.RedirectHosts)
}

// validResource reports whether a requested resource (RFC 8707) is this
// server: the MCP endpoint or the origin.
func (s *Server) validResource(resource string) bool {
	resource = strings.TrimSuffix(resource, "/")
	return resource == s.resource || resource == s.issuer
}

// serveSignIn checks the Graylog token posted by the sign-in form and sends
// the browser back to the client with an authorization code (see sendBack).
func (s *Server) serveSignIn(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxBodySize)
	if err := r.ParseForm(); err != nil {
		s.renderError(w, http.StatusBadRequest, "The sign-in form could not be read.")
		return
	}
	sealed := r.PostForm.Get("request")
	var req authRequest
	if s.sealer.Open(purposeRequest, sealed, &req) != nil {
		s.renderError(w, http.StatusBadRequest, "This sign-in form has expired. Start connecting again from your client.")
		return
	}
	if !s.allowedRedirect(req.RedirectURI) {
		s.renderError(w, http.StatusBadRequest, redirectNoLongerAllowed)
		return
	}
	if r.PostForm.Get("action") == "deny" {
		s.sendBack(w, req, url.Values{"error": {"access_denied"}, "error_description": {"the user cancelled the sign-in"}}, "Sign-in cancelled")
		return
	}

	token := strings.TrimSpace(r.PostForm.Get("graylog_token"))
	if token == "" || len(token) > maxGraylogTokenLength {
		s.renderSignIn(w, r, http.StatusBadRequest, req, sealed, "Paste a Graylog access token.")
		return
	}
	username, err := s.graylogUser(r.Context(), token)
	if errors.Is(err, graylog.ErrInvalidCredentials) {
		fmt.Fprintf(s.log, "oauth: sign-in refused: Graylog rejected the token client=%q identity=%q %s\n", req.ClientName, identityFrom(r.Context()), source(r))
		// 400, not 401: a 401 must carry an authentication challenge.
		s.renderSignIn(w, r, http.StatusBadRequest, req, sealed, "Graylog did not accept this token. Check that it is complete and not revoked.")
		return
	}
	if err != nil {
		fmt.Fprintf(s.log, "oauth: sign-in failed: cannot check the token with Graylog: %q %s\n", err.Error(), source(r))
		s.renderSignIn(w, r, http.StatusBadGateway, req, sealed, "The server could not reach Graylog to check the token. Try again.")
		return
	}

	grant := Grant{
		GraylogToken: token,
		Username:     username,
		ClientName:   req.ClientName,
		RedirectURI:  req.RedirectURI,
		Identity:     identityFrom(r.Context()),
		AuthTime:     s.now().Unix(),
	}
	code, err := s.sealer.Seal(purposeCode, authCode{
		Grant:         grant,
		Client:        req.Client,
		CodeChallenge: req.CodeChallenge,
	}, s.now().Add(codeTTL))
	if err != nil {
		s.renderError(w, http.StatusInternalServerError, "The server could not finish the sign-in.")
		return
	}
	fmt.Fprintf(s.log, "oauth: sign-in graylog_user=%q client=%q identity=%q %s\n", grant.Username, grant.ClientName, grant.Identity, source(r))
	s.sendBack(w, req, url.Values{"code": {code}}, "Connected to Graylog")
}

// source says where r came from, for the log: RemoteAddr is the ingress, and
// X-Forwarded-For, quoted, is a hint only, which the caller may have set.
func source(r *http.Request) string {
	return fmt.Sprintf("from %s (X-Forwarded-For %q)", r.RemoteAddr, r.Header.Get("X-Forwarded-For"))
}

// graylogUser returns the Graylog user a token belongs to.
func (s *Server) graylogUser(ctx context.Context, token string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, graylogCheckTimeout)
	defer cancel()
	return s.cfg.Graylog.CloneWithAuth(s.cfg.GraylogURL, token, "token").CurrentUser(ctx)
}

// clientURL returns redirectURI with params, state and the issuer (RFC 9207)
// added to its query.
func (s *Server) clientURL(redirectURI string, params url.Values, state string) (string, error) {
	u, err := url.Parse(redirectURI)
	if err != nil {
		return "", err
	}
	q := u.Query()
	for k, v := range params {
		q[k] = v
	}
	if state != "" {
		q.Set("state", state)
	}
	q.Set("iss", s.issuer)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// redirectError sends an authorization error back to the client with a
// redirect. It answers GET requests only; see sendBack.
func (s *Server) redirectError(w http.ResponseWriter, r *http.Request, redirectURI, state, code, description string) {
	target, err := s.clientURL(redirectURI, url.Values{"error": {code}, "error_description": {description}}, state)
	if err != nil {
		s.renderError(w, http.StatusBadRequest, "The redirect URI is invalid.")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, target, http.StatusFound)
}

// sendBack answers the sign-in form with a page that sends the browser back to
// the client: to req's redirect URI with params, the state and the issuer.
// RFC 6749 leaves the means to the server. A redirect will not do: browsers
// apply the form page's CSP form-action to every redirect that follows the
// form submission, so a redirect of the client's callback to another origin,
// which the server cannot know, would be blocked.
func (s *Server) sendBack(w http.ResponseWriter, req authRequest, params url.Values, heading string) {
	target, err := s.clientURL(req.RedirectURI, params, req.State)
	if err != nil {
		s.renderError(w, http.StatusBadRequest, "The redirect URI is invalid.")
		return
	}
	// The Refresh header goes to target as a page load: no form-action, and no
	// script, which the page's CSP forbids. The page links there too.
	w.Header().Set("Refresh", "0; url="+target)
	s.renderReturn(w, req, target, heading)
}

// tokenResponse is a successful token endpoint response.
type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	RefreshToken string `json:"refresh_token"`
}

// serveToken is the token endpoint: authorization code and refresh token
// grants for public clients, which send their client_id in the form.
func (s *Server) serveToken(w http.ResponseWriter, r *http.Request) {
	if mediaType, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); mediaType != "application/x-www-form-urlencoded" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "the body must be application/x-www-form-urlencoded")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBodySize)
	if err := r.ParseForm(); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "the form could not be read")
		return
	}
	form := r.PostForm
	clientID := form.Get("client_id")
	var c registeredClient
	if s.sealer.Open(purposeClient, clientID, &c) != nil {
		writeOAuthError(w, http.StatusUnauthorized, "invalid_client", "unknown client_id: register the client again")
		return
	}
	if form.Has("resource") && !s.validResource(form.Get("resource")) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_target", "the resource is not this server")
		return
	}

	switch form.Get("grant_type") {
	case "authorization_code":
		var code authCode
		switch {
		case s.sealer.Open(purposeCode, form.Get("code"), &code) != nil:
			writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "the authorization code is invalid or expired")
		case code.Client != clientHash(clientID):
			writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "the authorization code was issued to another client")
		case form.Has("redirect_uri") && form.Get("redirect_uri") != code.Grant.RedirectURI:
			writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "redirect_uri does not match the authorization request")
		case !verifyPKCE(form.Get("code_verifier"), code.CodeChallenge):
			writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "code_verifier does not match the code challenge")
		default:
			s.issueTokens(w, code.Grant, code.Client)
		}

	case "refresh_token":
		var rg refreshGrant
		if s.sealer.Open(purposeRefresh, form.Get("refresh_token"), &rg) != nil || rg.Client != clientHash(clientID) {
			writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "the refresh token is invalid or expired: sign in again")
			return
		}
		// The Graylog token may have been revoked since the sign-in: that ends
		// the sign-in, so the client asks the user to connect again.
		username, err := s.graylogUser(r.Context(), rg.Grant.GraylogToken)
		if errors.Is(err, graylog.ErrInvalidCredentials) {
			fmt.Fprintf(s.log, "oauth: refresh refused: Graylog rejected the token graylog_user=%q client=%q\n", rg.Grant.Username, rg.Grant.ClientName)
			writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "Graylog no longer accepts the token: sign in again")
			return
		}
		if err != nil {
			fmt.Fprintf(s.log, "oauth: refresh failed: cannot check the token with Graylog: %q\n", err.Error())
			writeOAuthError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "cannot reach Graylog to check the token")
			return
		}
		rg.Grant.Username = username
		s.issueTokens(w, rg.Grant, rg.Client)

	default:
		writeOAuthError(w, http.StatusBadRequest, "unsupported_grant_type", "use authorization_code or refresh_token")
	}
}

// issueTokens answers with a new access token and refresh token for g. It
// serves both grants, so a redirect URI the server no longer allows ends the
// sign-in here. The sign-in ends RefreshTTL after g.AuthTime, and neither
// token outlives it. Sealed expiries have whole seconds: the access token's is
// rounded up, never past the end, and expires_in rounded down, so the token
// lasts at least as long as the client is told.
func (s *Server) issueTokens(w http.ResponseWriter, g Grant, client string) {
	if !s.allowedRedirect(g.RedirectURI) {
		fmt.Fprintf(s.log, "oauth: tokens refused: the redirect URI is no longer allowed graylog_user=%q client=%q redirect_uri=%q\n", g.Username, g.ClientName, g.RedirectURI)
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "the server no longer allows this client's redirect URI: sign in again")
		return
	}
	now := s.now()
	end := time.Unix(g.AuthTime, 0).Add(s.cfg.RefreshTTL).Truncate(time.Second)
	accessExp := now.Add(s.cfg.AccessTTL)
	if whole := accessExp.Truncate(time.Second); whole.Before(accessExp) {
		accessExp = whole.Add(time.Second)
	}
	if accessExp.After(end) {
		accessExp = end
	}
	expiresIn := int64(accessExp.Sub(now) / time.Second)
	if expiresIn < 1 {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "the sign-in has expired: sign in again")
		return
	}
	access, err := s.sealer.Seal(purposeAccess, g, accessExp)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "")
		return
	}
	refresh, err := s.sealer.Seal(purposeRefresh, refreshGrant{Grant: g, Client: client}, end)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "")
		return
	}
	writeJSON(w, http.StatusOK, tokenResponse{
		AccessToken:  access,
		TokenType:    "Bearer",
		ExpiresIn:    expiresIn,
		RefreshToken: refresh,
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v) //nolint:errcheck
}

// writeOAuthError writes an OAuth error response (RFC 6749 section 5.2).
func writeOAuthError(w http.ResponseWriter, status int, code, description string) {
	body := map[string]string{"error": code}
	if description != "" {
		body["error_description"] = description
	}
	writeJSON(w, status, body)
}
