package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/mark3labs/mcp-go/server"
	"github.com/n0madic/graylog-mcp/access"
	"github.com/n0madic/graylog-mcp/config"
	"github.com/n0madic/graylog-mcp/graylog"
	"github.com/n0madic/graylog-mcp/oauth"
)

// authTokenHeader carries the shared gate token (GRAYLOG_MCP_AUTH_TOKENS).
const authTokenHeader = "X-Auth-Token"

// mcpPath is the MCP endpoint; with OAuth it is the protected resource.
const mcpPath = "/mcp"

// oauthTokenRejectedHint is added to the error of a Graylog call that
// answered 401 to the Graylog token sealed in an OAuth access token.
const oauthTokenRejectedHint = "Graylog rejected the token you connected with: it may be expired or revoked; " +
	"disconnect and connect again with a new Graylog token"

// newHTTPHandler returns the handler of the http server: the MCP server behind
// the checks cfg turns on, and with OAuth the authorization server next to it.
func newHTTPHandler(cfg *config.Config, mcpServer http.Handler) (http.Handler, error) {
	if cfg.OAuthAuth() {
		return newOAuthHandler(cfg, mcpServer)
	}
	var handler http.Handler
	if cfg.AccessAuth() {
		var err error
		if handler, err = newAccessHandler(cfg, mcpServer); err != nil {
			return nil, err
		}
	} else {
		handler = authMiddleware(cfg, httpBaseClient(cfg))(mcpServer)
	}
	// Without OAuth every path reaches the MCP server, as it always has.
	return gate(cfg.AuthTokens, handler), nil
}

// gate puts gateMiddleware in front of next when tokens are configured.
func gate(tokens []string, next http.Handler) http.Handler {
	if len(tokens) == 0 {
		return next
	}
	return gateMiddleware(tokens)(next)
}

// gateMiddleware admits only requests whose X-Auth-Token is one of tokens.
// It answers 403, not 401: an MCP client answers 401 by signing in again,
// which cannot help without the shared token.
func gateMiddleware(tokens []string) func(http.Handler) http.Handler {
	// Comparing hashes keeps the comparison constant-time for every length.
	sums := make([][sha256.Size]byte, len(tokens))
	for i, t := range tokens {
		sums[i] = sha256.Sum256([]byte(t))
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			got := sha256.Sum256([]byte(r.Header.Get(authTokenHeader)))
			match := 0
			for _, sum := range sums {
				match |= subtle.ConstantTimeCompare(got[:], sum[:])
			}
			if match != 1 {
				logRejection(os.Stderr, "gate", r, "missing or wrong "+authTokenHeader)
				writeJSONError(w, "a valid "+authTokenHeader+" header is required", http.StatusForbidden)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// newOAuthHandler builds the http handler for OAuth mode (cfg.OAuthAuth()).
func newOAuthHandler(cfg *config.Config, mcpServer http.Handler) (http.Handler, error) {
	if err := validateGraylogURL(cfg.GraylogURL); err != nil {
		return nil, fmt.Errorf("invalid GRAYLOG_URL: %w", err)
	}
	base := httpBaseClient(cfg)
	srv, err := oauth.New(oauth.Config{
		PublicURL:     cfg.PublicURL,
		RedirectHosts: cfg.OAuthRedirectHosts,
		AccessTTL:     cfg.OAuthAccessTTL,
		RefreshTTL:    cfg.OAuthRefreshTTL,
		Graylog:       base,
		GraylogURL:    cfg.GraylogURL,
		Key:           cfg.OAuthKey,
		Log:           os.Stderr,
	})
	if err != nil {
		return nil, err
	}
	var verifier identityVerifier
	if cfg.AccessAuth() {
		v, err := access.NewVerifier(cfg.AccessTeamDomain, cfg.AccessAUD)
		if err != nil {
			return nil, err
		}
		verifier = v
	}
	return oauthMux(cfg, srv, base, verifier, mcpServer), nil
}

// oauthMux routes OAuth mode: /mcp behind the gate token, Cloudflare Access
// (verifier, when not nil) and oauthMiddleware; the OAuth endpoints, with
// Access on the sign-in page only (Claude calls the others from its servers);
// and the protected resource metadata (RFC 9728). Other paths get 404.
func oauthMux(cfg *config.Config, srv *oauth.Server, base *graylog.Client, verifier identityVerifier, mcpServer http.Handler) http.Handler {
	resource := cfg.PublicURL + mcpPath
	metadataPath := server.ProtectedResourceMetadataPath(resource)

	mcpHandler := oauthMiddleware(srv, cfg.PublicURL+metadataPath, cfg.GraylogURL, base)(mcpServer)
	var authorize http.Handler = srv
	if verifier != nil {
		mcpHandler = requireAccess(verifier)(mcpHandler)
		authorize = requireAccess(verifier)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			srv.ServeHTTP(w, r.WithContext(oauth.WithIdentity(r.Context(), identityFromContext(r.Context()))))
		}))
	}
	metadata := server.NewProtectedResourceMetadataHandler(server.ProtectedResourceMetadataConfig{
		Resource:               resource,
		AuthorizationServers:   []string{cfg.PublicURL},
		BearerMethodsSupported: []string{"header"},
		ResourceName:           "Graylog MCP",
	})

	mux := http.NewServeMux()
	mux.Handle(mcpPath, gate(cfg.AuthTokens, mcpHandler))
	mux.Handle(metadataPath, metadata)
	mux.Handle(server.WellKnownProtectedResourcePath, metadata)
	mux.Handle(oauth.MetadataPath, srv)
	mux.Handle("/oauth/", srv)
	mux.Handle(oauth.AuthorizePath, authorize)
	return mux
}

// oauthMiddleware authenticates MCP requests with an access token of the
// built-in OAuth server and calls the pinned graylogURL with the Graylog token
// it carries. Without an Authorization header, the caller's own Graylog token
// in X-Graylog-Token serves scripts and clients without OAuth. Otherwise the
// answer is 401 with the resource metadata URL (RFC 9728), which starts the
// client's OAuth sign-in.
func oauthMiddleware(srv *oauth.Server, resourceMetadataURL, graylogURL string, base *graylog.Client) func(http.Handler) http.Handler {
	challenge := `Bearer resource_metadata="` + resourceMetadataURL + `"`
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodySize)

			if r.Header.Get("X-Graylog-URL") != "" {
				writeJSONError(w, "X-Graylog-URL is not allowed: server has a fixed Graylog URL", http.StatusBadRequest)
				return
			}

			var client *graylog.Client
			ctx := r.Context()
			switch authz := strings.TrimSpace(r.Header.Get("Authorization")); {
			case authz != "":
				scheme, token, _ := strings.Cut(authz, " ")
				grant, err := srv.VerifyAccessToken(strings.TrimSpace(token))
				if !strings.EqualFold(scheme, "Bearer") || err != nil {
					w.Header().Set("WWW-Authenticate", challenge+`, error="invalid_token", error_description="The access token is invalid or expired"`)
					writeJSONError(w, "invalid or expired access token: sign in again", http.StatusUnauthorized)
					return
				}
				client = base.CloneWithAuth(graylogURL, grant.GraylogToken, "token").WithUnauthorizedHint(oauthTokenRejectedHint)
				ctx = context.WithValue(ctx, identityContextKey, oauthIdentity(grant))
				ctx = context.WithValue(ctx, clientNameContextKey, grant.ClientName)
				ctx = context.WithValue(ctx, graylogAuthContextKey, graylogAuthOAuth)

			case len(r.Header.Values(graylogTokenHeader)) > 0:
				token := strings.TrimSpace(r.Header.Get(graylogTokenHeader))
				if token == "" {
					writeJSONError(w, graylogTokenHeader+" header is empty", http.StatusBadRequest)
					return
				}
				client = base.CloneWithAuth(graylogURL, token, "token").WithUnauthorizedHint(graylogTokenRejectedHint)
				ctx = context.WithValue(ctx, graylogAuthContextKey, graylogAuthUserToken)

			default:
				w.Header().Set("WWW-Authenticate", challenge)
				writeJSONError(w, "sign in with OAuth, or send your Graylog access token in "+graylogTokenHeader, http.StatusUnauthorized)
				return
			}

			next.ServeHTTP(w, r.WithContext(context.WithValue(ctx, clientContextKey, client)))
		})
	}
}

// oauthIdentity is how the audit log names who signed in: the Graylog user,
// after the Cloudflare Access identity when the sign-in page is behind Access,
// since Graylog accounts may be shared by several people. Both come from
// checks, not from the client.
func oauthIdentity(g oauth.Grant) string {
	if g.Identity != "" {
		return g.Identity + " as " + g.Username
	}
	return g.Username
}
