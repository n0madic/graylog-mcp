package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"unicode/utf8"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	"github.com/n0madic/graylog-mcp/access"
	"github.com/n0madic/graylog-mcp/config"
	"github.com/n0madic/graylog-mcp/graylog"
)

// graylogTokenHeader carries the caller's own Graylog access token behind
// Cloudflare Access, where Authorization holds the Access OAuth token.
const graylogTokenHeader = "X-Graylog-Token"

// graylogTokenRejectedHint is added to the error of a Graylog call that
// answered 401 to the caller's X-Graylog-Token: the 401 itself, with an empty
// body, does not say which credentials failed.
const graylogTokenRejectedHint = "Graylog rejected the access token in the " + graylogTokenHeader +
	" header: it may be expired or revoked; create a new token in Graylog and update the header"

// maxAuditArgumentsSize bounds the tool arguments written per audit line: they
// come from the caller, and a request body may hold up to maxRequestBodySize.
const maxAuditArgumentsSize = 4 << 10

// Which Graylog credentials served a request, as written to the audit log.
const (
	graylogAuthUserToken = "user-token"
	graylogAuthService   = "service-account"
	graylogAuthOAuth     = "oauth" // the Graylog token sealed in an OAuth access token
)

const (
	// identityContextKey stores who called: as Cloudflare Access reported it,
	// or, with OAuth, who signed in (see oauthIdentity).
	identityContextKey contextKey = "access-identity"
	// graylogAuthContextKey stores which Graylog credentials serve the request.
	graylogAuthContextKey contextKey = "graylog-auth"
	// clientNameContextKey stores, with OAuth, the name the client registered
	// with. Whoever registered chose it, so it is no identity.
	clientNameContextKey contextKey = "oauth-client-name"
	// accessCallerContextKey stores, with OAuth behind Cloudflare Access, the
	// Access identity of the request itself, usually a service token:
	// identityContextKey then holds who signed in, which an access token
	// copied to someone else keeps.
	accessCallerContextKey contextKey = "access-caller"
)

// identityFromContext returns the caller identity stored by requireAccess or
// oauthMiddleware, or "" when the request passed through neither.
func identityFromContext(ctx context.Context) string {
	id, _ := ctx.Value(identityContextKey).(string)
	return id
}

// graylogAuthFromContext returns which Graylog credentials serve the request
// (graylogAuth*), or "" in plain http mode, which does not record it.
func graylogAuthFromContext(ctx context.Context) string {
	kind, _ := ctx.Value(graylogAuthContextKey).(string)
	return kind
}

// identityVerifier checks a Cloudflare Access application token and returns
// who it was issued to. *access.Verifier implements it.
type identityVerifier interface {
	Verify(ctx context.Context, rawToken string) (string, error)
}

// errBlankGraylogToken refuses a blank X-Graylog-Token rather than serving the
// request with empty or other credentials.
var errBlankGraylogToken = errors.New(graylogTokenHeader + " header is empty")

// graylogTokenClient returns a client that calls graylogURL with the caller's
// own Graylog token from X-Graylog-Token, nil without that header, or
// errBlankGraylogToken when it is blank.
func graylogTokenClient(r *http.Request, graylogURL string, base *graylog.Client) (*graylog.Client, error) {
	values := r.Header.Values(graylogTokenHeader)
	if len(values) == 0 {
		return nil, nil
	}
	token := strings.TrimSpace(values[0])
	if token == "" {
		return nil, errBlankGraylogToken
	}
	return base.CloneWithAuth(graylogURL, token, "token").WithUnauthorizedHint(graylogTokenRejectedHint), nil
}

// newAccessHandler wraps next for Cloudflare Access mode (cfg.AccessAuth()):
// accessMiddleware against the pinned GRAYLOG_URL, with the server's own
// credentials as the service account when it has any.
func newAccessHandler(cfg *config.Config, next http.Handler) (http.Handler, error) {
	// authMiddleware checks a pinned URL on every request; check it once here.
	if err := validateGraylogURL(cfg.GraylogURL); err != nil {
		return nil, fmt.Errorf("invalid GRAYLOG_URL: %w", err)
	}
	verifier, err := access.NewVerifier(cfg.AccessTeamDomain, cfg.AccessAUD)
	if err != nil {
		return nil, err
	}
	var service *graylog.Client
	if cfg.HasCredentials() {
		service = newStaticClient(cfg)
	}
	return accessMiddleware(verifier, cfg.GraylogURL, httpBaseClient(cfg), service)(next), nil
}

// accessMiddleware admits only requests that carry a valid Cloudflare Access
// application token. A request with the caller's own Graylog token in
// X-Graylog-Token calls graylogURL with that token, so Graylog applies the
// caller's permissions; a request without the header uses the service account,
// or gets 403 when service is nil. A blank X-Graylog-Token is rejected rather
// than served with the service account. The caller identity goes into the
// context for the audit log. The Authorization header is ignored: behind Access
// with Managed OAuth it holds an opaque Access token, and a Graylog token alone
// must not bypass Access.
func accessMiddleware(verifier identityVerifier, graylogURL string, base, service *graylog.Client) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return requireAccess(verifier)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if rejectGraylogURLHeader(w, r) {
				return
			}

			client, kind := service, graylogAuthService
			userClient, err := graylogTokenClient(r, graylogURL, base)
			if err != nil {
				writeJSONError(w, err.Error(), http.StatusBadRequest)
				return
			}
			if userClient != nil {
				client, kind = userClient, graylogAuthUserToken
			}
			if client == nil {
				// 403, not 401: the Access sign-in succeeded, and an MCP client
				// answers 401 by signing in again instead of showing this message.
				writeJSONError(w, graylogTokenHeader+" header with your Graylog access token is required", http.StatusForbidden)
				return
			}

			ctx := context.WithValue(r.Context(), clientContextKey, client)
			ctx = context.WithValue(ctx, graylogAuthContextKey, kind)
			next.ServeHTTP(w, r.WithContext(ctx))
		}))
	}
}

// logRejection writes one line to w about a request a check refused. The path
// is quoted: Go decodes %0A in it, and a raw newline would let any caller add
// lines, say a forged tool call, to the log. RemoteAddr is the ingress;
// X-Forwarded-For is a hint only, the caller can set it when it bypasses the
// proxy.
func logRejection(w io.Writer, check string, r *http.Request, reason string) {
	fmt.Fprintf(w, "%s: rejected %s %q from %s (X-Forwarded-For %q): %q\n",
		check, r.Method, r.URL.Path, r.RemoteAddr, r.Header.Get("X-Forwarded-For"), reason)
}

// requireAccess admits only requests that carry a valid Cloudflare Access
// application token and puts the identity it was issued to into the context.
// It also bounds the request body: nothing has authenticated the caller yet.
func requireAccess(verifier identityVerifier) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodySize)

			identity, err := verifier.Verify(r.Context(), r.Header.Get(access.Header))
			if err != nil {
				logRejection(os.Stderr, "access", r, err.Error())
				if errors.Is(err, access.ErrKeysUnavailable) {
					// 503, not 401: the token was never checked, and an MCP client
					// answers 401 by signing in again, which hides this failure.
					writeJSONError(w, "cannot check Cloudflare Access tokens: the server cannot fetch the Access signing keys", http.StatusServiceUnavailable)
					return
				}
				writeJSONError(w, "a valid Cloudflare Access token is required", http.StatusUnauthorized)
				return
			}
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), identityContextKey, identity)))
		})
	}
}

// auditToolCall returns a hook that writes one line per tool call: who called,
// with OAuth the client's registered name and, behind Cloudflare Access, the
// Access identity of the request, which Graylog credentials served the call,
// which tool, and its arguments as JSON, cut at
// maxAuditArgumentsSize. Values are quoted or JSON-encoded, so caller input
// cannot forge log lines.
func auditToolCall(w io.Writer) server.OnBeforeCallToolFunc {
	return func(ctx context.Context, _ any, req *mcp.CallToolRequest) {
		args, err := json.Marshal(req.Params.Arguments)
		if err != nil {
			args = []byte(`"<unencodable arguments>"`)
		}
		if size := len(args); size > maxAuditArgumentsSize {
			cut := maxAuditArgumentsSize
			for cut > 0 && !utf8.RuneStart(args[cut]) {
				cut--
			}
			args = fmt.Appendf(args[:cut:cut], "...(truncated, %d bytes)", size)
		}
		var oauthFields string
		if name, _ := ctx.Value(clientNameContextKey).(string); name != "" {
			oauthFields = fmt.Sprintf(" client=%q", name)
		}
		if caller, _ := ctx.Value(accessCallerContextKey).(string); caller != "" {
			oauthFields += fmt.Sprintf(" access=%q", caller)
		}
		fmt.Fprintf(w, "tool call: identity=%q%s graylog=%q tool=%q arguments=%s\n",
			identityFromContext(ctx), oauthFields, graylogAuthFromContext(ctx), req.Params.Name, args)
	}
}
