package oauth

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"net/url"
	"slices"
	"strings"
	"unicode"
)

const (
	// maxRedirectURILength bounds a redirect URI: it travels inside a sealed
	// client ID, the sign-in form and the code, which must fit maxSealedSize.
	// Clients use short ones, such as https://claude.ai/api/mcp/auth_callback.
	maxRedirectURILength = 512
	// maxClientNameRunes bounds the client name shown on the sign-in page and
	// written to the audit log.
	maxClientNameRunes = 64
	// defaultClientName stands in for a client that registered without a name.
	defaultClientName = "MCP client"
)

// validRedirectURI reports whether a client may register uri: https on one of
// httpsHosts without an explicit port, or http on localhost or 127.0.0.1 (any
// port, for native clients such as Claude Code and Codex). Userinfo and
// fragments are refused.
func validRedirectURI(uri string, httpsHosts []string) bool {
	if len(uri) > maxRedirectURILength {
		return false
	}
	u, err := url.Parse(uri)
	if err != nil || !u.IsAbs() || u.Host == "" || u.User != nil || u.Fragment != "" || strings.Contains(uri, "#") {
		return false
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return u.Port() == "" && slices.Contains(httpsHosts, strings.ToLower(u.Hostname()))
	case "http":
		return isLoopbackHost(u.Hostname())
	}
	return false
}

// isLoopbackHost reports whether host is a loopback host a redirect may use:
// localhost or 127.0.0.1. Other loopback addresses, [::1] among them, are
// refused: the sign-in page's CSP form-action cannot name them (CSP takes no
// IPv6 literals and matches no IP address but 127.0.0.1), so the browser would
// block the redirect back to the client.
func isLoopbackHost(host string) bool {
	return strings.EqualFold(host, "localhost") || host == "127.0.0.1"
}

// matchRedirectURI reports whether uri, from an authorization request, is one
// of the registered URIs. URIs match exactly, except that the port of an http
// loopback URI is ignored (RFC 8252 section 7.3).
func matchRedirectURI(uri string, registered []string) bool {
	if uri == "" {
		return false
	}
	if slices.Contains(registered, uri) {
		return true
	}
	u, err := url.Parse(uri)
	if err != nil || u.Scheme != "http" || !isLoopbackHost(u.Hostname()) ||
		u.User != nil || u.Fragment != "" || strings.Contains(uri, "#") {
		return false
	}
	for _, r := range registered {
		ru, err := url.Parse(r)
		if err == nil && ru.Scheme == "http" && ru.Hostname() == u.Hostname() &&
			ru.EscapedPath() == u.EscapedPath() && ru.RawQuery == u.RawQuery {
			return true
		}
	}
	return false
}

// validCodeChallenge reports whether challenge is an S256 code challenge:
// base64url without padding of a SHA-256 hash.
func validCodeChallenge(challenge string) bool {
	b, err := base64.RawURLEncoding.DecodeString(challenge)
	return err == nil && len(b) == sha256.Size
}

// verifyPKCE reports whether verifier is a well-formed PKCE code verifier
// (RFC 7636 section 4.1) whose S256 transform is challenge.
func verifyPKCE(verifier, challenge string) bool {
	if len(verifier) < 43 || len(verifier) > 128 {
		return false
	}
	for _, r := range verifier {
		if !isUnreserved(r) {
			return false
		}
	}
	sum := sha256.Sum256([]byte(verifier))
	want := base64.RawURLEncoding.EncodeToString(sum[:])
	return subtle.ConstantTimeCompare([]byte(want), []byte(challenge)) == 1
}

// isUnreserved reports whether r is an RFC 3986 unreserved character.
func isUnreserved(r rune) bool {
	return r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' ||
		r == '-' || r == '.' || r == '_' || r == '~'
}

// cleanClientName makes a client-chosen name safe to show and log: whitespace
// becomes single spaces, control and format characters (bidi overrides among
// them) are dropped, and the result is cut to maxClientNameRunes.
func cleanClientName(name string) string {
	var b strings.Builder
	n := 0
	space := false
	for _, r := range strings.TrimSpace(name) {
		switch {
		case unicode.IsSpace(r):
			space = true
			continue
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == unicode.ReplacementChar:
			continue
		}
		if space && n > 0 {
			if n++; n > maxClientNameRunes {
				break
			}
			b.WriteByte(' ')
		}
		space = false
		if n++; n > maxClientNameRunes {
			break
		}
		b.WriteRune(r)
	}
	if b.Len() == 0 {
		return defaultClientName
	}
	return strings.TrimSpace(b.String())
}
