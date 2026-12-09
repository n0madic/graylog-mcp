package oauth

import (
	"strings"
	"testing"
)

var testRedirectHosts = []string{"claude.ai", "claude.com"}

func TestValidRedirectURI(t *testing.T) {
	tests := map[string]bool{
		"https://claude.ai/api/mcp/auth_callback":                        true,
		"https://claude.com/api/mcp/auth_callback":                       true,
		"https://CLAUDE.AI/api/mcp/auth_callback":                        true,
		"http://127.0.0.1:53412/callback/abc":                            true,
		"http://localhost:8765/callback":                                 true,
		"http://localhost/callback":                                      true,
		"http://LOCALHOST:8765/callback":                                 true,
		"http://[::1]:9000/callback":                                     true,
		"https://evil.example.com/callback":                              false,
		"https://claude.ai.evil.example.com/callback":                    false,
		"https://claude.ai:8443/api/mcp/auth_callback":                   false,
		"http://claude.ai/api/mcp/auth_callback":                         false,
		"https://user@claude.ai/api/mcp/auth_callback":                   false,
		"https://claude.ai/api/mcp/auth_callback#frag":                   false,
		"http://127.0.0.2:8000/callback":                                 false,
		"http://10.0.0.1:8000/callback":                                  false,
		"http://localhost.evil.example.com/callback":                     false,
		"javascript:alert(1)":                                            false,
		"cursor://anysphere.cursor-mcp/oauth/callback":                   false,
		"/relative/callback":                                             false,
		"":                                                               false,
		"https://claude.ai/" + strings.Repeat("a", maxRedirectURILength): false,
	}
	for uri, want := range tests {
		if got := validRedirectURI(uri, testRedirectHosts); got != want {
			t.Errorf("validRedirectURI(%q) = %v, want %v", uri, got, want)
		}
	}
}

// RFC 8252 7.3: a native client picks its loopback port at run time, so the
// port of a loopback redirect URI does not have to match the registered one.
func TestMatchRedirectURI(t *testing.T) {
	registered := []string{"https://claude.ai/api/mcp/auth_callback", "http://127.0.0.1/callback", "http://localhost:3000/cb?x=1",
		"http://LocalHost/up", "http://[::1]:8000/v6"}
	tests := map[string]bool{
		"https://claude.ai/api/mcp/auth_callback":  true,
		"https://claude.ai/api/mcp/auth_callback/": false,
		"https://claude.com/api/mcp/auth_callback": false,
		"http://127.0.0.1:61234/callback":          true,
		"http://127.0.0.1/callback":                true,
		"http://127.0.0.1:61234/other":             false,
		"http://localhost:61234/callback":          false,
		"http://localhost:4000/cb?x=1":             true,
		"http://localhost:4000/cb?x=2":             false,
		// Host names are case-insensitive, as at registration.
		"http://LOCALHOST:4000/cb?x=1":      true,
		"http://localhost:5000/up":          true,
		"http://[::1]:9000/v6":              true,
		"http://127.0.0.1:9000/v6":          false,
		"https://127.0.0.1:61234/callback":  false,
		"http://x@127.0.0.1:61234/callback": false,
		"http://127.0.0.1:61234/callback#f": false,
		"http://127.0.0.1:61234/callback#":  false,
		"":                                  false,
	}
	for uri, want := range tests {
		if got := matchRedirectURI(uri, registered); got != want {
			t.Errorf("matchRedirectURI(%q) = %v, want %v", uri, got, want)
		}
	}
}

func TestVerifyPKCE(t *testing.T) {
	// RFC 7636 appendix B.
	const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	const challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	tests := []struct {
		name                string
		verifier, challenge string
		want                bool
	}{
		{"rfc 7636 example", verifier, challenge, true},
		{"other verifier", strings.Replace(verifier, "d", "e", 1), challenge, false},
		{"plain method", verifier, verifier, false},
		{"verifier too short", verifier[:42], challenge, false},
		{"verifier too long", strings.Repeat("a", 129), challenge, false},
		{"verifier with bad characters", verifier[:42] + "+", challenge, false},
		{"empty", "", "", false},
	}
	for _, tt := range tests {
		if got := verifyPKCE(tt.verifier, tt.challenge); got != tt.want {
			t.Errorf("%s: verifyPKCE = %v, want %v", tt.name, got, tt.want)
		}
	}
}

func TestValidCodeChallenge(t *testing.T) {
	for challenge, want := range map[string]bool{
		"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM":  true,
		"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-c":   false,
		"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM=": false,
		"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw+cM":  false,
		"": false,
	} {
		if got := validCodeChallenge(challenge); got != want {
			t.Errorf("validCodeChallenge(%q) = %v, want %v", challenge, got, want)
		}
	}
}

func TestCleanClientName(t *testing.T) {
	tests := map[string]string{
		"Claude":                 "Claude",
		"  Codex  ":              "Codex",
		"":                       "MCP client",
		"   ":                    "MCP client",
		"evil\nname\x00‮":        "evil name",
		strings.Repeat("я", 100): strings.Repeat("я", maxClientNameRunes),
		"a\tb":                   "a b",
	}
	for in, want := range tests {
		if got := cleanClientName(in); got != want {
			t.Errorf("cleanClientName(%q) = %q, want %q", in, got, want)
		}
	}
}
