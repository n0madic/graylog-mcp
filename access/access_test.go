package access_test

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/n0madic/graylog-mcp/access"
)

const testAUD = "4714c1358e65fe4b408ad6d432a5f878f08194bdb4752441fd56faefa9b2b6f2"

type signingKey struct {
	kid string
	key *rsa.PrivateKey
}

func newSigningKey(t *testing.T, kid string) signingKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return signingKey{kid: kid, key: key}
}

// jwksServer serves the public keys at /cdn-cgi/access/certs the way Cloudflare
// Access does; the published keys can be swapped to simulate a rotation.
type jwksServer struct {
	*httptest.Server
	mu   sync.Mutex
	keys []signingKey
}

func newJWKSServer(t *testing.T, keys ...signingKey) *jwksServer {
	t.Helper()
	s := &jwksServer{keys: keys}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/cdn-cgi/access/certs" {
			http.NotFound(w, r)
			return
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		type jwk struct {
			Kid string `json:"kid"`
			Kty string `json:"kty"`
			Alg string `json:"alg"`
			Use string `json:"use"`
			N   string `json:"n"`
			E   string `json:"e"`
		}
		var set struct {
			Keys []jwk `json:"keys"`
		}
		for _, k := range s.keys {
			set.Keys = append(set.Keys, jwk{
				Kid: k.kid, Kty: "RSA", Alg: "RS256", Use: "sig",
				N: base64.RawURLEncoding.EncodeToString(k.key.N.Bytes()),
				E: base64.RawURLEncoding.EncodeToString(big.NewInt(int64(k.key.E)).Bytes()),
			})
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(set) //nolint:errcheck
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *jwksServer) publish(keys ...signingKey) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.keys = keys
}

// sign builds an RS256 JWT, or a token with the given alg and no valid signature.
func sign(t *testing.T, k signingKey, alg string, claims map[string]any) string {
	t.Helper()
	header, _ := json.Marshal(map[string]string{"alg": alg, "kid": k.kid, "typ": "JWT"})
	payload, _ := json.Marshal(claims)
	signingInput := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, k.key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// userClaims mirrors an Access application token of an identity login.
func userClaims(issuer string) map[string]any {
	now := time.Now()
	return map[string]any{
		"aud":            []string{testAUD},
		"email":          "user@example.com",
		"exp":            now.Add(time.Hour).Unix(),
		"iat":            now.Unix(),
		"nbf":            now.Unix(),
		"iss":            issuer,
		"type":           "app",
		"identity_nonce": "6ei69kawdKzMIAPF",
		"sub":            "7335d417-61da-459d-899c-0a01c76a2f94",
		"country":        "US",
	}
}

func newVerifier(t *testing.T, teamDomain string) *access.Verifier {
	t.Helper()
	v, err := access.NewVerifier(teamDomain, testAUD)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestVerifyAcceptsUserToken(t *testing.T) {
	k := newSigningKey(t, "k1")
	srv := newJWKSServer(t, k)
	v := newVerifier(t, srv.URL)

	id, err := v.Verify(context.Background(), sign(t, k, "RS256", userClaims(srv.URL)))
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if id != "user@example.com" {
		t.Errorf("identity = %q, want user@example.com", id)
	}
}

// Access issues lowercase issuers; a team domain typed with capitals must
// still match them.
func TestVerifyIgnoresTeamDomainCase(t *testing.T) {
	k := newSigningKey(t, "k1")
	srv := newJWKSServer(t, k)
	v := newVerifier(t, strings.ToUpper(srv.URL))

	if _, err := v.Verify(context.Background(), sign(t, k, "RS256", userClaims(srv.URL))); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

func TestVerifyAcceptsServiceToken(t *testing.T) {
	k := newSigningKey(t, "k1")
	srv := newJWKSServer(t, k)
	v := newVerifier(t, srv.URL)

	claims := userClaims(srv.URL)
	delete(claims, "email")
	claims["sub"] = ""
	claims["common_name"] = "abc123.access"

	id, err := v.Verify(context.Background(), sign(t, k, "RS256", claims))
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if id != "service-token:abc123.access" {
		t.Errorf("identity = %q, want service-token:abc123.access", id)
	}
}

func TestVerifyRejects(t *testing.T) {
	k := newSigningKey(t, "k1")
	other := newSigningKey(t, "k1") // same kid, different key: a forged signature
	srv := newJWKSServer(t, k)

	tests := []struct {
		name  string
		token func() string
	}{
		{"empty", func() string { return "" }},
		{"garbage", func() string { return "not.a.jwt" }},
		{"wrong audience", func() string {
			c := userClaims(srv.URL)
			c["aud"] = []string{"another-application"}
			return sign(t, k, "RS256", c)
		}},
		{"wrong issuer", func() string {
			c := userClaims(srv.URL)
			c["iss"] = "https://evil.cloudflareaccess.com"
			return sign(t, k, "RS256", c)
		}},
		{"expired", func() string {
			c := userClaims(srv.URL)
			c["exp"] = time.Now().Add(-time.Hour).Unix()
			return sign(t, k, "RS256", c)
		}},
		{"not yet valid", func() string {
			c := userClaims(srv.URL)
			c["nbf"] = time.Now().Add(time.Hour).Unix()
			return sign(t, k, "RS256", c)
		}},
		{"forged signature", func() string { return sign(t, other, "RS256", userClaims(srv.URL)) }},
		{"unsupported alg", func() string { return sign(t, k, "RS512", userClaims(srv.URL)) }},
		{"no identity", func() string {
			c := userClaims(srv.URL)
			delete(c, "email")
			return sign(t, k, "RS256", c)
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v := newVerifier(t, srv.URL)
			id, err := v.Verify(context.Background(), tt.token())
			if err == nil {
				t.Fatalf("Verify accepted the token (identity %q)", id)
			}
			// The keys were reachable: an invalid token must not look like a
			// server-side failure.
			if errors.Is(err, access.ErrKeysUnavailable) {
				t.Errorf("Verify reported unavailable keys for an invalid token: %v", err)
			}
		})
	}
}

// Regression: when the signing keys could not be fetched (a NetworkPolicy
// blocked egress to <team>.cloudflareaccess.com), Verify reported an invalid
// token, so the server answered 401 and MCP clients looped through sign-in.
func TestVerifyReportsUnavailableKeys(t *testing.T) {
	k := newSigningKey(t, "k1")
	tests := map[string]func(t *testing.T) string{
		"unreachable": func(t *testing.T) string {
			srv := httptest.NewServer(http.NotFoundHandler())
			srv.Close()
			return srv.URL
		},
		"error status": func(t *testing.T) string {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.Error(w, "upstream failure", http.StatusBadGateway)
			}))
			t.Cleanup(srv.Close)
			return srv.URL
		},
	}
	for name, teamDomain := range tests {
		t.Run(name, func(t *testing.T) {
			team := teamDomain(t)
			v := newVerifier(t, team)
			_, err := v.Verify(context.Background(), sign(t, k, "RS256", userClaims(team)))
			if !errors.Is(err, access.ErrKeysUnavailable) {
				t.Fatalf("Verify error = %v, want ErrKeysUnavailable", err)
			}
		})
	}
}

// Access rotates its signing key: a token signed with a key published after the
// verifier cached the old set must still verify.
func TestVerifyFollowsKeyRotation(t *testing.T) {
	oldKey := newSigningKey(t, "old")
	newKey := newSigningKey(t, "new")
	srv := newJWKSServer(t, oldKey)
	v := newVerifier(t, srv.URL)

	if _, err := v.Verify(context.Background(), sign(t, oldKey, "RS256", userClaims(srv.URL))); err != nil {
		t.Fatalf("Verify with the old key: %v", err)
	}
	srv.publish(oldKey, newKey)
	if _, err := v.Verify(context.Background(), sign(t, newKey, "RS256", userClaims(srv.URL))); err != nil {
		t.Fatalf("Verify with the rotated key: %v", err)
	}
}

func TestNewVerifierValidatesConfig(t *testing.T) {
	tests := []struct {
		name, team, aud string
	}{
		{"empty team domain", "", testAUD},
		{"empty aud", "https://team.cloudflareaccess.com", ""},
		{"not a url", "team", testAUD},
		{"path", "https://team.cloudflareaccess.com/cdn-cgi", testAUD},
		{"query", "https://team.cloudflareaccess.com?x=1", testAUD},
		{"userinfo", "https://u:p@team.cloudflareaccess.com", testAUD},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := access.NewVerifier(tt.team, tt.aud); err == nil {
				t.Errorf("NewVerifier(%q, %q) succeeded", tt.team, tt.aud)
			}
		})
	}
	// A trailing slash is accepted: the issuer in Access tokens has none.
	if _, err := access.NewVerifier("https://team.cloudflareaccess.com/", testAUD); err != nil {
		t.Errorf("trailing slash rejected: %v", err)
	}
}
