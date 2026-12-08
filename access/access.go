// Package access verifies the application tokens Cloudflare Access sends to an
// origin in the Cf-Access-Jwt-Assertion header.
//
// See https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/authorization-cookie/validating-json/
package access

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
)

// Header is the request header that carries the Access application token.
const Header = "Cf-Access-Jwt-Assertion"

// certsTimeout bounds one fetch of the signing keys.
const certsTimeout = 10 * time.Second

// ErrKeysUnavailable means the signing keys could not be fetched, so the token
// was never checked: a failure of the server, not of the caller's token.
var ErrKeysUnavailable = errors.New("access: signing keys unavailable")

// Verifier checks Access application tokens of one Access application.
type Verifier struct {
	verifier *oidc.IDTokenVerifier
}

// keysErrorKey holds, in the context of one Verify call, an *error that
// keySet sets when it cannot fetch the keys.
type keysErrorKey struct{}

// keySet checks signatures with the remote key set and records a failure to
// fetch the keys in the context: go-oidc turns any KeySet error into a plain
// "failed to verify signature" error, the same as for a forged token.
type keySet struct {
	remote *oidc.RemoteKeySet
}

func (k keySet) VerifySignature(ctx context.Context, jwt string) ([]byte, error) {
	payload, err := k.remote.VerifySignature(ctx, jwt)
	// RemoteKeySet wraps every failure to get the keys ("fetching keys %w"),
	// while a signature that no key verifies gets an error that wraps nothing.
	// The tests pin both, so a go-oidc upgrade that changes this fails them.
	if err != nil && errors.Unwrap(err) != nil {
		if slot, ok := ctx.Value(keysErrorKey{}).(*error); ok {
			*slot = err
		}
	}
	return payload, err
}

// NewVerifier returns a Verifier for the Access team domain
// (https://<team>.cloudflareaccess.com) and the Application Audience (AUD) tag
// of the Access application in front of this server. The signing keys are
// fetched from <teamDomain>/cdn-cgi/access/certs on first use and again when a
// token carries an unknown key ID (Access rotates its keys).
func NewVerifier(teamDomain, aud string) (*Verifier, error) {
	issuer, err := normalizeTeamDomain(teamDomain)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(aud) == "" {
		return nil, errors.New("access: application audience (AUD) tag is required")
	}
	ctx := oidc.ClientContext(context.Background(), &http.Client{Timeout: certsTimeout})
	keys := keySet{remote: oidc.NewRemoteKeySet(ctx, issuer+"/cdn-cgi/access/certs")}
	return &Verifier{
		verifier: oidc.NewVerifier(issuer, keys, &oidc.Config{
			ClientID:             strings.TrimSpace(aud),
			SupportedSigningAlgs: []string{oidc.RS256},
		}),
	}, nil
}

// Verify checks the token's signature, issuer, audience, expiry and not-before
// time, and returns who it was issued to: the user's email, or
// "service-token:<client ID>" for an Access service token. When the signing
// keys cannot be fetched, the error wraps ErrKeysUnavailable.
func (v *Verifier) Verify(ctx context.Context, rawToken string) (string, error) {
	if rawToken == "" {
		return "", errors.New("access: token is empty")
	}
	var keysErr error
	token, err := v.verifier.Verify(context.WithValue(ctx, keysErrorKey{}, &keysErr), rawToken)
	if keysErr != nil {
		return "", fmt.Errorf("%w: %w", ErrKeysUnavailable, keysErr)
	}
	if err != nil {
		return "", fmt.Errorf("access: %w", err)
	}
	var claims struct {
		Email      string `json:"email"`
		CommonName string `json:"common_name"`
	}
	if err := token.Claims(&claims); err != nil {
		return "", fmt.Errorf("access: reading claims: %w", err)
	}
	switch {
	case claims.Email != "":
		return claims.Email, nil
	case claims.CommonName != "":
		return "service-token:" + claims.CommonName, nil
	}
	return "", errors.New("access: token has neither email nor common_name")
}

// normalizeTeamDomain checks that teamDomain is a bare origin and returns it
// lowercase and without a trailing slash, the form Access uses as the token
// issuer (compared byte for byte). A bare origin has no path, so lowercasing
// changes only the case-insensitive scheme and host.
func normalizeTeamDomain(teamDomain string) (string, error) {
	teamDomain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(teamDomain), "/"))
	if teamDomain == "" {
		return "", errors.New("access: team domain is required")
	}
	u, err := url.Parse(teamDomain)
	if err != nil {
		return "", fmt.Errorf("access: invalid team domain: %w", err)
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return "", fmt.Errorf("access: team domain must be a URL such as https://<team>.cloudflareaccess.com, got %q", teamDomain)
	}
	if u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("access: team domain must be a bare origin such as https://<team>.cloudflareaccess.com, got %q", teamDomain)
	}
	return teamDomain, nil
}
