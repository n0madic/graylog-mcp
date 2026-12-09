// Package oauth is a minimal OAuth 2.1 authorization server for MCP clients
// that keeps no state: everything it hands out (client IDs, codes, tokens) is
// sealed with one AES-256-GCM key, so any replica can open it.
package oauth

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// KeySize is the size of the sealing key: AES-256.
const KeySize = 32

// maxSealedSize bounds a sealed string: Seal refuses to make a longer one and
// Open to decode one. The server's input limits (maxRedirectURILength,
// maxStateLength, maxGraylogTokenLength) keep the sign-in form and the code
// under it; a client ID with many long redirect URIs may not fit.
const maxSealedSize = 4096

// ErrInvalidToken is returned by Open for a value this server did not seal for
// the purpose, that was changed, or that expired.
var ErrInvalidToken = errors.New("invalid or expired token")

// errTooLarge is returned by Seal for a value whose sealed string would be
// longer than maxSealedSize.
var errTooLarge = errors.New("the value is too large to seal")

// purpose tells apart what the server seals, so that a value sealed for one
// purpose, say an authorization code, cannot be used as another, a token.
type purpose string

const (
	purposeClient  purpose = "client"  // client ID from dynamic registration
	purposeRequest purpose = "request" // authorization request carried by the sign-in form
	purposeCode    purpose = "code"    // authorization code
	purposeAccess  purpose = "access"  // access token
	purposeRefresh purpose = "refresh" // refresh token
)

// envelope is what gets encrypted: the value and its expiry.
type envelope struct {
	Exp   int64           `json:"exp,omitempty"` // Unix seconds; zero never expires
	Value json.RawMessage `json:"v"`
}

// Sealer encrypts and authenticates values handed to clients.
type Sealer struct {
	aead   cipher.AEAD
	issuer string
	now    func() time.Time
}

// NewSealer returns a Sealer for a KeySize-byte key. Values it seals open only
// with the same issuer, so that the same key on another installation, say
// staging with another Graylog, does not accept them.
func NewSealer(key []byte, issuer string) (*Sealer, error) {
	if len(key) != KeySize {
		return nil, fmt.Errorf("sealing key must be %d bytes, got %d", KeySize, len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Sealer{aead: aead, issuer: issuer, now: time.Now}, nil
}

// additionalData binds a sealed value to the issuer and its purpose.
func (s *Sealer) additionalData(p purpose) []byte {
	return []byte("graylog-mcp/oauth/v1\x00" + s.issuer + "\x00" + string(p))
}

// marshal is json.Marshal without HTML escaping, which would turn each &, <
// and > of a redirect URI into six bytes.
func marshal(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// Seal encodes v as JSON and seals it for purpose p until exp; a zero exp never
// expires. The result is unpadded base64url, safe in URLs and form fields, and
// at most maxSealedSize long: a longer one is errTooLarge.
func (s *Sealer) Seal(p purpose, v any, exp time.Time) (string, error) {
	value, err := marshal(v)
	if err != nil {
		return "", err
	}
	env := envelope{Value: value}
	if !exp.IsZero() {
		env.Exp = exp.Unix()
	}
	plaintext, err := marshal(env)
	if err != nil {
		return "", err
	}
	if base64.RawURLEncoding.EncodedLen(s.aead.NonceSize()+len(plaintext)+s.aead.Overhead()) > maxSealedSize {
		return "", errTooLarge
	}
	nonce := make([]byte, s.aead.NonceSize(), s.aead.NonceSize()+len(plaintext)+s.aead.Overhead())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := s.aead.Seal(nonce, nonce, plaintext, s.additionalData(p))
	return base64.RawURLEncoding.EncodeToString(sealed), nil
}

// Open reverses Seal for purpose p into v. Any failure, expiry included, is
// ErrInvalidToken: the caller has nothing to tell a client beyond that.
func (s *Sealer) Open(p purpose, token string, v any) error {
	if token == "" || len(token) > maxSealedSize {
		return ErrInvalidToken
	}
	sealed, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(sealed) < s.aead.NonceSize()+s.aead.Overhead() {
		return ErrInvalidToken
	}
	nonce, ciphertext := sealed[:s.aead.NonceSize()], sealed[s.aead.NonceSize():]
	plaintext, err := s.aead.Open(nil, nonce, ciphertext, s.additionalData(p))
	if err != nil {
		return ErrInvalidToken
	}
	var env envelope
	if err := json.Unmarshal(plaintext, &env); err != nil {
		return ErrInvalidToken
	}
	if env.Exp != 0 && !s.now().Before(time.Unix(env.Exp, 0)) {
		return ErrInvalidToken
	}
	if err := json.Unmarshal(env.Value, v); err != nil {
		return ErrInvalidToken
	}
	return nil
}
