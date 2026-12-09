package oauth

import (
	"bytes"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"
)

type sealedValue struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

const testSealerIssuer = "https://graylog-mcp.example.com"

func newTestSealer(t *testing.T, keyByte byte) *Sealer {
	t.Helper()
	return newIssuerSealer(t, keyByte, testSealerIssuer)
}

func newIssuerSealer(t *testing.T, keyByte byte, issuer string) *Sealer {
	t.Helper()
	s, err := NewSealer(bytes.Repeat([]byte{keyByte}, KeySize), issuer)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestNewSealerRejectsKeySize(t *testing.T) {
	for _, n := range []int{0, 16, 31, 33} {
		if _, err := NewSealer(make([]byte, n), testSealerIssuer); err == nil {
			t.Errorf("%d-byte key: expected an error", n)
		}
	}
}

func TestSealRoundTrip(t *testing.T) {
	s := newTestSealer(t, 1)
	in := sealedValue{Name: "jdoe", Count: 3}
	token, err := s.Seal(purposeAccess, in, time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(token, "+/=") {
		t.Errorf("token %q is not unpadded base64url", token)
	}
	var out sealedValue
	if err := s.Open(purposeAccess, token, &out); err != nil {
		t.Fatalf("Open: %v", err)
	}
	if out != in {
		t.Errorf("Open = %+v, want %+v", out, in)
	}

	again, err := s.Seal(purposeAccess, in, time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if again == token {
		t.Error("sealing the same value twice gave the same token: the nonce is not random")
	}
}

// A zero expiry never expires: registered client IDs live as long as the key.
func TestSealWithoutExpiry(t *testing.T) {
	s := newTestSealer(t, 1)
	token, err := s.Seal(purposeClient, sealedValue{Name: "Claude"}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	s.now = func() time.Time { return time.Now().Add(100 * 365 * 24 * time.Hour) }
	var out sealedValue
	if err := s.Open(purposeClient, token, &out); err != nil {
		t.Errorf("Open: %v", err)
	}
}

func TestOpenRejects(t *testing.T) {
	s := newTestSealer(t, 1)
	exp := time.Now().Add(time.Minute)
	valid, err := s.Seal(purposeRefresh, sealedValue{Name: "jdoe"}, exp)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.RawURLEncoding.DecodeString(valid)
	tampered := bytes.Clone(raw)
	tampered[len(tampered)/2] ^= 1

	tests := []struct {
		name    string
		sealer  *Sealer
		purpose purpose
		token   string
	}{
		{"other purpose", s, purposeAccess, valid},
		{"tampered", s, purposeRefresh, base64.RawURLEncoding.EncodeToString(tampered)},
		{"other key", newTestSealer(t, 2), purposeRefresh, valid},
		// The same key on another installation: its Graylog must not get this
		// installation's tokens.
		{"other issuer", newIssuerSealer(t, 1, "https://staging.example.com"), purposeRefresh, valid},
		{"empty", s, purposeRefresh, ""},
		{"not base64url", s, purposeRefresh, "not a token!"},
		{"shorter than a nonce", s, purposeRefresh, base64.RawURLEncoding.EncodeToString([]byte("short"))},
		{"oversized", s, purposeRefresh, strings.Repeat("A", maxSealedSize+1)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out sealedValue
			if err := tt.sealer.Open(tt.purpose, tt.token, &out); !errors.Is(err, ErrInvalidToken) {
				t.Errorf("Open = %v, want ErrInvalidToken", err)
			}
		})
	}
}

func TestOpenRejectsExpired(t *testing.T) {
	s := newTestSealer(t, 1)
	exp := time.Now().Add(time.Minute)
	token, err := s.Seal(purposeCode, sealedValue{Name: "jdoe"}, exp)
	if err != nil {
		t.Fatal(err)
	}
	s.now = func() time.Time { return exp }
	var out sealedValue
	if err := s.Open(purposeCode, token, &out); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("Open at expiry = %v, want ErrInvalidToken", err)
	}
	s.now = func() time.Time { return exp.Add(-time.Second) }
	if err := s.Open(purposeCode, token, &out); err != nil {
		t.Errorf("Open before expiry: %v", err)
	}
}

// Seal refuses what Open would refuse as too large, and does not inflate
// characters such as & or < in URIs, which would make a URL-length value
// too large.
func TestSealSize(t *testing.T) {
	s := newTestSealer(t, 1)
	if _, err := s.Seal(purposeClient, sealedValue{Name: strings.Repeat("x", maxSealedSize)}, time.Time{}); !errors.Is(err, errTooLarge) {
		t.Errorf("oversized value: err = %v, want errTooLarge", err)
	}

	in := sealedValue{Name: strings.Repeat("&<>", 900)}
	token, err := s.Seal(purposeClient, in, time.Time{})
	if err != nil {
		t.Fatalf("2700 bytes of &<>: %v", err)
	}
	var out sealedValue
	if err := s.Open(purposeClient, token, &out); err != nil || out != in {
		t.Errorf("Open = %+v, %v", out, err)
	}
}
