package config_test

import (
	"bytes"
	"context"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/n0madic/graylog-mcp/config"
	"github.com/urfave/cli/v3"
)

var graylogEnvVars = []string{
	"GRAYLOG_URL",
	"GRAYLOG_USERNAME",
	"GRAYLOG_PASSWORD",
	"GRAYLOG_TOKEN",
	"GRAYLOG_TLS_SKIP_VERIFY",
	"GRAYLOG_TIMEOUT",
	"GRAYLOG_MCP_TRANSPORT",
	"GRAYLOG_MCP_HTTP_BIND",
	"GRAYLOG_MCP_ACCESS_TEAM_DOMAIN",
	"GRAYLOG_MCP_ACCESS_AUD",
}

// clearGraylogEnv unsets every configuration env var for the test, so the
// developer's own environment cannot leak into it.
func clearGraylogEnv(t *testing.T) {
	t.Helper()
	for _, key := range graylogEnvVars {
		t.Setenv(key, "") // registers the restore on cleanup
		os.Unsetenv(key)
	}
}

// load parses args with the global flags and calls config.Load, as the root
// command (oneShot=false) or a tool subcommand (oneShot=true) does.
func load(t *testing.T, oneShot bool, args ...string) (*config.Config, error) {
	t.Helper()
	cfg, _, err := loadWithWarnings(t, oneShot, args...)
	return cfg, err
}

// loadWithWarnings is load that also returns what Load wrote to the command's
// ErrWriter.
func loadWithWarnings(t *testing.T, oneShot bool, args ...string) (*config.Config, string, error) {
	t.Helper()
	var cfg *config.Config
	var loadErr error
	var stderr bytes.Buffer
	cmd := &cli.Command{
		Name:      "graylog-mcp",
		Flags:     config.Flags(),
		ErrWriter: &stderr,
		Action: func(_ context.Context, cmd *cli.Command) error {
			cfg, loadErr = config.Load(cmd, oneShot)
			return nil
		},
	}
	if err := cmd.Run(context.Background(), append([]string{"graylog-mcp"}, args...)); err != nil {
		return nil, stderr.String(), err
	}
	return cfg, stderr.String(), loadErr
}

func TestLoad_InvalidTLSSkipVerify(t *testing.T) {
	clearGraylogEnv(t)
	t.Setenv("GRAYLOG_TLS_SKIP_VERIFY", "yes")
	if _, err := load(t, false); err == nil {
		t.Error("expected error for invalid GRAYLOG_TLS_SKIP_VERIFY value 'yes'")
	}
}

func TestLoad_InvalidTimeout(t *testing.T) {
	clearGraylogEnv(t)
	t.Setenv("GRAYLOG_TIMEOUT", "not-a-duration")
	if _, err := load(t, false); err == nil {
		t.Error("expected error for invalid GRAYLOG_TIMEOUT value")
	}
}

func TestLoad_StdioMissingCredentials(t *testing.T) {
	clearGraylogEnv(t)
	t.Setenv("GRAYLOG_URL", "https://graylog.example.com")
	t.Setenv("GRAYLOG_MCP_TRANSPORT", "stdio")

	if _, err := load(t, false); err == nil {
		t.Error("expected error when stdio transport has no credentials")
	}
}

func TestLoad_HTTPTransportNoURL(t *testing.T) {
	clearGraylogEnv(t)
	t.Setenv("GRAYLOG_MCP_TRANSPORT", "http")

	if _, err := load(t, false); err != nil {
		t.Errorf("http transport without URL should succeed, got: %v", err)
	}
}

func TestLoad_ValidTLSSkipVerify(t *testing.T) {
	for val, want := range map[string]bool{"true": true, "false": false, "1": true, "0": false, "TRUE": true, "FALSE": false} {
		clearGraylogEnv(t)
		t.Setenv("GRAYLOG_TLS_SKIP_VERIFY", val)
		// Provide required fields so Load() succeeds past the TLS check.
		t.Setenv("GRAYLOG_URL", "https://graylog.example.com")
		t.Setenv("GRAYLOG_TOKEN", "mytoken")

		cfg, err := load(t, false)
		if err != nil {
			t.Errorf("GRAYLOG_TLS_SKIP_VERIFY=%q should be valid, got: %v", val, err)
			continue
		}
		if cfg.TLSSkipVerify != want {
			t.Errorf("GRAYLOG_TLS_SKIP_VERIFY=%q: got %v, want %v", val, cfg.TLSSkipVerify, want)
		}
	}
}

// Regression: GRAYLOG_TIMEOUT=0 in http transport left the HTTP server without a
// write timeout, so clients that never read responses held connections forever.
func TestLoad_HTTPTransportRejectsNonPositiveTimeout(t *testing.T) {
	for _, timeout := range []string{"0s", "-5s"} {
		clearGraylogEnv(t)
		t.Setenv("GRAYLOG_MCP_TRANSPORT", "http")
		t.Setenv("GRAYLOG_TIMEOUT", timeout)

		if _, err := load(t, false); err == nil {
			t.Errorf("GRAYLOG_TIMEOUT=%s: expected an error in http transport", timeout)
		}
	}
}

func TestLoad_FlagOverridesEnv(t *testing.T) {
	clearGraylogEnv(t)
	t.Setenv("GRAYLOG_URL", "https://env.example.com")
	t.Setenv("GRAYLOG_TOKEN", "env-token")

	cfg, err := load(t, false, "--url", "https://flag.example.com")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.GraylogURL != "https://flag.example.com" {
		t.Errorf("GraylogURL = %q, want the --url flag value", cfg.GraylogURL)
	}
	if cfg.Token != "env-token" {
		t.Errorf("Token = %q, want the GRAYLOG_TOKEN value", cfg.Token)
	}
}

// Regression: the warning compared --token with GRAYLOG_TOKEN, so a flag equal to
// the exported env var (--token "$GRAYLOG_TOKEN") went into process listings
// without a warning.
func TestLoad_SecretFlagWarning(t *testing.T) {
	for _, tc := range []struct {
		name         string
		args         []string
		wantWarnings []string
		wantPassword string
		wantToken    string
	}{
		{name: "env only", wantPassword: "env-pass", wantToken: "env-token"},
		{name: "flag equal to env", args: []string{"--token", "env-token"}, wantWarnings: []string{"--token"}, wantPassword: "env-pass", wantToken: "env-token"},
		{name: "flags differ from env", args: []string{"--password", "flag-pass", "--token", "flag-token"}, wantWarnings: []string{"--password", "--token"}, wantPassword: "flag-pass", wantToken: "flag-token"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clearGraylogEnv(t)
			t.Setenv("GRAYLOG_URL", "https://graylog.example.com")
			t.Setenv("GRAYLOG_PASSWORD", "env-pass")
			t.Setenv("GRAYLOG_TOKEN", "env-token")

			cfg, warnings, err := loadWithWarnings(t, false, tc.args...)
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if cfg.Password != tc.wantPassword || cfg.Token != tc.wantToken {
				t.Errorf("password=%q token=%q, want %q and %q", cfg.Password, cfg.Token, tc.wantPassword, tc.wantToken)
			}
			for _, flag := range []string{"--password", "--token"} {
				want := slices.Contains(tc.wantWarnings, flag)
				if got := strings.Contains(warnings, "WARNING: "+flag+" passed via CLI flag"); got != want {
					t.Errorf("%s warning printed = %v, want %v; stderr:\n%s", flag, got, want, warnings)
				}
			}
		})
	}
}

// The stdlib flag package accepted long flags with a single dash; the switch to
// urfave/cli must keep that syntax working.
func TestLoad_SingleDashLongFlags(t *testing.T) {
	clearGraylogEnv(t)

	cfg, err := load(t, false, "-url", "https://graylog.example.com", "-username", "admin", "-password", "secret", "-timeout", "5s", "-tls-skip-verify")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.GraylogURL != "https://graylog.example.com" || cfg.Username != "admin" || cfg.Password != "secret" {
		t.Errorf("unexpected credentials: %+v", cfg)
	}
	if cfg.Timeout != 5*time.Second {
		t.Errorf("Timeout = %s, want 5s", cfg.Timeout)
	}
	if !cfg.TLSSkipVerify {
		t.Error("TLSSkipVerify = false, want true")
	}
}

// Empty env vars mean "not set", as they did with os.Getenv defaults.
func TestLoad_EmptyEnvKeepsDefaults(t *testing.T) {
	clearGraylogEnv(t)
	t.Setenv("GRAYLOG_URL", "https://graylog.example.com")
	t.Setenv("GRAYLOG_TOKEN", "mytoken")
	t.Setenv("GRAYLOG_MCP_TRANSPORT", "")
	t.Setenv("GRAYLOG_MCP_HTTP_BIND", "")
	t.Setenv("GRAYLOG_TIMEOUT", "")
	t.Setenv("GRAYLOG_TLS_SKIP_VERIFY", "")

	cfg, err := load(t, false)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Transport != "stdio" {
		t.Errorf("Transport = %q, want stdio", cfg.Transport)
	}
	if cfg.Bind != "0.0.0.0:8090" {
		t.Errorf("Bind = %q, want 0.0.0.0:8090", cfg.Bind)
	}
	if cfg.Timeout != 30*time.Second {
		t.Errorf("Timeout = %s, want 30s", cfg.Timeout)
	}
	if cfg.TLSSkipVerify {
		t.Error("TLSSkipVerify = true, want false")
	}
}

// A one-shot tool call never starts a server, so the transport settings (the
// Docker image sets GRAYLOG_MCP_TRANSPORT=http) must not affect it.
func TestLoad_OneShotIgnoresTransport(t *testing.T) {
	for _, transport := range []string{"http", "bogus"} {
		clearGraylogEnv(t)
		t.Setenv("GRAYLOG_URL", "https://graylog.example.com")
		t.Setenv("GRAYLOG_TOKEN", "mytoken")
		t.Setenv("GRAYLOG_MCP_TRANSPORT", transport)
		t.Setenv("GRAYLOG_TIMEOUT", "0s")

		if _, err := load(t, true); err != nil {
			t.Errorf("transport %q: one-shot call should succeed, got: %v", transport, err)
		}
	}
}

// A one-shot tool call needs a static client whatever the transport.
func TestLoad_OneShotRequiresStaticAuth(t *testing.T) {
	for name, env := range map[string]map[string]string{
		"no url":         {"GRAYLOG_TOKEN": "mytoken"},
		"no credentials": {"GRAYLOG_URL": "https://graylog.example.com"},
		"username only":  {"GRAYLOG_URL": "https://graylog.example.com", "GRAYLOG_USERNAME": "admin"},
	} {
		clearGraylogEnv(t)
		t.Setenv("GRAYLOG_MCP_TRANSPORT", "http")
		for k, v := range env {
			t.Setenv(k, v)
		}

		if _, err := load(t, true); err == nil {
			t.Errorf("%s: expected an error for a one-shot call", name)
		}
	}
}

// setAccessHTTPEnv sets a valid http server behind Cloudflare Access.
func setAccessHTTPEnv(t *testing.T) {
	t.Helper()
	clearGraylogEnv(t)
	t.Setenv("GRAYLOG_MCP_TRANSPORT", "http")
	t.Setenv("GRAYLOG_URL", "https://graylog.example.com")
	t.Setenv("GRAYLOG_TOKEN", "service-token")
	t.Setenv("GRAYLOG_MCP_ACCESS_TEAM_DOMAIN", "https://team.cloudflareaccess.com")
	t.Setenv("GRAYLOG_MCP_ACCESS_AUD", "aud-tag")
}

func TestLoad_AccessAuth(t *testing.T) {
	setAccessHTTPEnv(t)
	cfg, warnings, err := loadWithWarnings(t, false)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.AccessAuth() {
		t.Error("AccessAuth() = false, want true")
	}
	if cfg.AccessTeamDomain != "https://team.cloudflareaccess.com" || cfg.AccessAUD != "aud-tag" {
		t.Errorf("access settings = %q, %q", cfg.AccessTeamDomain, cfg.AccessAUD)
	}
	// The server-held credentials are used, not ignored.
	if strings.Contains(warnings, "ignored") {
		t.Errorf("unexpected warning: %s", warnings)
	}
	if !cfg.HasCredentials() {
		t.Error("HasCredentials() = false with GRAYLOG_TOKEN set")
	}
}

// Without a service account every caller sends their own Graylog token.
func TestLoad_AccessAuthWithoutServiceAccount(t *testing.T) {
	setAccessHTTPEnv(t)
	t.Setenv("GRAYLOG_TOKEN", "")
	cfg, err := load(t, false)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.AccessAuth() || cfg.HasCredentials() {
		t.Errorf("AccessAuth() = %v, HasCredentials() = %v, want true, false", cfg.AccessAuth(), cfg.HasCredentials())
	}
}

// The service account may be a username and password instead of a token.
func TestLoad_AccessAuthUsernamePasswordServiceAccount(t *testing.T) {
	setAccessHTTPEnv(t)
	t.Setenv("GRAYLOG_TOKEN", "")
	t.Setenv("GRAYLOG_USERNAME", "svc")
	t.Setenv("GRAYLOG_PASSWORD", "secret")
	cfg, err := load(t, false)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.HasCredentials() {
		t.Error("HasCredentials() = false with GRAYLOG_USERNAME and GRAYLOG_PASSWORD set")
	}
}

func TestLoad_AccessAuthFlags(t *testing.T) {
	clearGraylogEnv(t)
	t.Setenv("GRAYLOG_TOKEN", "service-token")
	cfg, err := load(t, false,
		"--transport", "http", "--url", "https://graylog.example.com",
		"--access-team-domain", "https://team.cloudflareaccess.com", "--access-aud", "aud-tag")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.AccessAuth() {
		t.Error("AccessAuth() = false, want true")
	}
}

func TestLoad_AccessAuthRejects(t *testing.T) {
	tests := map[string]map[string]string{
		"team domain without aud":   {"GRAYLOG_MCP_ACCESS_AUD": ""},
		"aud without team domain":   {"GRAYLOG_MCP_ACCESS_TEAM_DOMAIN": ""},
		"no graylog url":            {"GRAYLOG_URL": ""},
		"username without password": {"GRAYLOG_TOKEN": "", "GRAYLOG_USERNAME": "svc"},
		"password without username": {"GRAYLOG_TOKEN": "", "GRAYLOG_PASSWORD": "secret"},
		"plain http team domain":    {"GRAYLOG_MCP_ACCESS_TEAM_DOMAIN": "http://team.cloudflareaccess.com"},
		"team domain with path":     {"GRAYLOG_MCP_ACCESS_TEAM_DOMAIN": "https://team.cloudflareaccess.com/cdn-cgi/access/certs"},
		"bare team name":            {"GRAYLOG_MCP_ACCESS_TEAM_DOMAIN": "team"},
	}
	for name, env := range tests {
		t.Run(name, func(t *testing.T) {
			setAccessHTTPEnv(t)
			for k, v := range env {
				t.Setenv(k, v)
			}
			if _, err := load(t, false); err == nil {
				t.Error("expected an error")
			}
		})
	}
}

// Access settings only apply to the http server; stdio and one-shot calls warn.
func TestLoad_AccessIgnoredOutsideHTTP(t *testing.T) {
	for name, oneShot := range map[string]bool{"stdio": false, "one-shot": true} {
		t.Run(name, func(t *testing.T) {
			setAccessHTTPEnv(t)
			t.Setenv("GRAYLOG_MCP_TRANSPORT", "stdio")
			cfg, warnings, err := loadWithWarnings(t, oneShot)
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if cfg.AccessAuth() {
				t.Error("AccessAuth() = true outside the http server")
			}
			if !strings.Contains(warnings, "Cloudflare Access settings are ignored") {
				t.Errorf("missing warning, got: %q", warnings)
			}
		})
	}
}
