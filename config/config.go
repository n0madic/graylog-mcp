package config

import (
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/urfave/cli/v3"

	"github.com/n0madic/graylog-mcp/oauth"
)

const (
	defaultTransport          = "stdio"
	defaultBind               = "0.0.0.0:8090"
	defaultOAuthRedirectHosts = "claude.ai,claude.com"

	// minAuthTokenLength keeps a guessable value out of GRAYLOG_MCP_AUTH_TOKENS.
	minAuthTokenLength = 16
)

type Config struct {
	GraylogURL    string
	Username      string
	Password      string
	Token         string
	TLSSkipVerify bool
	Timeout       time.Duration
	Transport     string // "stdio" or "http"
	Bind          string // HTTP listen address, e.g. "0.0.0.0:8090"

	// Cloudflare Access in front of the http server: when both are set, every
	// request must carry a valid Access application token, and the server calls
	// Graylog with the caller's own token (X-Graylog-Token) or, without one, with
	// its own credentials (Token or Username/Password), if it has any.
	AccessTeamDomain string // https://<team>.cloudflareaccess.com
	AccessAUD        string // Application Audience (AUD) tag of the Access application

	// AuthTokens gate the http server: when set, every /mcp request must carry
	// one of them in X-Auth-Token before anything else authenticates it.
	// Several values let the token be rotated without downtime.
	AuthTokens []string

	// Built-in OAuth authorization server, on when OAuthKey is set: callers sign
	// in with their own Graylog token and get OAuth tokens that carry it sealed
	// with OAuthKey. Server credentials are not used.
	OAuthKey           []byte        // AES-256 key sealing the OAuth tokens
	PublicURL          string        // origin clients reach the server at: issuer, and resource <PublicURL>/mcp
	OAuthRedirectHosts []string      // https hosts allowed in redirect URIs; loopback http is always allowed
	OAuthAccessTTL     time.Duration // lifetime of an access token
	OAuthRefreshTTL    time.Duration // lifetime of a sign-in, counted from it; refreshing does not extend it

	// AllowedHosts are the Host header values /mcp accepts besides loopback
	// ones; when set, every other Host is refused. Without them mcp-go's DNS
	// rebinding protection refuses only requests that arrive over loopback
	// with another Host, such as those of a proxy on the same host that keeps
	// the public Host header.
	AllowedHosts []string
}

// AccessAuth reports whether the http server authenticates requests with
// Cloudflare Access instead of per-request Graylog credentials.
func (c *Config) AccessAuth() bool {
	return c.AccessTeamDomain != "" && c.AccessAUD != ""
}

// OAuthAuth reports whether the http server runs the built-in OAuth
// authorization server.
func (c *Config) OAuthAuth() bool {
	return len(c.OAuthKey) > 0
}

// HasCredentials reports whether startup configuration holds Graylog
// credentials: a token, or a username with a password.
func (c *Config) HasCredentials() bool {
	return c.Token != "" || (c.Username != "" && c.Password != "")
}

// Secret flags have no env Sources: Load reads their env vars itself, so a set
// secret flag was given on the command line, where it shows in process listings.
// The help states their env vars as urfave/cli does for the other flags.
const (
	passwordEnv   = "GRAYLOG_PASSWORD"
	tokenEnv      = "GRAYLOG_TOKEN"
	authTokensEnv = "GRAYLOG_MCP_AUTH_TOKENS"
	oauthKeyEnv   = "GRAYLOG_MCP_OAUTH_KEY"
)

// Flags returns the global flags. Every flag can also be set from its env var;
// a flag on the command line takes precedence. Tool subcommands inherit them.
func Flags() []cli.Flag {
	return []cli.Flag{
		&cli.StringFlag{Name: "url", Usage: "Graylog base URL", Sources: cli.EnvVars("GRAYLOG_URL")},
		&cli.StringFlag{Name: "username", Usage: "Graylog username", Sources: cli.EnvVars("GRAYLOG_USERNAME")},
		&cli.StringFlag{Name: "password", Usage: "Graylog password [$" + passwordEnv + "]"},
		&cli.StringFlag{Name: "token", Usage: "Graylog API access token (alternative to username/password) [$" + tokenEnv + "]"},
		&cli.BoolFlag{Name: "tls-skip-verify", Usage: "Skip TLS certificate verification", Sources: cli.EnvVars("GRAYLOG_TLS_SKIP_VERIFY")},
		&cli.DurationFlag{Name: "timeout", Value: 30 * time.Second, Usage: "HTTP request timeout", Sources: cli.EnvVars("GRAYLOG_TIMEOUT")},
		&cli.StringFlag{Name: "transport", Value: defaultTransport, Usage: `Transport type: "stdio" or "http" (server only)`, Sources: cli.EnvVars("GRAYLOG_MCP_TRANSPORT")},
		&cli.StringFlag{Name: "bind", Value: defaultBind, Usage: "HTTP listen address (http transport only)", Sources: cli.EnvVars("GRAYLOG_MCP_HTTP_BIND")},
		&cli.StringFlag{Name: "access-team-domain", Usage: "Cloudflare Access team domain, https://<team>.cloudflareaccess.com (http transport only; requires --access-aud)", Sources: cli.EnvVars("GRAYLOG_MCP_ACCESS_TEAM_DOMAIN")},
		&cli.StringFlag{Name: "access-aud", Usage: "Application Audience (AUD) tag of the Cloudflare Access application in front of the server (http transport only)", Sources: cli.EnvVars("GRAYLOG_MCP_ACCESS_AUD")},
		&cli.StringFlag{Name: "auth-tokens", Usage: "Comma-separated shared tokens; every /mcp request must send one in X-Auth-Token (http transport only) [$" + authTokensEnv + "]"},
		&cli.StringFlag{Name: "oauth-key", Usage: "Base64 32-byte key; turns on the built-in OAuth server, where callers sign in with their own Graylog token (http transport only) [$" + oauthKeyEnv + "]"},
		&cli.StringFlag{Name: "public-url", Usage: "Origin clients reach the server at, e.g. https://graylog-mcp.example.com (required with --oauth-key)", Sources: cli.EnvVars("GRAYLOG_MCP_PUBLIC_URL")},
		&cli.StringFlag{Name: "oauth-redirect-hosts", Value: defaultOAuthRedirectHosts, Usage: "Comma-separated https hosts OAuth clients may redirect to; loopback http is always allowed", Sources: cli.EnvVars("GRAYLOG_MCP_OAUTH_REDIRECT_HOSTS")},
		&cli.DurationFlag{Name: "oauth-access-ttl", Value: time.Hour, Usage: "Lifetime of an OAuth access token", Sources: cli.EnvVars("GRAYLOG_MCP_OAUTH_ACCESS_TTL")},
		&cli.DurationFlag{Name: "oauth-refresh-ttl", Value: 30 * 24 * time.Hour, Usage: "Lifetime of an OAuth sign-in; refreshing does not extend it", Sources: cli.EnvVars("GRAYLOG_MCP_OAUTH_REFRESH_TTL")},
		&cli.StringFlag{Name: "allowed-hosts", Usage: "Comma-separated Host header values /mcp accepts besides loopback ones, e.g. the public host name behind a proxy on the same host; any other Host is refused (http transport only)", Sources: cli.EnvVars("GRAYLOG_MCP_ALLOWED_HOSTS")},
	}
}

// Load reads the global flags of cmd and validates them. A one-shot tool call
// never starts a server: it ignores the transport settings and needs a Graylog
// URL and credentials. The server is validated per transport.
func Load(cmd *cli.Command, oneShot bool) (*Config, error) {
	warnings := cmd.Root().ErrWriter
	cfg := &Config{
		GraylogURL:    cmd.String("url"),
		Username:      cmd.String("username"),
		Password:      secret(cmd, "password", passwordEnv, warnings),
		Token:         secret(cmd, "token", tokenEnv, warnings),
		TLSSkipVerify: cmd.Bool("tls-skip-verify"),
		Timeout:       cmd.Duration("timeout"),
		Transport:     cmd.String("transport"),
		Bind:          cmd.String("bind"),

		AccessTeamDomain: strings.TrimSuffix(strings.TrimSpace(cmd.String("access-team-domain")), "/"),
		AccessAUD:        strings.TrimSpace(cmd.String("access-aud")),

		PublicURL:       strings.TrimSuffix(strings.TrimSpace(cmd.String("public-url")), "/"),
		OAuthAccessTTL:  cmd.Duration("oauth-access-ttl"),
		OAuthRefreshTTL: cmd.Duration("oauth-refresh-ttl"),
	}
	authTokens := strings.TrimSpace(secret(cmd, "auth-tokens", authTokensEnv, warnings))
	oauthKey := strings.TrimSpace(secret(cmd, "oauth-key", oauthKeyEnv, warnings))
	redirectHosts := cmd.String("oauth-redirect-hosts")
	allowedHosts := strings.TrimSpace(cmd.String("allowed-hosts"))
	// An empty env var means "not set", but urfave/cli reads it as an empty string.
	if cfg.Transport == "" {
		cfg.Transport = defaultTransport
	}
	if cfg.Bind == "" {
		cfg.Bind = defaultBind
	}
	if strings.TrimSpace(redirectHosts) == "" {
		redirectHosts = defaultOAuthRedirectHosts
	}

	httpServer := !oneShot && cfg.Transport == "http"

	if !oneShot && cfg.Transport != "stdio" && cfg.Transport != "http" {
		return nil, fmt.Errorf("invalid transport %q: must be \"stdio\" or \"http\"", cfg.Transport)
	}

	// In http transport the timeout also sizes the HTTP server's write timeout,
	// which must stay finite.
	if httpServer && cfg.Timeout <= 0 {
		return nil, fmt.Errorf("GRAYLOG_TIMEOUT must be positive in http transport, got %s", cfg.Timeout)
	}

	if cfg.GraylogURL != "" {
		parsedURL, err := url.Parse(cfg.GraylogURL)
		if err != nil {
			return nil, fmt.Errorf("invalid GRAYLOG_URL: %w", err)
		}
		if parsedURL.Scheme != "http" && parsedURL.Scheme != "https" {
			return nil, fmt.Errorf("GRAYLOG_URL must use http or https scheme, got %q", parsedURL.Scheme)
		}
	}

	if cfg.TLSSkipVerify {
		fmt.Fprintf(warnings, "WARNING: TLS certificate verification is disabled. Credentials may be vulnerable to interception.\n")
	}

	if !httpServer && (cfg.AccessTeamDomain != "" || cfg.AccessAUD != "") {
		fmt.Fprintf(warnings, "WARNING: Cloudflare Access settings are ignored outside the http server.\n")
		cfg.AccessTeamDomain, cfg.AccessAUD = "", ""
	}

	if !httpServer && (authTokens != "" || oauthKey != "" || cfg.PublicURL != "") {
		fmt.Fprintf(warnings, "WARNING: X-Auth-Token and OAuth settings are ignored outside the http server.\n")
		authTokens, oauthKey, cfg.PublicURL = "", "", ""
	}
	if !httpServer && allowedHosts != "" {
		fmt.Fprintf(warnings, "WARNING: GRAYLOG_MCP_ALLOWED_HOSTS is ignored outside the http server.\n")
		allowedHosts = ""
	}
	if authTokens != "" {
		if err := cfg.parseAuthTokens(authTokens); err != nil {
			return nil, err
		}
	}
	if allowedHosts != "" {
		if err := cfg.parseAllowedHosts(allowedHosts); err != nil {
			return nil, err
		}
	}
	switch {
	case oauthKey != "":
		if err := cfg.parseOAuth(oauthKey, redirectHosts); err != nil {
			return nil, err
		}
		if cfg.Token != "" || cfg.Username != "" || cfg.Password != "" {
			fmt.Fprintf(warnings, "WARNING: Graylog token or username/password are ignored with OAuth; callers sign in with their own Graylog token.\n")
			cfg.Token, cfg.Username, cfg.Password = "", "", ""
		}
	case cfg.PublicURL != "":
		fmt.Fprintf(warnings, "WARNING: GRAYLOG_MCP_PUBLIC_URL is ignored without GRAYLOG_MCP_OAUTH_KEY.\n")
		cfg.PublicURL = ""
	}

	// Behind Cloudflare Access the http server calls a pinned Graylog URL with
	// the caller's token or its own credentials; Access tells who calls.
	if httpServer && (cfg.AccessTeamDomain != "" || cfg.AccessAUD != "") {
		if err := cfg.validateAccess(); err != nil {
			return nil, err
		}
		return cfg, nil
	}

	// With OAuth the caller's Graylog token comes sealed in the OAuth token.
	// Otherwise in http transport, credentials are provided per-request via the
	// Authorization header and GRAYLOG_URL can be supplied per-request via
	// X-Graylog-URL. The stdio server and one-shot tool calls build one client
	// from startup configuration.
	if httpServer {
		if cfg.Token != "" || cfg.Username != "" || cfg.Password != "" {
			fmt.Fprintf(warnings, "WARNING: Graylog token or username/password are ignored in http transport mode; credentials are provided per-request via the Authorization header.\n")
		}
		return cfg, nil
	}
	if err := cfg.validateStaticAuth(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// secret returns the value of a secret flag, or of its env var when the flag is
// not set. The flag has no env Sources, so a set flag was given on the command
// line, where its value shows in process listings: that gets a warning.
func secret(cmd *cli.Command, flag, env string, warnings io.Writer) string {
	if !cmd.IsSet(flag) {
		return os.Getenv(env)
	}
	fmt.Fprintf(warnings, "WARNING: --%s passed via CLI flag; visible in process listings. Prefer environment variables.\n", flag)
	return cmd.String(flag)
}

// validateAccess checks the http server settings for Cloudflare Access mode.
func (c *Config) validateAccess() error {
	if c.AccessTeamDomain == "" || c.AccessAUD == "" {
		return fmt.Errorf("both GRAYLOG_MCP_ACCESS_TEAM_DOMAIN and GRAYLOG_MCP_ACCESS_AUD are required for Cloudflare Access")
	}
	u, err := url.Parse(c.AccessTeamDomain)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("GRAYLOG_MCP_ACCESS_TEAM_DOMAIN must look like https://<team>.cloudflareaccess.com, got %q", c.AccessTeamDomain)
	}
	if c.GraylogURL == "" {
		return fmt.Errorf("GRAYLOG_URL is required in Cloudflare Access mode")
	}
	// The service account is optional: without one, every caller sends their
	// own Graylog token. Half of a username/password pair is a mistake.
	if (c.Username != "" || c.Password != "") && c.Token == "" {
		if err := c.validateStaticAuth(); err != nil {
			return fmt.Errorf("service account for Cloudflare Access mode: %w", err)
		}
	}
	return nil
}

// parseAuthTokens sets AuthTokens from the comma-separated value of
// GRAYLOG_MCP_AUTH_TOKENS. Errors never include a token.
func (c *Config) parseAuthTokens(raw string) error {
	for i, token := range strings.Split(raw, ",") {
		token = strings.TrimSpace(token)
		if len(token) < minAuthTokenLength {
			return fmt.Errorf("GRAYLOG_MCP_AUTH_TOKENS entry %d is shorter than %d characters", i+1, minAuthTokenLength)
		}
		c.AuthTokens = append(c.AuthTokens, token)
	}
	return nil
}

// parseAllowedHosts sets AllowedHosts from the comma-separated value of
// GRAYLOG_MCP_ALLOWED_HOSTS: host names or host:port, as a Host header has them.
func (c *Config) parseAllowedHosts(raw string) error {
	for _, host := range strings.Split(raw, ",") {
		host = strings.TrimSpace(host)
		if host == "" || strings.ContainsAny(host, "/@?# ") {
			return fmt.Errorf("GRAYLOG_MCP_ALLOWED_HOSTS must list host names or host:port, e.g. graylog-mcp.example.com, got %q", raw)
		}
		c.AllowedHosts = append(c.AllowedHosts, host)
	}
	return nil
}

// parseOAuth sets and checks the settings of the built-in OAuth server.
func (c *Config) parseOAuth(rawKey, redirectHosts string) error {
	key, err := base64.StdEncoding.DecodeString(rawKey)
	if err != nil || len(key) != oauth.KeySize {
		return fmt.Errorf("GRAYLOG_MCP_OAUTH_KEY must be %d random bytes in base64, e.g. from openssl rand -base64 %d", oauth.KeySize, oauth.KeySize)
	}
	c.OAuthKey = key

	if err := validatePublicURL(c.PublicURL); err != nil {
		return err
	}
	if c.GraylogURL == "" {
		return fmt.Errorf("GRAYLOG_URL is required with OAuth")
	}
	if c.OAuthAccessTTL <= 0 || c.OAuthRefreshTTL <= 0 {
		return fmt.Errorf("GRAYLOG_MCP_OAUTH_ACCESS_TTL and GRAYLOG_MCP_OAUTH_REFRESH_TTL must be positive, got %s and %s", c.OAuthAccessTTL, c.OAuthRefreshTTL)
	}
	for _, host := range strings.Split(redirectHosts, ",") {
		host = strings.ToLower(strings.TrimSpace(host))
		if host == "" || strings.ContainsAny(host, "/:@?# ") {
			return fmt.Errorf("GRAYLOG_MCP_OAUTH_REDIRECT_HOSTS must list bare host names, e.g. claude.ai,claude.com, got %q", redirectHosts)
		}
		c.OAuthRedirectHosts = append(c.OAuthRedirectHosts, host)
	}
	return nil
}

// validatePublicURL checks GRAYLOG_MCP_PUBLIC_URL: an https origin, or an http
// one on a loopback host for a server on the developer's machine.
func validatePublicURL(raw string) error {
	if raw == "" {
		return fmt.Errorf("GRAYLOG_MCP_PUBLIC_URL is required with OAuth")
	}
	// The issuer and every endpoint URL are built from raw, so it must not
	// keep an empty query or fragment, which url.Parse drops.
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Path != "" || strings.ContainsAny(raw, "?#") {
		return fmt.Errorf("GRAYLOG_MCP_PUBLIC_URL must be an origin like https://graylog-mcp.example.com, got %q", raw)
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if host := u.Hostname(); host == "localhost" || net.ParseIP(host).IsLoopback() {
			return nil
		}
	}
	return fmt.Errorf("GRAYLOG_MCP_PUBLIC_URL must use https (http only for localhost), got %q", raw)
}

// validateStaticAuth checks what a client built from startup configuration needs.
func (c *Config) validateStaticAuth() error {
	if c.GraylogURL == "" {
		return fmt.Errorf("GRAYLOG_URL is required (env or --url flag)")
	}
	if !c.HasCredentials() {
		return fmt.Errorf("authentication required: set GRAYLOG_TOKEN (env or --token flag) or both GRAYLOG_USERNAME and GRAYLOG_PASSWORD")
	}
	return nil
}
