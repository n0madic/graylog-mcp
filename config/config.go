package config

import (
	"fmt"
	"io"
	"net/url"
	"os"
	"time"

	"github.com/urfave/cli/v3"
)

const (
	defaultTransport = "stdio"
	defaultBind      = "0.0.0.0:8090"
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
}

// Secret flags have no env Sources: Load reads their env vars itself, so a set
// secret flag was given on the command line, where it shows in process listings.
// The help states their env vars as urfave/cli does for the other flags.
const (
	passwordEnv = "GRAYLOG_PASSWORD"
	tokenEnv    = "GRAYLOG_TOKEN"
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
	}
	// An empty env var means "not set", but urfave/cli reads it as an empty string.
	if cfg.Transport == "" {
		cfg.Transport = defaultTransport
	}
	if cfg.Bind == "" {
		cfg.Bind = defaultBind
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

	// In http transport, credentials are provided per-request via the Authorization
	// header and GRAYLOG_URL can be supplied per-request via X-Graylog-URL. The stdio
	// server and one-shot tool calls build one client from startup configuration.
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

// validateStaticAuth checks what a client built from startup configuration needs.
func (c *Config) validateStaticAuth() error {
	if c.GraylogURL == "" {
		return fmt.Errorf("GRAYLOG_URL is required (env or --url flag)")
	}
	hasToken := c.Token != ""
	hasCredentials := c.Username != "" && c.Password != ""
	if !hasToken && !hasCredentials {
		return fmt.Errorf("authentication required: set GRAYLOG_TOKEN (env or --token flag) or both GRAYLOG_USERNAME and GRAYLOG_PASSWORD")
	}
	return nil
}
