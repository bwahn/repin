// Package reporter implements repin-agent's one-way, pull-only remote
// telemetry sender: it POSTs pkg/telemetry documents (Heartbeat,
// FleetSnapshot) to a repin-platform ingest endpoint and never opens an
// inbound listener, polls for commands, or accepts remote patch/rollback
// triggers.
//
// Two authentication modes are supported, matching repin-platform's
// machine-ingest contract:
//
//   - "token": a bearer token (read from an env var or a file, never a CLI
//     flag) sent as "Authorization: Bearer <token>". The platform maps the
//     token to a tenant via a server-side SHA-256 hash lookup; this package
//     never sends a tenant identifier itself.
//   - "mtls": a client TLS certificate presented during the handshake. The
//     platform maps the certificate to a tenant via its CN or, preferably,
//     a DNS or URI Subject Alternative Name — prefer SAN-based certificates
//     over relying on CN alone, since CN matching is deprecated guidance in
//     modern TLS tooling and SANs support clearer per-host/per-tenant
//     naming.
//
// In both modes, repin-platform derives the tenant strictly from the
// verified credential; this package never populates a tenant_id in the
// JSON body and never sets an X-Tenant-ID header.
package reporter

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"time"
)

// AuthMode selects how a Client authenticates to the ingest endpoint.
type AuthMode string

const (
	AuthDisabled AuthMode = "disabled"
	AuthToken    AuthMode = "token"
	AuthMTLS     AuthMode = "mtls"
)

// Default tunables applied by Validate when the corresponding Config field
// is left at its zero value.
const (
	DefaultTimeout          = 10 * time.Second
	DefaultMaxRetries       = 5
	DefaultMaxResponseBytes = 64 * 1024
	DefaultUserAgent        = "repin-agent-reporter/dev"
)

// Config configures a Client. Construct one and pass it to NewClient, which
// calls Validate and fails fast on any misconfiguration (a problem distinct
// from the fail-soft transient network errors SendHeartbeat/SendSnapshot
// return).
type Config struct {
	// BaseURL is the repin-platform ingest base, e.g.
	// "https://tenant.example.com". A trailing slash is trimmed by
	// Validate. "/api/v1/ingest/heartbeat" or "/api/v1/ingest/snapshot" is
	// appended by the Client.
	BaseURL string

	AuthMode AuthMode

	// TokenEnv and TokenFile are mutually exclusive sources for the bearer
	// token used when AuthMode == AuthToken. Exactly one must be set. The
	// token is never accepted via a CLI flag or logged/embedded in error
	// messages.
	TokenEnv  string
	TokenFile string

	// CertFile, KeyFile, and CAFile are PEM file paths used when
	// AuthMode == AuthMTLS. CAFile is optional; when set, it pins the
	// server certificate's trust root instead of the system pool.
	CertFile string
	KeyFile  string
	CAFile   string

	// Timeout bounds each individual HTTP request attempt.
	Timeout time.Duration
	// MaxRetries bounds the number of retry attempts after the first
	// attempt (total attempts <= MaxRetries+1).
	MaxRetries int
	// MaxResponseBytes caps how much of a response body is read.
	MaxResponseBytes int64
	// UserAgent is sent as the User-Agent header. Callers should derive
	// this from their own build version metadata (see cmd/repin-agent's
	// ldflags-overridden agentVersion) rather than hardcoding it.
	UserAgent string

	// AllowInsecureHTTP explicitly opts into a plain http:// BaseURL for a
	// non-loopback host. Without it, only loopback http:// is accepted.
	// Never honored for AuthMode == AuthMTLS, which always requires https.
	AllowInsecureHTTP bool

	// MaxIdleConnsPerHost bounds the underlying http.Transport's idle
	// connection pool per host (and, mirrored, its total idle connection
	// pool). Zero leaves Go's transport default (2 per host) in place,
	// matching every existing caller's behavior unchanged. A caller driving
	// many concurrent goroutines against one BaseURL host through a single
	// shared Client (e.g. cmd/repin-sim simulating thousands of hosts)
	// should set this to roughly its worker/goroutine count to avoid
	// constantly reopening connections.
	MaxIdleConnsPerHost int
}

// resolved holds the validated, ready-to-use derivation of a Config.
type resolved struct {
	baseURL   string
	token     string
	tlsConfig *tls.Config
}

// Validate normalizes and checks cfg, returning the resolved values a
// Client needs. It resolves the token or certificate material eagerly so
// that misconfiguration is reported once, at construction time, rather
// than on the first Send call.
func (cfg Config) Validate() (resolved, error) {
	var r resolved

	baseURL := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if baseURL == "" {
		return r, errors.New("reporter: base URL is required")
	}
	u, err := url.Parse(baseURL)
	if err != nil {
		return r, fmt.Errorf("reporter: invalid base URL: %w", err)
	}
	switch u.Scheme {
	case "https":
		// always fine
	case "http":
		if cfg.AuthMode == AuthMTLS {
			return r, errors.New("reporter: mtls auth requires an https base URL")
		}
		if !isLoopbackHost(u.Hostname()) && !cfg.AllowInsecureHTTP {
			return r, errors.New("reporter: http base URL is only allowed for loopback hosts unless AllowInsecureHTTP is set")
		}
	default:
		return r, fmt.Errorf("reporter: base URL scheme %q must be http or https", u.Scheme)
	}
	r.baseURL = baseURL

	switch cfg.AuthMode {
	case AuthDisabled:
		// nothing to resolve
	case AuthToken:
		token, err := resolveToken(cfg.TokenEnv, cfg.TokenFile)
		if err != nil {
			return r, err
		}
		r.token = token
	case AuthMTLS:
		tlsConfig, err := buildMTLSConfig(cfg.CertFile, cfg.KeyFile, cfg.CAFile)
		if err != nil {
			return r, err
		}
		r.tlsConfig = tlsConfig
	default:
		return r, fmt.Errorf("reporter: unknown auth mode %q", cfg.AuthMode)
	}

	return r, nil
}

func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func resolveToken(tokenEnv, tokenFile string) (string, error) {
	switch {
	case tokenEnv != "" && tokenFile != "":
		return "", errors.New("reporter: token auth requires exactly one of TokenEnv or TokenFile, not both")
	case tokenEnv != "":
		v, ok := os.LookupEnv(tokenEnv)
		if !ok {
			return "", fmt.Errorf("reporter: token env var %q is not set", tokenEnv)
		}
		v = strings.TrimRight(v, "\r\n")
		if v == "" {
			return "", fmt.Errorf("reporter: token env var %q is empty", tokenEnv)
		}
		return v, nil
	case tokenFile != "":
		info, err := os.Stat(tokenFile)
		if err != nil {
			return "", fmt.Errorf("reporter: token file: %w", err)
		}
		if info.Mode().Perm()&0o077 != 0 {
			return "", fmt.Errorf("reporter: token file %q has overly permissive permissions %v, expected at most 0600", tokenFile, info.Mode().Perm())
		}
		raw, err := os.ReadFile(tokenFile)
		if err != nil {
			return "", fmt.Errorf("reporter: token file: %w", err)
		}
		v := strings.TrimRight(string(raw), "\r\n")
		if v == "" {
			return "", fmt.Errorf("reporter: token file %q is empty", tokenFile)
		}
		return v, nil
	default:
		return "", errors.New("reporter: token auth requires TokenEnv or TokenFile to be set")
	}
}

func buildMTLSConfig(certFile, keyFile, caFile string) (*tls.Config, error) {
	if certFile == "" || keyFile == "" {
		return nil, errors.New("reporter: mtls auth requires CertFile and KeyFile")
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("reporter: loading client keypair: %w", err)
	}

	tlsConfig := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
	}

	if caFile != "" {
		pemBytes, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("reporter: reading CA file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("reporter: CA file %q contains no usable certificates", caFile)
		}
		tlsConfig.RootCAs = pool
	}

	return tlsConfig, nil
}
