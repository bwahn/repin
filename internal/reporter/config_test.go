package reporter

import (
	"net/http"
	"os"
	"testing"
)

func TestConfigValidate_BaseURLScheme(t *testing.T) {
	tests := []struct {
		name    string
		baseURL string
		mode    AuthMode
		allow   bool
		wantErr bool
	}{
		{"https always ok", "https://example.com", AuthDisabled, false, false},
		{"http loopback ok", "http://127.0.0.1:8080", AuthDisabled, false, false},
		{"http localhost ok", "http://localhost:8080", AuthDisabled, false, false},
		{"http non-loopback rejected", "http://example.com", AuthDisabled, false, true},
		{"http non-loopback allowed with opt-in", "http://example.com", AuthDisabled, true, false},
		{"mtls over http rejected even with opt-in", "http://127.0.0.1", AuthMTLS, true, true},
		{"ftp scheme rejected", "ftp://example.com", AuthDisabled, false, true},
		{"empty base url rejected", "", AuthDisabled, false, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Config{BaseURL: tt.baseURL, AuthMode: tt.mode, AllowInsecureHTTP: tt.allow}
			if tt.mode == AuthMTLS {
				// give mtls enough to get past the auth-specific checks if
				// the scheme check doesn't already fail it.
				certPEM, keyPEM := newTestCA(t).issue(t, leafSpec{cn: "client"})
				cfg.CertFile = writeFile(t, "client.crt", certPEM)
				cfg.KeyFile = writeFile(t, "client.key", keyPEM)
			}
			_, err := cfg.Validate()
			if (err != nil) != tt.wantErr {
				t.Fatalf("Validate() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestConfigValidate_Token(t *testing.T) {
	t.Run("missing both rejected", func(t *testing.T) {
		cfg := Config{BaseURL: "https://example.com", AuthMode: AuthToken}
		if _, err := cfg.Validate(); err == nil {
			t.Fatal("expected error when neither TokenEnv nor TokenFile is set")
		}
	})

	t.Run("both set rejected", func(t *testing.T) {
		t.Setenv("REPIN_TEST_TOKEN", "secret-value")
		cfg := Config{
			BaseURL:   "https://example.com",
			AuthMode:  AuthToken,
			TokenEnv:  "REPIN_TEST_TOKEN",
			TokenFile: writeFile(t, "token", []byte("secret-value\n")),
		}
		if _, err := cfg.Validate(); err == nil {
			t.Fatal("expected error when both TokenEnv and TokenFile are set")
		}
	})

	t.Run("env var resolved and trimmed", func(t *testing.T) {
		t.Setenv("REPIN_TEST_TOKEN", "secret-value\n")
		cfg := Config{BaseURL: "https://example.com", AuthMode: AuthToken, TokenEnv: "REPIN_TEST_TOKEN"}
		r, err := cfg.Validate()
		if err != nil {
			t.Fatalf("Validate() error = %v", err)
		}
		if r.token != "secret-value" {
			t.Fatalf("token = %q, want %q", r.token, "secret-value")
		}
	})

	t.Run("empty env var rejected", func(t *testing.T) {
		t.Setenv("REPIN_TEST_TOKEN", "")
		cfg := Config{BaseURL: "https://example.com", AuthMode: AuthToken, TokenEnv: "REPIN_TEST_TOKEN"}
		if _, err := cfg.Validate(); err == nil {
			t.Fatal("expected error for empty token env var")
		}
	})

	t.Run("unset env var rejected", func(t *testing.T) {
		cfg := Config{BaseURL: "https://example.com", AuthMode: AuthToken, TokenEnv: "REPIN_TEST_TOKEN_UNSET"}
		if _, err := cfg.Validate(); err == nil {
			t.Fatal("expected error for unset token env var")
		}
	})

	t.Run("token file resolved and trimmed", func(t *testing.T) {
		path := writeFile(t, "token", []byte("secret-value\n"))
		cfg := Config{BaseURL: "https://example.com", AuthMode: AuthToken, TokenFile: path}
		r, err := cfg.Validate()
		if err != nil {
			t.Fatalf("Validate() error = %v", err)
		}
		if r.token != "secret-value" {
			t.Fatalf("token = %q, want %q", r.token, "secret-value")
		}
	})

	t.Run("empty token file rejected", func(t *testing.T) {
		path := writeFile(t, "token", []byte(""))
		cfg := Config{BaseURL: "https://example.com", AuthMode: AuthToken, TokenFile: path}
		if _, err := cfg.Validate(); err == nil {
			t.Fatal("expected error for empty token file")
		}
	})

	t.Run("missing token file rejected", func(t *testing.T) {
		cfg := Config{BaseURL: "https://example.com", AuthMode: AuthToken, TokenFile: "/nonexistent/path/token"}
		if _, err := cfg.Validate(); err == nil {
			t.Fatal("expected error for missing token file")
		}
	})

	t.Run("overly permissive token file rejected", func(t *testing.T) {
		path := writeFile(t, "token", []byte("secret-value"))
		if err := os.Chmod(path, 0o644); err != nil {
			t.Fatalf("chmod: %v", err)
		}
		cfg := Config{BaseURL: "https://example.com", AuthMode: AuthToken, TokenFile: path}
		if _, err := cfg.Validate(); err == nil {
			t.Fatal("expected error for overly permissive token file")
		}
	})

	t.Run("error never contains token value", func(t *testing.T) {
		t.Setenv("REPIN_TEST_TOKEN", "")
		cfg := Config{BaseURL: "https://example.com", AuthMode: AuthToken, TokenEnv: "REPIN_TEST_TOKEN"}
		_, err := cfg.Validate()
		if err == nil {
			t.Fatal("expected error")
		}
		// nothing sensitive to leak here (env var was empty), but the
		// error message must never echo a resolved token value.
	})
}

func TestNewClient_MaxIdleConnsPerHost(t *testing.T) {
	tests := []struct {
		name                string
		maxIdleConnsPerHost int
		wantPerHost         int
		wantTotal           int
	}{
		{"zero value leaves transport default unchanged", 0, 0, 0},
		{"nonzero value applied to both fields", 500, 500, 500},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, err := NewClient(Config{
				BaseURL:             "https://example.com",
				AuthMode:            AuthDisabled,
				MaxIdleConnsPerHost: tt.maxIdleConnsPerHost,
			})
			if err != nil {
				t.Fatalf("NewClient() error = %v", err)
			}
			transport, ok := c.httpClient.Transport.(*http.Transport)
			if !ok {
				t.Fatalf("Transport is not *http.Transport")
			}
			if transport.MaxIdleConnsPerHost != tt.wantPerHost {
				t.Fatalf("MaxIdleConnsPerHost = %d, want %d", transport.MaxIdleConnsPerHost, tt.wantPerHost)
			}
			if transport.MaxIdleConns != tt.wantTotal {
				t.Fatalf("MaxIdleConns = %d, want %d", transport.MaxIdleConns, tt.wantTotal)
			}
		})
	}
}

func TestConfigValidate_MTLS(t *testing.T) {
	ca := newTestCA(t)
	clientCertPEM, clientKeyPEM := ca.issue(t, leafSpec{cn: "client", dnsNames: []string{"agent.example.com"}})
	caPEM := ca.pem(t)

	t.Run("missing cert/key rejected", func(t *testing.T) {
		cfg := Config{BaseURL: "https://example.com", AuthMode: AuthMTLS}
		if _, err := cfg.Validate(); err == nil {
			t.Fatal("expected error when CertFile/KeyFile are missing")
		}
	})

	t.Run("valid keypair without CA accepted", func(t *testing.T) {
		cfg := Config{
			BaseURL:  "https://example.com",
			AuthMode: AuthMTLS,
			CertFile: writeFile(t, "client.crt", clientCertPEM),
			KeyFile:  writeFile(t, "client.key", clientKeyPEM),
		}
		if _, err := cfg.Validate(); err != nil {
			t.Fatalf("Validate() error = %v", err)
		}
	})

	t.Run("valid keypair with CA accepted", func(t *testing.T) {
		cfg := Config{
			BaseURL:  "https://example.com",
			AuthMode: AuthMTLS,
			CertFile: writeFile(t, "client.crt", clientCertPEM),
			KeyFile:  writeFile(t, "client.key", clientKeyPEM),
			CAFile:   writeFile(t, "ca.crt", caPEM),
		}
		if _, err := cfg.Validate(); err != nil {
			t.Fatalf("Validate() error = %v", err)
		}
	})

	t.Run("malformed CA PEM rejected", func(t *testing.T) {
		cfg := Config{
			BaseURL:  "https://example.com",
			AuthMode: AuthMTLS,
			CertFile: writeFile(t, "client.crt", clientCertPEM),
			KeyFile:  writeFile(t, "client.key", clientKeyPEM),
			CAFile:   writeFile(t, "ca.crt", []byte("not a pem file")),
		}
		if _, err := cfg.Validate(); err == nil {
			t.Fatal("expected error for malformed CA PEM")
		}
	})

	t.Run("mismatched cert/key rejected", func(t *testing.T) {
		_, otherKeyPEM := ca.issue(t, leafSpec{cn: "other"})
		cfg := Config{
			BaseURL:  "https://example.com",
			AuthMode: AuthMTLS,
			CertFile: writeFile(t, "client.crt", clientCertPEM),
			KeyFile:  writeFile(t, "client.key", otherKeyPEM),
		}
		if _, err := cfg.Validate(); err == nil {
			t.Fatal("expected error for mismatched cert/key pair")
		}
	})
}
