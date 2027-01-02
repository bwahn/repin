package reporter

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bwahn/repin/pkg/telemetry"
)

func testHeartbeat() *telemetry.Heartbeat {
	hb := &telemetry.Heartbeat{
		SchemaVersion: telemetry.SchemaVersion,
		Kind:          telemetry.KindHeartbeat,
		EmittedAt:     time.Now().UTC().Format(time.RFC3339),
		Host: telemetry.HostInfo{
			HostID:       "host-1",
			Arch:         "amd64",
			AgentVersion: "0.1.0",
			Env:          "test",
			Region:       "local",
		},
	}
	hb.Sanitize()
	return hb
}

func testSnapshot() *telemetry.FleetSnapshot {
	snap := &telemetry.FleetSnapshot{
		SchemaVersion: telemetry.SchemaVersion,
		Kind:          telemetry.KindSnapshot,
		SnapshotID:    "snap-1",
		EmittedAt:     time.Now().UTC().Format(time.RFC3339),
		Host: telemetry.HostInfo{
			HostID:       "host-1",
			Arch:         "amd64",
			AgentVersion: "0.1.0",
			Env:          "test",
			Region:       "local",
		},
	}
	snap.Sanitize()
	return snap
}

// --- token mode over plain loopback HTTP (explicitly allowed by Config) ---

func TestClient_TokenMode_Success(t *testing.T) {
	var gotAuth, gotTenantHeader, gotContentType string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotTenantHeader = r.Header.Get("X-Tenant-ID")
		gotContentType = r.Header.Get("Content-Type")
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(ingestResponse{Accepted: true, EventsCreated: 1, HostID: "host-1"})
	}))
	defer srv.Close()

	c := newClient(t, Config{
		BaseURL:  srv.URL,
		AuthMode: AuthToken,
		TokenEnv: setTestToken(t, "s3cr3t-token"),
	})

	res, err := c.SendHeartbeat(context.Background(), testHeartbeat())
	if err != nil {
		t.Fatalf("SendHeartbeat() error = %v", err)
	}
	if res.StatusCode != http.StatusAccepted {
		t.Fatalf("StatusCode = %d, want 202", res.StatusCode)
	}
	if gotAuth != "Bearer s3cr3t-token" {
		t.Fatalf("Authorization header = %q", gotAuth)
	}
	if gotTenantHeader != "" {
		t.Fatalf("X-Tenant-ID header must never be set, got %q", gotTenantHeader)
	}
	if gotContentType != "application/json" {
		t.Fatalf("Content-Type = %q", gotContentType)
	}
}

func TestClient_TokenMode_TokenNeverLeaksInErrors(t *testing.T) {
	for _, status := range []int{http.StatusUnauthorized, http.StatusInternalServerError} {
		status := status
		t.Run(http.StatusText(status), func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(status)
				_, _ = w.Write([]byte("server error detail, no token here"))
			}))
			defer srv.Close()

			c := newClient(t, Config{
				BaseURL:    srv.URL,
				AuthMode:   AuthToken,
				TokenEnv:   setTestToken(t, "s3cr3t-token"),
				MaxRetries: 0,
			})

			_, err := c.SendHeartbeat(context.Background(), testHeartbeat())
			if err == nil {
				t.Fatal("expected error")
			}
			if strings.Contains(err.Error(), "s3cr3t-token") {
				t.Fatalf("error leaked token value: %v", err)
			}
		})
	}
}

func TestClient_Snapshot_Deduplicated(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(ingestResponse{Accepted: true, Deduplicated: true, HostID: "host-1"})
	}))
	defer srv.Close()

	c := newClient(t, Config{BaseURL: srv.URL, AuthMode: AuthDisabled})
	res, err := c.SendSnapshot(context.Background(), testSnapshot())
	if err != nil {
		t.Fatalf("SendSnapshot() error = %v", err)
	}
	if !res.Deduplicated {
		t.Fatal("expected Deduplicated = true")
	}
}

func TestClient_Snapshot_DigestMismatchRejected(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("server should not be called when digest is invalid")
	}))
	defer srv.Close()

	c := newClient(t, Config{BaseURL: srv.URL, AuthMode: AuthDisabled})
	snap := testSnapshot()
	snap.DigestSHA256 = "not-the-real-digest"

	_, err := c.SendSnapshot(context.Background(), snap)
	if err == nil {
		t.Fatal("expected error for digest mismatch")
	}
	if !errors.Is(err, ErrPermanent) {
		t.Fatalf("expected ErrPermanent, got %v", err)
	}
}

func TestClient_Snapshot_OversizedResponseHandledSafely(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(strings.Repeat("x", 10*1024)))
	}))
	defer srv.Close()

	c := newClient(t, Config{BaseURL: srv.URL, AuthMode: AuthDisabled, MaxResponseBytes: 16})
	res, err := c.SendSnapshot(context.Background(), testSnapshot())
	if err != nil {
		t.Fatalf("SendSnapshot() error = %v", err)
	}
	if res.StatusCode != http.StatusAccepted {
		t.Fatalf("StatusCode = %d, want 202", res.StatusCode)
	}
}

func TestClient_Snapshot_MalformedResponseBodyHandledSafely(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte("{not valid json"))
	}))
	defer srv.Close()

	c := newClient(t, Config{BaseURL: srv.URL, AuthMode: AuthDisabled})
	res, err := c.SendSnapshot(context.Background(), testSnapshot())
	if err != nil {
		t.Fatalf("SendSnapshot() error = %v", err)
	}
	if res.StatusCode != http.StatusAccepted {
		t.Fatalf("StatusCode = %d, want 202", res.StatusCode)
	}
}

// --- retry & backoff ---

func TestClient_Retry_RecoversAfterTransientFailures(t *testing.T) {
	var attempts int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&attempts, 1)
		switch n {
		case 1:
			w.WriteHeader(http.StatusInternalServerError)
		case 2:
			w.WriteHeader(http.StatusServiceUnavailable)
		case 3:
			w.WriteHeader(http.StatusTooManyRequests)
		default:
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(ingestResponse{Accepted: true})
		}
	}))
	defer srv.Close()

	c := newClient(t, Config{BaseURL: srv.URL, AuthMode: AuthDisabled, MaxRetries: 5})
	res, err := c.SendHeartbeat(context.Background(), testHeartbeat())
	if err != nil {
		t.Fatalf("SendHeartbeat() error = %v", err)
	}
	if res.Attempts != 4 {
		t.Fatalf("Attempts = %d, want 4", res.Attempts)
	}
}

func TestClient_Retry_PermanentStatusesStopImmediately(t *testing.T) {
	for _, status := range []int{http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusRequestEntityTooLarge} {
		status := status
		t.Run(http.StatusText(status), func(t *testing.T) {
			var attempts int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				atomic.AddInt32(&attempts, 1)
				w.WriteHeader(status)
			}))
			defer srv.Close()

			c := newClient(t, Config{BaseURL: srv.URL, AuthMode: AuthDisabled, MaxRetries: 5})
			_, err := c.SendHeartbeat(context.Background(), testHeartbeat())
			if err == nil {
				t.Fatal("expected error")
			}
			if got := atomic.LoadInt32(&attempts); got != 1 {
				t.Fatalf("server received %d attempts, want 1 (no retry)", got)
			}
		})
	}
}

func TestClient_Retry_ContextCancellationAbortsPromptly(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	c := newClient(t, Config{BaseURL: srv.URL, AuthMode: AuthDisabled, MaxRetries: 100})

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	start := time.Now()
	_, err := c.SendHeartbeat(ctx, testHeartbeat())
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("expected error")
	}
	if elapsed > 2*time.Second {
		t.Fatalf("context cancellation took too long: %v", elapsed)
	}
}

// --- fail-soft: unreachable server ---

func TestClient_FailSoft_ClosedListener(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := l.Addr().String()
	l.Close() // nothing is listening now

	c := newClient(t, Config{
		BaseURL:    "http://" + addr,
		AuthMode:   AuthDisabled,
		MaxRetries: 1,
		Timeout:    2 * time.Second,
	})

	start := time.Now()
	_, err = c.SendHeartbeat(context.Background(), testHeartbeat())
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("expected error connecting to closed listener")
	}
	if !errors.Is(err, ErrTransient) {
		t.Fatalf("expected ErrTransient, got %v", err)
	}
	if elapsed > 10*time.Second {
		t.Fatalf("took too long to fail: %v", elapsed)
	}
}

// --- mTLS mode ---

func TestClient_MTLS_ValidCertAndCA_Succeeds(t *testing.T) {
	ca := newTestCA(t)
	serverCertPEM, serverKeyPEM := ca.issue(t, leafSpec{cn: "repin-ingest", dnsNames: []string{"127.0.0.1"}, ipAddrs: []net.IP{net.ParseIP("127.0.0.1")}, isServer: true})
	clientCertPEM, clientKeyPEM := ca.issue(t, leafSpec{cn: "agent-client", uris: mustParseURIs(t, "spiffe://repin/agent/host-1")})

	srv := newMTLSServer(t, serverCertPEM, serverKeyPEM, ca.pem(t), func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(ingestResponse{Accepted: true})
	})
	defer srv.Close()

	c := newClient(t, Config{
		BaseURL:  srv.URL,
		AuthMode: AuthMTLS,
		CertFile: writeFile(t, "client.crt", clientCertPEM),
		KeyFile:  writeFile(t, "client.key", clientKeyPEM),
		CAFile:   writeFile(t, "ca.crt", ca.pem(t)),
	})

	res, err := c.SendHeartbeat(context.Background(), testHeartbeat())
	if err != nil {
		t.Fatalf("SendHeartbeat() error = %v", err)
	}
	if res.StatusCode != http.StatusAccepted {
		t.Fatalf("StatusCode = %d, want 202", res.StatusCode)
	}
}

func TestClient_MTLS_MissingClientCertRejected(t *testing.T) {
	ca := newTestCA(t)
	serverCertPEM, serverKeyPEM := ca.issue(t, leafSpec{cn: "repin-ingest", ipAddrs: []net.IP{net.ParseIP("127.0.0.1")}, isServer: true})

	srv := newMTLSServer(t, serverCertPEM, serverKeyPEM, ca.pem(t), func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("handler should not run when client cert is missing")
	})
	defer srv.Close()

	// Bypass reporter.Config entirely: it always requires a client
	// cert/key pair in mtls mode, so this isolates "client trusts the
	// server but presents no certificate" at the raw transport level
	// against the same RequireAndVerifyClientCert server our Client would
	// talk to.
	httpClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
				RootCAs:    certPool(t, ca.pem(t)),
			},
		},
		Timeout: 5 * time.Second,
	}
	_, err := httpClient.Get(srv.URL)
	if err == nil {
		t.Fatal("expected error when no client cert is presented to a server requiring one")
	}
}

func TestClient_MTLS_WrongClientCARejected(t *testing.T) {
	serverCA := newTestCA(t)
	otherCA := newTestCA(t)

	serverCertPEM, serverKeyPEM := serverCA.issue(t, leafSpec{cn: "repin-ingest", ipAddrs: []net.IP{net.ParseIP("127.0.0.1")}, isServer: true})
	// client cert signed by a DIFFERENT CA than the one the server trusts.
	clientCertPEM, clientKeyPEM := otherCA.issue(t, leafSpec{cn: "agent-client"})

	srv := newMTLSServer(t, serverCertPEM, serverKeyPEM, serverCA.pem(t), func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("handler should not run when client cert is signed by an untrusted CA")
	})
	defer srv.Close()

	c := newClient(t, Config{
		BaseURL:  srv.URL,
		AuthMode: AuthMTLS,
		CertFile: writeFile(t, "client.crt", clientCertPEM),
		KeyFile:  writeFile(t, "client.key", clientKeyPEM),
		CAFile:   writeFile(t, "ca.crt", serverCA.pem(t)),
	})

	_, err := c.SendHeartbeat(context.Background(), testHeartbeat())
	if err == nil {
		t.Fatal("expected error when client cert is signed by a CA the server does not trust")
	}
}

func TestClient_MTLS_UntrustedServerCertRejected(t *testing.T) {
	serverCA := newTestCA(t)
	clientCA := newTestCA(t)

	serverCertPEM, serverKeyPEM := serverCA.issue(t, leafSpec{cn: "repin-ingest", ipAddrs: []net.IP{net.ParseIP("127.0.0.1")}, isServer: true})
	clientCertPEM, clientKeyPEM := clientCA.issue(t, leafSpec{cn: "agent-client"})

	srv := newMTLSServer(t, serverCertPEM, serverKeyPEM, clientCA.pem(t), func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("handler should not run when the client does not trust the server cert")
	})
	defer srv.Close()

	// Client's CAFile only trusts clientCA, NOT serverCA that signed the
	// server's certificate, so the client must reject the server.
	c := newClient(t, Config{
		BaseURL:  srv.URL,
		AuthMode: AuthMTLS,
		CertFile: writeFile(t, "client.crt", clientCertPEM),
		KeyFile:  writeFile(t, "client.key", clientKeyPEM),
		CAFile:   writeFile(t, "ca.crt", clientCA.pem(t)),
	})

	_, err := c.SendHeartbeat(context.Background(), testHeartbeat())
	if err == nil {
		t.Fatal("expected error when server cert is not trusted by the client")
	}
}

// --- helpers ---

func newClient(t *testing.T, cfg Config) *Client {
	t.Helper()
	if cfg.MaxRetries == 0 {
		cfg.MaxRetries = 0
	}
	c, err := NewClient(cfg)
	if err != nil {
		t.Fatalf("NewClient() error = %v", err)
	}
	return c
}

func setTestToken(t *testing.T, value string) string {
	t.Helper()
	const envVar = "REPIN_TEST_CLIENT_TOKEN"
	t.Setenv(envVar, value)
	return envVar
}

func mustParseURIs(t *testing.T, raw ...string) []*url.URL {
	t.Helper()
	out := make([]*url.URL, 0, len(raw))
	for _, r := range raw {
		u, err := url.Parse(r)
		if err != nil {
			t.Fatalf("parsing URI %q: %v", r, err)
		}
		out = append(out, u)
	}
	return out
}

func newMTLSServer(t *testing.T, serverCertPEM, serverKeyPEM, clientCAPEM []byte, handler http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{tlsCertificate(t, serverCertPEM, serverKeyPEM)},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    certPool(t, clientCAPEM),
	}
	srv.StartTLS()
	return srv
}
