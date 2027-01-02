package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/bwahn/repin/pkg/telemetry"
)

// ephemeralCA/ephemeralLeaf generate in-memory-only certs for this test,
// mirroring internal/reporter/certs_test.go's pattern: nothing is
// committed to the repo, everything lives under t.TempDir().
type ephemeralCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newEphemeralCA(t *testing.T) *ephemeralCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating CA key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "repin-sim-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("creating CA cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parsing CA cert: %v", err)
	}
	return &ephemeralCA{cert: cert, key: key}
}

func (ca *ephemeralCA) pemBytes() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw})
}

func (ca *ephemeralCA) issue(t *testing.T, cn string, isServer bool) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating leaf key: %v", err)
	}
	eku := x509.ExtKeyUsageClientAuth
	if isServer {
		eku = x509.ExtKeyUsageServerAuth
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{eku},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatalf("creating leaf cert: %v", err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshaling leaf key: %v", err)
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM
}

func writeTempFile(t *testing.T, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("writing %s: %v", path, err)
	}
	return path
}

// TestMTLSSmoke_ReporterClient drives a real apply-path send (via
// newReporterClient, the same constructor repin-sim uses for every
// non-spoof scenario) against an httptest.NewTLSServer configured with
// RequireAndVerifyClientCert, confirming --auth-mode mtls works end to
// end with ephemeral, never-committed certs.
func TestMTLSSmoke_ReporterClient(t *testing.T) {
	ca := newEphemeralCA(t)
	serverCertPEM, serverKeyPEM := ca.issue(t, "repin-platform-test", true)
	clientCertPEM, clientKeyPEM := ca.issue(t, "repin-sim-test-client", false)

	serverCert, err := tls.X509KeyPair(serverCertPEM, serverKeyPEM)
	if err != nil {
		t.Fatalf("building server tls.Certificate: %v", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca.pemBytes()) {
		t.Fatalf("failed to parse CA PEM into pool")
	}

	var requests int
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(map[string]any{"accepted": true})
	}))
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool,
	}
	srv.StartTLS()
	defer srv.Close()

	cfg := validConfig()
	cfg.BaseURL = srv.URL
	cfg.AuthMode = AuthModeMTLS
	cfg.TokenEnv = ""
	cfg.CertFile = writeTempFile(t, "client.crt", clientCertPEM)
	cfg.KeyFile = writeTempFile(t, "client.key", clientKeyPEM)
	cfg.CAFile = writeTempFile(t, "ca.crt", ca.pemBytes())
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}

	client, err := newReporterClient(cfg)
	if err != nil {
		t.Fatalf("newReporterClient() error = %v", err)
	}

	hb := &telemetry.Heartbeat{
		SchemaVersion: telemetry.SchemaVersion,
		Kind:          telemetry.KindHeartbeat,
		EmittedAt:     "2025-01-01T00:00:00Z",
		Host:          telemetry.HostInfo{HostID: "sim-vm-00000", Arch: "amd64", AgentVersion: "0.3.0", Env: "test", Region: "local"},
	}
	hb.Sanitize()

	res, err := client.SendHeartbeat(context.Background(), hb)
	if err != nil {
		t.Fatalf("SendHeartbeat() over mTLS error = %v", err)
	}
	if res.StatusCode != http.StatusAccepted {
		t.Fatalf("StatusCode = %d, want 202", res.StatusCode)
	}
	if requests != 1 {
		t.Fatalf("expected exactly 1 request to reach the server, got %d", requests)
	}
}
