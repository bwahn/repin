package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bwahn/repin/pkg/telemetry"
)

// TestSpoofSender_SetsSpoofedHeaderAndBody asserts the isolated
// spoofSender (used strictly for --scenario spoof-tenant) sends the
// spoofed X-Tenant-ID header and an injected tenant_id body field, while
// still authenticating with the real bearer token.
func TestSpoofSender_SetsSpoofedHeaderAndBody(t *testing.T) {
	t.Setenv("REPIN_SIM_TOKEN", "real-token")

	var gotHeader, gotAuth string
	var gotBody map[string]interface{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeader = r.Header.Get("X-Tenant-ID")
		gotAuth = r.Header.Get("Authorization")
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(map[string]any{"accepted": true})
	}))
	defer srv.Close()

	cfg := validConfig()
	cfg.BaseURL = srv.URL
	cfg.Scenario = ScenarioSpoofTenant
	cfg.SpoofTenant = "evil-tenant"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}

	sender, err := newSpoofSender(cfg)
	if err != nil {
		t.Fatalf("newSpoofSender() error = %v", err)
	}

	hb := &telemetry.Heartbeat{
		SchemaVersion: telemetry.SchemaVersion,
		Kind:          telemetry.KindHeartbeat,
		EmittedAt:     "2025-01-01T00:00:00Z",
		Host: telemetry.HostInfo{
			HostID:       "sim-vm-00000",
			Arch:         "amd64",
			AgentVersion: "0.3.0",
			Env:          "test",
			Region:       "local",
		},
	}
	hb.Sanitize()

	if _, err := sender.SendHeartbeat(context.Background(), hb); err != nil {
		t.Fatalf("SendHeartbeat() error = %v", err)
	}

	if gotHeader != "evil-tenant" {
		t.Fatalf("X-Tenant-ID = %q, want %q", gotHeader, "evil-tenant")
	}
	if gotAuth != "Bearer real-token" {
		t.Fatalf("Authorization = %q, want real bearer token", gotAuth)
	}
	if gotBody["tenant_id"] != "evil-tenant" {
		t.Fatalf("body tenant_id = %v, want %q", gotBody["tenant_id"], "evil-tenant")
	}
}

// TestSpoofSender_RespectsServerRejection asserts that when the (fake)
// platform rejects based on authenticated identity rather than the
// spoofed header/body — e.g. because the spoofed tenant would route data
// away from the real one — SendHeartbeat surfaces that as an error rather
// than silently succeeding.
func TestSpoofSender_RespectsServerRejection(t *testing.T) {
	t.Setenv("REPIN_SIM_TOKEN", "real-token")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// A platform that ignores spoofed identity and routes strictly by
		// the verified credential would still return 202; this test
		// simulates the "credential's tenant not allowlisted" 403 case to
		// confirm errors propagate.
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]any{"message": "tenant not allowlisted"})
	}))
	defer srv.Close()

	cfg := validConfig()
	cfg.BaseURL = srv.URL
	cfg.Scenario = ScenarioSpoofTenant
	cfg.SpoofTenant = "evil-tenant"

	sender, err := newSpoofSender(cfg)
	if err != nil {
		t.Fatalf("newSpoofSender() error = %v", err)
	}
	hb := &telemetry.Heartbeat{
		SchemaVersion: telemetry.SchemaVersion,
		Kind:          telemetry.KindHeartbeat,
		EmittedAt:     "2025-01-01T00:00:00Z",
		Host:          telemetry.HostInfo{HostID: "sim-vm-00000", Arch: "amd64", AgentVersion: "0.3.0", Env: "test", Region: "local"},
	}
	hb.Sanitize()

	if _, err := sender.SendHeartbeat(context.Background(), hb); err == nil {
		t.Fatal("expected an error when the server rejects the request, got nil")
	}
}

// TestSpoofHeaderNeverUsedOutsideSpoofFile is a static guard: X-Tenant-ID
// must appear only in spoof.go (and this test file's assertions about it),
// never in internal/reporter or any other cmd/repin-sim file, so a future
// change cannot silently smuggle tenant spoofing into the real send path.
func TestSpoofHeaderNeverUsedOutsideSpoofFile(t *testing.T) {
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd() error = %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir() error = %v", err)
	}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") {
			continue
		}
		if name == "spoof.go" || name == "spoof_test.go" {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("ReadFile(%s) error = %v", name, err)
		}
		if strings.Contains(string(raw), "X-Tenant-ID") {
			t.Fatalf("%s references X-Tenant-ID outside spoof.go", name)
		}
	}

	reporterDir := filepath.Join(dir, "..", "..", "internal", "reporter")
	reporterEntries, err := os.ReadDir(reporterDir)
	if err != nil {
		t.Fatalf("ReadDir(internal/reporter) error = %v", err)
	}
	for _, e := range reporterEntries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue // test files assert the header's absence, not presence
		}
		raw, err := os.ReadFile(filepath.Join(reporterDir, name))
		if err != nil {
			t.Fatalf("ReadFile(%s) error = %v", name, err)
		}
		if strings.Contains(string(raw), `Set("X-Tenant-ID"`) {
			t.Fatalf("internal/reporter/%s sets an X-Tenant-ID header; tenant isolation must stay intact", name)
		}
	}
}
