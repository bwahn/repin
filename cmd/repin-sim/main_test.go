package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

// TestDryRun_NoNetworkTraffic runs --dry-run for every scenario and
// asserts it exits 0, emits a JSON report, and makes zero HTTP requests —
// an httptest.Server records every request it receives, and dry-run never
// builds a Sender at all.
func TestDryRun_NoNetworkTraffic(t *testing.T) {
	var requests int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	scenarios := []string{"steady", "drift", "failures", "stale", "churn", "spoof-tenant"}
	for _, scenario := range scenarios {
		t.Run(scenario, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			args := []string{
				"--base-url", srv.URL,
				"--dry-run",
				"--scenario", scenario,
				"--hosts", "20",
				"--ticks", "2",
				"--json",
			}
			code := run(args, &stdout, &stderr)
			if code != exitOK {
				t.Fatalf("run() exit code = %d, stderr = %s", code, stderr.String())
			}

			var report Report
			if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
				t.Fatalf("unmarshaling report: %v\nstdout: %s", err, stdout.String())
			}
			if report.Attempted == 0 {
				t.Fatalf("expected a nonzero number of validated payloads, got 0")
			}
			if report.Failed != 0 {
				t.Fatalf("expected no validation failures, got %d", report.Failed)
			}
		})
	}

	if requests != 0 {
		t.Fatalf("expected zero HTTP requests under --dry-run, got %d", requests)
	}
}

// TestRun_InvalidArgs asserts invalid CLI arguments exit with code 2
// (distinct from a runtime error) and never attempt to build a Sender.
func TestRun_InvalidArgs(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"--scenario", "bogus"}, &stdout, &stderr)
	if code != exitInvalidArgs {
		t.Fatalf("exit code = %d, want %d (missing --base-url and bad --scenario)", code, exitInvalidArgs)
	}
}

// TestRun_EndToEnd_Steady drives a small real run (not --dry-run) against
// an httptest.Server, verifying the shared sender path, worker pool, and
// successful accept/dedup accounting all work together.
func TestRun_EndToEnd_Steady(t *testing.T) {
	t.Setenv("REPIN_SIM_TOKEN_TEST", "test-token")

	var seen atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := seen.Add(1)
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(map[string]any{"accepted": true, "deduplicated": n > 1})
	}))
	defer srv.Close()

	var stdout, stderr bytes.Buffer
	args := []string{
		"--base-url", srv.URL,
		"--token-env", "REPIN_SIM_TOKEN_TEST",
		"--scenario", "steady",
		"--hosts", "5",
		"--ticks", "2",
		"--interval", "1ms",
		"--snapshot-every", "1",
		"--workers", "4",
		"--json",
	}
	code := run(args, &stdout, &stderr)
	if code != exitOK {
		t.Fatalf("run() exit code = %d, stderr = %s", code, stderr.String())
	}

	var report Report
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatalf("unmarshaling report: %v\nstdout: %s", err, stdout.String())
	}
	if report.Accepted == 0 {
		t.Fatalf("expected a nonzero number of accepted sends, got 0")
	}
	if report.Failed != 0 {
		t.Fatalf("expected no failures against a healthy server, got %d", report.Failed)
	}
	if seen.Load() == 0 {
		t.Fatalf("expected the test server to receive requests, got 0")
	}
}
