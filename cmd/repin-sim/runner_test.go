package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"runtime"
	"sync/atomic"
	"testing"
	"time"
)

// TestRunner_Cancellation_NoLeakedGoroutines starts a run whose --duration
// is long enough to still be dispatching when ctx is canceled, asserts
// Run returns promptly and stops sending, then runs a second identical
// cycle and asserts the goroutine count does not keep climbing — which is
// what a genuine per-run leak (e.g. workers that never exit) would cause.
// Some residual goroutines are expected and fine: the shared
// reporter.Client's http.Transport keeps idle keep-alive connections
// open (each backed by a read goroutine) until the process exits or the
// connections time out; this test is not asserting zero idle connections.
func TestRunner_Cancellation_NoLeakedGoroutines(t *testing.T) {
	t.Setenv("REPIN_SIM_TOKEN", "test-token")

	var requests atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	cfg := validConfig()
	cfg.BaseURL = srv.URL
	cfg.Hosts = 20
	cfg.Workers = 8
	cfg.Interval = time.Second // clamped to >=1s by backoff anyway
	cfg.Duration = time.Hour   // effectively unbounded; canceled below
	cfg.Ticks = 0
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}

	scenario, err := NewScenario(cfg)
	if err != nil {
		t.Fatalf("NewScenario() error = %v", err)
	}
	// A single shared client reused across cycles, exactly like a real
	// repin-sim process (which builds one *reporter.Client for its whole
	// run): this isolates the assertion to the runner's own goroutine
	// lifecycle rather than the http.Transport's idle-connection pool,
	// which legitimately holds goroutines open until it is reused or the
	// process exits.
	client, err := newReporterClient(cfg)
	if err != nil {
		t.Fatalf("newReporterClient() error = %v", err)
	}

	runCycle := func() {
		ctx, cancel := context.WithCancel(context.Background())
		runner := NewRunner(cfg, scenario, client, nil)

		done := make(chan struct{})
		go func() {
			runner.Run(ctx)
			close(done)
		}()

		// Let the first tick's jobs dispatch, then cancel mid-run.
		time.Sleep(50 * time.Millisecond)
		cancel()

		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("Run() did not return within 5s of context cancellation")
		}

		seenAfterCancel := requests.Load()
		time.Sleep(100 * time.Millisecond)
		if requests.Load() != seenAfterCancel {
			t.Fatal("runner kept sending requests after Run() returned from a canceled context")
		}
	}

	runCycle()
	time.Sleep(100 * time.Millisecond)
	afterFirst := runtime.NumGoroutine()

	runCycle()
	time.Sleep(100 * time.Millisecond)
	afterSecond := runtime.NumGoroutine()

	// A per-run leak (e.g. worker goroutines that never exit) would add
	// roughly cfg.Workers (8) more live goroutines every cycle; idle HTTP
	// connection readers do not grow across cycles using the same
	// keep-alive pool capacity, so a small, fixed margin distinguishes
	// the two.
	if afterSecond > afterFirst+4 {
		t.Fatalf("goroutine count grew across identical run cycles (leak suspected): afterFirst=%d afterSecond=%d", afterFirst, afterSecond)
	}
}

// TestRunner_ScaleSanity runs 200 hosts x 2 ticks against a local
// httptest.Server and asserts it completes quickly with clean metrics
// (run under `go test -race` per the task's scale-sanity requirement).
func TestRunner_ScaleSanity(t *testing.T) {
	t.Setenv("REPIN_SIM_TOKEN", "test-token")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"accepted":true}`))
	}))
	defer srv.Close()

	cfg := validConfig()
	cfg.BaseURL = srv.URL
	cfg.Hosts = 200
	cfg.Ticks = 2
	cfg.Workers = 32
	cfg.Interval = 1
	cfg.Jitter = 0
	cfg.SnapshotEvery = 1
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}

	scenario, err := NewScenario(cfg)
	if err != nil {
		t.Fatalf("NewScenario() error = %v", err)
	}
	client, err := newReporterClient(cfg)
	if err != nil {
		t.Fatalf("newReporterClient() error = %v", err)
	}

	runner := NewRunner(cfg, scenario, client, nil)

	start := time.Now()
	report := runner.Run(context.Background()).Finish()
	elapsed := time.Since(start)

	if elapsed > 15*time.Second {
		t.Fatalf("200 hosts x 2 ticks took too long: %v", elapsed)
	}
	wantAttempted := int64(cfg.Hosts * cfg.Ticks * 2) // heartbeat + snapshot every tick
	if report.Attempted != wantAttempted {
		t.Fatalf("Attempted = %d, want %d", report.Attempted, wantAttempted)
	}
	if report.Failed != 0 {
		t.Fatalf("Failed = %d, want 0", report.Failed)
	}
}
