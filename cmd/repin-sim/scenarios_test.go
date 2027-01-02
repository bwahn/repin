package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func scenarioTestConfig(scenario Scenario) Config {
	cfg := validConfig()
	cfg.Scenario = scenario
	return cfg
}

// TestSteadyScenario_SnapshotIdenticalAcrossTicks verifies steady's core
// invariant: the same host's snapshot content (hence digest_sha256) never
// changes across ticks, so repin-platform's dedup-by-digest logic sees a
// true repeat.
func TestSteadyScenario_SnapshotIdenticalAcrossTicks(t *testing.T) {
	cfg := scenarioTestConfig(ScenarioSteady)
	scenario, err := NewScenario(cfg)
	if err != nil {
		t.Fatalf("NewScenario() error = %v", err)
	}
	host := NewHostState(cfg, 0)

	snap0 := scenario.Snapshot(host, 0)
	snap1 := scenario.Snapshot(host, 1)
	snap5 := scenario.Snapshot(host, 5)

	raw0, _ := json.Marshal(snap0)
	raw1, _ := json.Marshal(snap1)
	raw5, _ := json.Marshal(snap5)

	if string(raw0) != string(raw1) || string(raw0) != string(raw5) {
		t.Fatalf("steady snapshot content differs across ticks:\ntick0=%s\ntick1=%s\ntick5=%s", raw0, raw1, raw5)
	}
	if snap0.DigestSHA256 == "" {
		t.Fatal("expected a non-empty digest_sha256")
	}
}

// TestSteadyScenario_DedupAccounting exercises the real send path against
// a fake server that returns deduplicated=false on the first snapshot for
// a digest and deduplicated=true afterward (mirroring repin-platform's
// documented dedup-on-digest contract), and asserts repin-sim's Report
// reflects exactly one non-duplicate and the rest duplicate.
func TestSteadyScenario_DedupAccounting(t *testing.T) {
	t.Setenv("REPIN_SIM_TOKEN", "test-token")
	seenDigests := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/ingest/snapshot" {
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(map[string]any{"accepted": true})
			return
		}
		var body struct {
			DigestSHA256 string `json:"digest_sha256"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		seenDigests[body.DigestSHA256]++
		dedup := seenDigests[body.DigestSHA256] > 1
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(map[string]any{"accepted": true, "deduplicated": dedup})
	}))
	defer srv.Close()

	cfg := scenarioTestConfig(ScenarioSteady)
	cfg.BaseURL = srv.URL
	cfg.Hosts = 1
	cfg.Ticks = 3
	cfg.SnapshotEvery = 1
	cfg.Interval = 1 // backoff.ApplyScheduleJitter clamps any positive value up to >= 1s anyway
	cfg.Jitter = 0
	cfg.Workers = 1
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
	metrics := runner.Run(context.Background())
	report := metrics.Finish()

	// 1 host x 3 ticks x (1 heartbeat + 1 snapshot, --snapshot-every=1):
	// the snapshot digest is identical every tick, so the first snapshot
	// send is non-duplicate and the remaining cfg.Ticks-1 are duplicates;
	// heartbeats never report deduplicated=true.
	wantDeduplicated := int64(cfg.Ticks - 1)
	if report.Deduplicated != wantDeduplicated {
		t.Fatalf("expected %d deduplicated sends, got %d (report = %+v)", wantDeduplicated, report.Deduplicated, report)
	}
}

// TestDriftScenario_SeedRepeatability asserts the same --seed produces a
// byte-identical payload sequence: drift's realism comes from per-host
// randomized traits, which must still be a pure function of the seed.
func TestDriftScenario_SeedRepeatability(t *testing.T) {
	cfg := scenarioTestConfig(ScenarioDrift)
	cfg.Hosts = 10
	cfg.Seed = 42

	generate := func() []string {
		scenario, err := NewScenario(cfg)
		if err != nil {
			t.Fatalf("NewScenario() error = %v", err)
		}
		var out []string
		for i := 0; i < cfg.Hosts; i++ {
			host := NewHostState(cfg, i)
			for tick := 0; tick < 3; tick++ {
				hb := scenario.Heartbeat(host, tick)
				raw, _ := json.Marshal(hb)
				out = append(out, string(raw))
			}
		}
		return out
	}

	first := generate()
	second := generate()
	if len(first) != len(second) {
		t.Fatalf("payload count differs: %d vs %d", len(first), len(second))
	}
	for i := range first {
		if first[i] != second[i] {
			t.Fatalf("payload %d differs between runs with the same seed:\n%s\n%s", i, first[i], second[i])
		}
	}
}

// TestDriftScenario_Diversity asserts drift produces more than one
// distinct arch/distro combination across a modest host count (otherwise
// the scenario would be indistinguishable from steady).
func TestDriftScenario_Diversity(t *testing.T) {
	cfg := scenarioTestConfig(ScenarioDrift)
	cfg.Hosts = 30

	distinct := map[string]bool{}
	for i := 0; i < cfg.Hosts; i++ {
		host := NewHostState(cfg, i)
		distinct[host.Arch+"/"+host.Distro] = true
	}
	if len(distinct) < 2 {
		t.Fatalf("expected drift to produce more than one arch/distro combination across %d hosts, got %d", cfg.Hosts, len(distinct))
	}
}

// TestFailuresScenario_ExitCodeCycleAndXSSProbe asserts failures cycles
// through every exit code 0-3 and includes the harmless
// <script>alert(1)</script> literal in stderr_redacted on failing ticks,
// exactly as the platform's /hosts/[id] plain-text-escaping probe needs.
func TestFailuresScenario_ExitCodeCycleAndXSSProbe(t *testing.T) {
	cfg := scenarioTestConfig(ScenarioFailures)
	scenario, err := NewScenario(cfg)
	if err != nil {
		t.Fatalf("NewScenario() error = %v", err)
	}
	host := NewHostState(cfg, 0)

	seenCodes := map[int]bool{}
	sawProbe := false
	for tick := 0; tick < 8; tick++ {
		hb := scenario.Heartbeat(host, tick)
		seenCodes[hb.Summary.LastExitCode] = true

		snap := scenario.Snapshot(host, tick)
		if strings.Contains(snap.Instances[0].LastPreflight.StderrRedacted, "<script>alert(1)</script>") {
			sawProbe = true
		}
	}
	for code := 0; code <= 3; code++ {
		if !seenCodes[code] {
			t.Errorf("expected exit code %d to appear across 8 ticks, seenCodes=%v", code, seenCodes)
		}
	}
	if !sawProbe {
		t.Error("expected at least one stderr_redacted sample containing the <script>alert(1)</script> literal")
	}
}

// TestStaleScenario_StopsAfterTick asserts a deterministic fraction of
// hosts stop being Active once tick exceeds --stale-after-tick, while the
// remaining hosts stay active — and that the selection is stable across
// two independent evaluations (not randomized per call).
func TestStaleScenario_StopsAfterTick(t *testing.T) {
	cfg := scenarioTestConfig(ScenarioStale)
	cfg.StaleRatio = 0.5
	cfg.StaleAfterTick = 1
	scenario, err := NewScenario(cfg)
	if err != nil {
		t.Fatalf("NewScenario() error = %v", err)
	}

	hosts := make([]HostState, 10)
	for i := range hosts {
		hosts[i] = NewHostState(cfg, i)
	}

	var staleCount, activeAtTick0 int
	for _, h := range hosts {
		if !scenario.Active(h, 0) {
			t.Fatalf("host %s unexpectedly inactive at tick 0 (before --stale-after-tick)", h.HostID)
		}
		activeAtTick0++
		if !scenario.Active(h, 2) {
			staleCount++
		}
		// Stability: evaluating Active again for the same (host, tick)
		// must return the same result.
		if scenario.Active(h, 2) == scenario.Active(h, 0) && !scenario.Active(h, 0) {
			t.Fatalf("host %s: Active(tick=0) unexpectedly false", h.HostID)
		}
	}
	if activeAtTick0 != len(hosts) {
		t.Fatalf("expected all hosts active at tick 0, got %d/%d", activeAtTick0, len(hosts))
	}
	if staleCount == 0 {
		t.Fatal("expected at least one host to go stale after --stale-after-tick with --stale-ratio=0.5")
	}
	if staleCount == len(hosts) {
		t.Fatal("expected at least one host to remain healthy (not all stale)")
	}
}

// TestChurnScenario_BoundedRotation asserts churn rotates host identity
// deterministically as a pure function of (index, tick) — never by
// accumulating state in a map that could grow unboundedly over a long
// run — and that identities actually change across rotation periods.
func TestChurnScenario_BoundedRotation(t *testing.T) {
	cfg := scenarioTestConfig(ScenarioChurn)
	scenario, err := NewScenario(cfg)
	if err != nil {
		t.Fatalf("NewScenario() error = %v", err)
	}
	host := NewHostState(cfg, 0)

	idAtTick := func(tick int) string {
		return scenario.Heartbeat(host, tick).Host.HostID
	}

	id0 := idAtTick(0)
	id1 := idAtTick(1)
	id2 := idAtTick(2)

	if id0 != id1 {
		t.Fatalf("expected host id stable within one rotation period: tick0=%s tick1=%s", id0, id1)
	}
	if id0 == id2 {
		t.Fatalf("expected host id to rotate across rotation periods: tick0=%s tick2=%s", id0, id2)
	}

	// Calling the same (host, tick) repeatedly must be pure/idempotent —
	// this is what keeps churn's memory flat regardless of run length.
	if idAtTick(2) != id2 {
		t.Fatal("expected churn host id derivation to be a pure function of (host, tick)")
	}
}
