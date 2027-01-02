package main

import (
	"fmt"
	"math/rand/v2"
	"time"

	"github.com/bwahn/repin/pkg/telemetry"
)

// HostState is one simulated host's identity and platform traits, derived
// deterministically from Config.Seed and its index so repeated runs with
// the same seed produce the same fleet.
type HostState struct {
	Index           int
	HostID          string
	Profile         HostProfile
	Arch            string
	Distro          string
	DistroMajor     string
	Libc            string
	LibcVersion     string
	AgentVersion    string
	Env             string
	Region          string
	ManagementState string
}

var (
	arches  = []string{"amd64", "arm64"}
	distros = []struct{ name, major, libc, libcVersion string }{
		{"ubuntu", "22", "glibc", "2.35"},
		{"ubuntu", "24", "glibc", "2.39"},
		{"rocky", "9", "glibc", "2.34"},
		{"alpine", "3", "musl", "1.2.4"},
	}
	envs    = []string{"prod", "staging", "dev"}
	regions = []string{"us-east-1", "us-west-2", "eu-west-1"}
)

// effectiveProfile resolves "mixed" into a concrete per-host profile,
// deterministically by index parity.
func effectiveProfile(profile HostProfile, index int) HostProfile {
	if profile != HostProfileMixed {
		return profile
	}
	if index%2 == 0 {
		return HostProfileVM
	}
	return HostProfileK8s
}

// buildHostID constructs a host_id matching telemetry's
// ^[a-zA-Z0-9._:-]{1,64}$ constraint. epoch > 0 marks a churn-rotated
// identity.
func buildHostID(prefix string, profile HostProfile, index, epoch int) string {
	kind := "vm"
	if profile == HostProfileK8s {
		kind = "pod"
	}
	if epoch > 0 {
		return fmt.Sprintf("%s-%s-%05d-e%d", prefix, kind, index, epoch)
	}
	return fmt.Sprintf("%s-%s-%05d", prefix, kind, index)
}

// NewHostState deterministically derives host index's traits from
// cfg.Seed: the same (seed, index, host-profile, host-prefix) always
// produces the same HostState.
func NewHostState(cfg Config, index int) HostState {
	profile := effectiveProfile(cfg.HostProfile, index)
	r := rand.New(rand.NewPCG(uint64(cfg.Seed), uint64(index)+1))

	d := distros[r.IntN(len(distros))]
	managementState := telemetryManaged
	if r.IntN(10) == 0 {
		managementState = telemetryUnmanaged
	}

	return HostState{
		Index:           index,
		HostID:          buildHostID(cfg.HostPrefix, profile, index, 0),
		Profile:         profile,
		Arch:            arches[r.IntN(len(arches))],
		Distro:          d.name,
		DistroMajor:     d.major,
		Libc:            d.libc,
		LibcVersion:     d.libcVersion,
		AgentVersion:    "0.3.0",
		Env:             envs[r.IntN(len(envs))],
		Region:          regions[r.IntN(len(regions))],
		ManagementState: managementState,
	}
}

const (
	telemetryManaged   = "MANAGED"
	telemetryUnmanaged = "UNMANAGED"
)

// seedHash deterministically combines a run seed with per-call integers
// into a non-negative int64, used only to derive synthetic (not
// wall-clock) timestamps so payload generation stays a pure function of
// its inputs.
func seedHash(seed int64, parts ...int) int64 {
	h := uint64(seed) ^ 0x9e3779b97f4a7c15
	for _, p := range parts {
		h ^= uint64(p) + 0x9e3779b9 + (h << 6) + (h >> 2)
	}
	if h == 1<<63 {
		h = 0
	}
	return int64(h & 0x7fffffffffffffff)
}

var syntheticBase = time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)

// syntheticTimestamp returns a deterministic RFC3339 UTC timestamp (always
// ending "Z") derived from seed and parts, never from wall-clock time, so
// scenario output is fully reproducible given --seed.
func syntheticTimestamp(seed int64, parts ...int) string {
	offset := seedHash(seed, parts...) % int64(365*24*time.Hour/time.Second)
	return syntheticBase.Add(time.Duration(offset) * time.Second).Format(time.RFC3339)
}

// Scenario generates deterministic telemetry documents for one host at one
// tick.
type ScenarioEngine interface {
	// Heartbeat returns this tick's heartbeat for h. Never nil.
	Heartbeat(h HostState, tick int) *telemetry.Heartbeat
	// Snapshot returns this tick's snapshot for h. Callers decide whether
	// to send it (e.g. every --snapshot-every ticks); Scenario only
	// decides its content.
	Snapshot(h HostState, tick int) *telemetry.FleetSnapshot
	// Active reports whether h should still be emitting at tick. Stale and
	// churn scenarios use this to stop/rotate hosts.
	Active(h HostState, tick int) bool
}

// NewScenario constructs the Scenario implementation for cfg.Scenario.
// ScenarioSpoofTenant reuses steadyScenario's payload shape; routing
// through the isolated sender happens in runner.go/spoof.go, not here.
func NewScenario(cfg Config) (ScenarioEngine, error) {
	switch cfg.Scenario {
	case ScenarioSteady, ScenarioSpoofTenant:
		return steadyScenario{}, nil
	case ScenarioDrift:
		return driftScenario{}, nil
	case ScenarioFailures:
		return failuresScenario{}, nil
	case ScenarioStale:
		return staleScenario{staleRatio: cfg.StaleRatio, staleAfterTick: cfg.StaleAfterTick}, nil
	case ScenarioChurn:
		return churnScenario{rotatePeriod: 2}, nil
	default:
		return nil, fmt.Errorf("unknown scenario %q", cfg.Scenario)
	}
}

func baseHeartbeat(h HostState, tick int, exitCode int) *telemetry.Heartbeat {
	hb := &telemetry.Heartbeat{
		SchemaVersion: telemetry.SchemaVersion,
		Kind:          telemetry.KindHeartbeat,
		EmittedAt:     syntheticTimestamp(int64(tick), h.Index, tick),
		Seq:           uint64(tick),
		Host:          hostInfo(h),
		Summary: telemetry.HeartbeatSummary{
			InstanceCount:   1,
			ManagedCount:    boolToCount(h.ManagementState == telemetryManaged),
			UnmanagedCount:  boolToCount(h.ManagementState == telemetryUnmanaged),
			InProgressCount: 0,
			LastCommand:     "apply",
			LastExitCode:    exitCode,
			LastRunAt:       syntheticTimestamp(int64(tick), h.Index, tick, 1),
		},
		Targets: []telemetry.HeartbeatTarget{
			{
				InstanceID:      h.HostID + "-tomcat-1",
				Target:          "tomcat",
				RunnerMode:      "catalina",
				ManagementState: h.ManagementState,
				ActiveVersion:   "9.0.85",
				InProgress:      false,
				InProgressState: "idle",
			},
		},
		JitterMeta: telemetry.JitterMeta{
			BaseIntervalSec:  30,
			AppliedJitterSec: 0,
			BackoffAttempt:   0,
		},
	}
	hb.Sanitize()
	return hb
}

func baseSnapshot(h HostState, snapshotSeedTick int, exitCode int, stderrRedacted string) *telemetry.FleetSnapshot {
	snap := &telemetry.FleetSnapshot{
		SchemaVersion:  telemetry.SchemaVersion,
		Kind:           telemetry.KindSnapshot,
		SnapshotID:     fmt.Sprintf("%s-snap-%d", h.HostID, snapshotSeedTick),
		EmittedAt:      syntheticTimestamp(int64(snapshotSeedTick), h.Index, snapshotSeedTick, 2),
		Host:           hostInfo(h),
		AllowPathCount: 1,
		Instances: []telemetry.SnapshotInstance{
			{
				InstanceID:          h.HostID + "-tomcat-1",
				Target:              "tomcat",
				RunnerMode:          "catalina",
				ManagementState:     h.ManagementState,
				SymlinkPath:         "/opt/tomcat/current",
				ActiveTarget:        "/opt/tomcat/releases/9.0.85",
				ActiveVersion:       "9.0.85",
				PIDAlive:            true,
				InProgressState:     "idle",
				LastLocalSnapshotID: fmt.Sprintf("snap-%d", snapshotSeedTick),
				LastPreflight: telemetry.PreflightSummary{
					OK:             exitCode == 0,
					At:             syntheticTimestamp(int64(snapshotSeedTick), h.Index, snapshotSeedTick, 3),
					DurationMs:     250,
					StderrRedacted: stderrRedacted,
				},
				LastApply: telemetry.ApplySummary{
					ManifestID:        fmt.Sprintf("manifest-%d", snapshotSeedTick),
					ManifestExpiresAt: syntheticTimestamp(int64(snapshotSeedTick)+1, h.Index, snapshotSeedTick, 4),
					ExitCode:          exitCode,
					At:                syntheticTimestamp(int64(snapshotSeedTick), h.Index, snapshotSeedTick, 5),
					Noop:              false,
				},
			},
		},
	}
	snap.Sanitize()
	digest, err := telemetry.ComputeDigestSHA256(*snap)
	if err == nil {
		snap.DigestSHA256 = digest
	}
	return snap
}

func hostInfo(h HostState) telemetry.HostInfo {
	return telemetry.HostInfo{
		HostID:       h.HostID,
		Arch:         h.Arch,
		OS:           "linux",
		AgentVersion: h.AgentVersion,
		Env:          h.Env,
		Region:       h.Region,
		Distro:       h.Distro,
		DistroMajor:  h.DistroMajor,
		Libc:         h.Libc,
		LibcVersion:  h.LibcVersion,
	}
}

func boolToCount(b bool) int {
	if b {
		return 1
	}
	return 0
}

// --- steady ---

// steadyScenario emits healthy heartbeats and a snapshot whose content
// (including EmittedAt/SnapshotID, derived from a fixed synthetic tick)
// never changes across ticks, so repeated sends to repin-platform exercise
// digest-based dedup: the first send should report deduplicated=false,
// every later one deduplicated=true.
type steadyScenario struct{}

func (steadyScenario) Heartbeat(h HostState, tick int) *telemetry.Heartbeat {
	return baseHeartbeat(h, tick, 0)
}

func (steadyScenario) Snapshot(h HostState, tick int) *telemetry.FleetSnapshot {
	const fixedTick = 0
	return baseSnapshot(h, fixedTick, 0, "")
}

func (steadyScenario) Active(HostState, int) bool { return true }

// --- drift ---

// driftScenario relies on NewHostState's own per-host randomized
// os/arch/distro/libc/env/region traits (already realistic/diverse); its
// heartbeats/snapshots stay healthy so the diversity itself, not failure
// content, is what varies.
type driftScenario struct{}

func (driftScenario) Heartbeat(h HostState, tick int) *telemetry.Heartbeat {
	return baseHeartbeat(h, tick, 0)
}

func (driftScenario) Snapshot(h HostState, tick int) *telemetry.FleetSnapshot {
	return baseSnapshot(h, tick, 0, "")
}

func (driftScenario) Active(HostState, int) bool { return true }

// --- failures ---

// failuresScenario cycles last_exit_code through 0/1/2/3 per tick and
// includes a harmless <script>alert(1)</script> literal in
// stderr_redacted on failing ticks, to verify plain-text XSS escaping in
// the platform's /hosts/[id] view.
type failuresScenario struct{}

const xssProbe = `preflight refused: <script>alert(1)</script> unexpected token`

func (failuresScenario) exitCodeFor(h HostState, tick int) int {
	return (h.Index + tick) % 4
}

func (s failuresScenario) Heartbeat(h HostState, tick int) *telemetry.Heartbeat {
	return baseHeartbeat(h, tick, s.exitCodeFor(h, tick))
}

func (s failuresScenario) Snapshot(h HostState, tick int) *telemetry.FleetSnapshot {
	exitCode := s.exitCodeFor(h, tick)
	stderr := ""
	if exitCode != 0 {
		stderr = xssProbe
	}
	return baseSnapshot(h, tick, exitCode, stderr)
}

func (failuresScenario) Active(HostState, int) bool { return true }

// --- stale ---

// staleScenario stops a deterministic staleRatio fraction of hosts (chosen
// by hashing host index, not randomly per run) from emitting anything once
// tick > staleAfterTick, so repin-platform's STALE badge/count can be
// verified against the remaining healthy hosts.
type staleScenario struct {
	staleRatio     float64
	staleAfterTick int
}

func (s staleScenario) isStaleHost(h HostState) bool {
	if s.staleRatio <= 0 {
		return false
	}
	// Deterministic per-host selection: host index modulo a bucket count
	// derived from staleRatio, independent of tick.
	buckets := int(1.0/s.staleRatio + 0.5)
	if buckets <= 0 {
		buckets = 1
	}
	return h.Index%buckets == 0
}

func (s staleScenario) Heartbeat(h HostState, tick int) *telemetry.Heartbeat {
	return baseHeartbeat(h, tick, 0)
}

func (s staleScenario) Snapshot(h HostState, tick int) *telemetry.FleetSnapshot {
	return baseSnapshot(h, tick, 0, "")
}

func (s staleScenario) Active(h HostState, tick int) bool {
	if s.isStaleHost(h) && tick > s.staleAfterTick {
		return false
	}
	return true
}

// --- churn ---

// churnScenario rotates a host's effective identity (host_id) every
// rotatePeriod ticks, simulating autoscaling/pod restarts, without
// growing any unbounded map: the rotated identity is a pure function of
// (h.Index, tick), never stored.
type churnScenario struct {
	rotatePeriod int
}

func (c churnScenario) epoch(tick int) int {
	if c.rotatePeriod <= 0 {
		return 0
	}
	return tick / c.rotatePeriod
}

func (c churnScenario) rotated(h HostState, tick int) HostState {
	epoch := c.epoch(tick)
	h.Profile = HostProfileK8s
	h.HostID = buildHostID(hostIDPrefixOf(h.HostID), HostProfileK8s, h.Index, epoch+1)
	return h
}

// hostIDPrefixOf recovers the original --host-prefix from a built host_id
// (format "<prefix>-<kind>-<index>[-e<epoch>]"), so churn can re-derive a
// rotated id without needing the prefix threaded separately.
func hostIDPrefixOf(hostID string) string {
	for i := 0; i < len(hostID); i++ {
		if hostID[i] == '-' {
			return hostID[:i]
		}
	}
	return hostID
}

func (c churnScenario) Heartbeat(h HostState, tick int) *telemetry.Heartbeat {
	return baseHeartbeat(c.rotated(h, tick), tick, 0)
}

func (c churnScenario) Snapshot(h HostState, tick int) *telemetry.FleetSnapshot {
	return baseSnapshot(c.rotated(h, tick), tick, 0, "")
}

func (churnScenario) Active(HostState, int) bool { return true }
