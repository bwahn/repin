package telemetry

import (
	"encoding/json"
	"strings"
	"testing"
)

func validHeartbeat() Heartbeat {
	return Heartbeat{
		SchemaVersion: SchemaVersion,
		Kind:          KindHeartbeat,
		EmittedAt:     "2027-01-02T00:00:00Z",
		Host: HostInfo{
			HostID:       "host-1",
			Arch:         "amd64",
			AgentVersion: "0.3.0-dev",
			Env:          "demo",
			Region:       "local",
		},
		Summary: HeartbeatSummary{
			InstanceCount: 1,
			ManagedCount:  1,
			LastCommand:   "apply",
			LastExitCode:  0,
			LastRunAt:     "2027-01-02T00:00:00Z",
		},
		Targets: []HeartbeatTarget{
			{InstanceID: "i-1", Target: "tomcat", RunnerMode: "systemd", ManagementState: "MANAGED"},
		},
		JitterMeta: JitterMeta{BaseIntervalSec: 60, AppliedJitterSec: 3, BackoffAttempt: 0},
	}
}

func validSnapshot() FleetSnapshot {
	return FleetSnapshot{
		SchemaVersion: SchemaVersion,
		Kind:          KindSnapshot,
		SnapshotID:    "snap-1",
		EmittedAt:     "2027-01-02T00:00:00Z",
		Host: HostInfo{
			HostID:       "host-1",
			Arch:         "amd64",
			AgentVersion: "0.3.0-dev",
			Env:          "demo",
			Region:       "local",
		},
		AllowPathCount: 3,
		Instances: []SnapshotInstance{
			{
				InstanceID:      "i-1",
				Target:          "tomcat",
				RunnerMode:      "systemd",
				ManagementState: "MANAGED",
				SymlinkPath:     "/opt/tomcat/current",
				LastPreflight:   PreflightSummary{At: "2027-01-02T00:00:00Z"},
				LastApply:       ApplySummary{At: "2027-01-02T00:00:00Z", ExitCode: 0},
			},
		},
	}
}

func marshal(t *testing.T, v interface{}) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return raw
}

func TestHeartbeatRoundTrip(t *testing.T) {
	hb := validHeartbeat()
	raw := marshal(t, hb)
	got, err := DecodeHeartbeat(raw)
	if err != nil {
		t.Fatalf("DecodeHeartbeat: %v", err)
	}
	if got.Host.HostID != hb.Host.HostID || got.Summary.LastCommand != hb.Summary.LastCommand {
		t.Fatalf("round-trip mismatch: %+v", got)
	}
}

func TestFleetSnapshotRoundTrip(t *testing.T) {
	snap := validSnapshot()
	raw := marshal(t, snap)
	got, err := DecodeFleetSnapshot(raw)
	if err != nil {
		t.Fatalf("DecodeFleetSnapshot: %v", err)
	}
	if got.SnapshotID != snap.SnapshotID || len(got.Instances) != 1 {
		t.Fatalf("round-trip mismatch: %+v", got)
	}
}

func TestDecodeHeartbeatDisallowsUnknownFields(t *testing.T) {
	raw := []byte(`{"schema_version":1,"kind":"heartbeat","emitted_at":"2027-01-02T00:00:00Z","host":{"host_id":"h","arch":"amd64","agent_version":"x","env":"e","region":"r"},"summary":{"last_exit_code":0},"targets":[],"jitter_meta":{},"unexpected_field":true}`)
	if _, err := DecodeHeartbeat(raw); err == nil {
		t.Fatalf("expected error for unknown root field")
	}
}

func TestDecodeDuplicateKeyRejected(t *testing.T) {
	raw := []byte(`{"schema_version":1,"schema_version":1,"kind":"heartbeat","emitted_at":"2027-01-02T00:00:00Z","host":{"host_id":"h","arch":"amd64","agent_version":"x","env":"e","region":"r"},"summary":{},"targets":[],"jitter_meta":{}}`)
	if _, err := DecodeHeartbeat(raw); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("expected duplicate key error, got %v", err)
	}
}

func TestDecodeMaxDepthRejected(t *testing.T) {
	// Build a deeply nested JSON array value well past maxJSONDepth (64),
	// embedded as a bogus extra field's value would fail differently, so
	// nest it inside the host object's arbitrary sub-structure via a
	// raw top-level array wrapper instead, to exercise the depth check
	// directly through DecodeFleetSnapshot's early strictjson pass.
	var b strings.Builder
	depth := 100
	for i := 0; i < depth; i++ {
		b.WriteString("[")
	}
	for i := 0; i < depth; i++ {
		b.WriteString("]")
	}
	if _, err := DecodeFleetSnapshot([]byte(b.String())); err == nil || !strings.Contains(err.Error(), "nesting depth") {
		t.Fatalf("expected nesting depth error, got %v", err)
	}
}

func TestDecodeTrailingTokenRejected(t *testing.T) {
	hb := validHeartbeat()
	raw := append(marshal(t, hb), []byte(`{}`)...)
	if _, err := DecodeHeartbeat(raw); err == nil {
		t.Fatalf("expected trailing data error")
	}
}

func TestHeartbeatSizeCap(t *testing.T) {
	huge := strings.Repeat("a", MaxHeartbeatBytes+1)
	raw := []byte(`{"host":{"host_id":"` + huge + `"}}`)
	if _, err := DecodeHeartbeat(raw); err == nil || !strings.Contains(err.Error(), "exceeds max") {
		t.Fatalf("expected size cap error, got %v", err)
	}
}

func TestSnapshotSizeCap(t *testing.T) {
	huge := strings.Repeat("a", MaxSnapshotBytes+1)
	raw := []byte(`{"host":{"host_id":"` + huge + `"}}`)
	if _, err := DecodeFleetSnapshot(raw); err == nil || !strings.Contains(err.Error(), "exceeds max") {
		t.Fatalf("expected size cap error, got %v", err)
	}
}

func TestHostIDRegex(t *testing.T) {
	hb := validHeartbeat()
	hb.Host.HostID = "bad host id!"
	if _, err := DecodeHeartbeat(marshal(t, hb)); err == nil {
		t.Fatalf("expected host_id regex rejection")
	}
}

func TestTooManyTargetsRejected(t *testing.T) {
	hb := validHeartbeat()
	hb.Targets = nil
	for i := 0; i <= MaxTargets; i++ {
		hb.Targets = append(hb.Targets, HeartbeatTarget{InstanceID: "i", Target: "tomcat", RunnerMode: "systemd", ManagementState: "MANAGED"})
	}
	if _, err := DecodeHeartbeat(marshal(t, hb)); err == nil {
		t.Fatalf("expected max targets rejection")
	}
}

func TestTooManyInstancesRejected(t *testing.T) {
	snap := validSnapshot()
	snap.Instances = nil
	for i := 0; i <= MaxTargets; i++ {
		snap.Instances = append(snap.Instances, SnapshotInstance{Target: "tomcat", RunnerMode: "systemd", ManagementState: "MANAGED"})
	}
	if _, err := DecodeFleetSnapshot(marshal(t, snap)); err == nil {
		t.Fatalf("expected max instances rejection")
	}
}

func TestInvalidEnums(t *testing.T) {
	hb := validHeartbeat()
	hb.Targets[0].ManagementState = "WEIRD"
	if _, err := DecodeHeartbeat(marshal(t, hb)); err == nil {
		t.Fatalf("expected management_state rejection")
	}

	hb2 := validHeartbeat()
	hb2.Targets[0].Target = "tomcat"
	hb2.Targets[0].RunnerMode = "direct" // invalid for tomcat
	if _, err := DecodeHeartbeat(marshal(t, hb2)); err == nil {
		t.Fatalf("expected runner_mode/target pairing rejection")
	}
}

func TestInvalidExitCode(t *testing.T) {
	snap := validSnapshot()
	snap.Instances[0].LastApply.ExitCode = 9
	if _, err := DecodeFleetSnapshot(marshal(t, snap)); err == nil {
		t.Fatalf("expected exit_code rejection")
	}
}

func TestInvalidTimestamp(t *testing.T) {
	hb := validHeartbeat()
	hb.EmittedAt = "not-a-timestamp"
	if _, err := DecodeHeartbeat(marshal(t, hb)); err == nil {
		t.Fatalf("expected emitted_at rejection")
	}

	hb2 := validHeartbeat()
	hb2.EmittedAt = "2027-01-02T00:00:00+05:00" // not UTC "Z"
	if _, err := DecodeHeartbeat(marshal(t, hb2)); err == nil {
		t.Fatalf("expected non-UTC emitted_at rejection")
	}
}

func TestSecretMaskingRegression(t *testing.T) {
	snap := validSnapshot()
	snap.Instances[0].UnmanagedReason = `password=hunter2 token: abc123`
	snap.Instances[0].LastPreflight.StderrRedacted = `Authorization: Bearer sekret-stuff`
	snap.Sanitize()
	if strings.Contains(snap.Instances[0].UnmanagedReason, "hunter2") {
		t.Fatalf("password leaked: %q", snap.Instances[0].UnmanagedReason)
	}
	if strings.Contains(snap.Instances[0].LastPreflight.StderrRedacted, "sekret-stuff") {
		t.Fatalf("bearer token leaked: %q", snap.Instances[0].LastPreflight.StderrRedacted)
	}
}

func TestComputeDigestSHA256Deterministic(t *testing.T) {
	snap := validSnapshot()
	d1, err := ComputeDigestSHA256(snap)
	if err != nil {
		t.Fatalf("ComputeDigestSHA256: %v", err)
	}
	d2, err := ComputeDigestSHA256(snap)
	if err != nil {
		t.Fatalf("ComputeDigestSHA256: %v", err)
	}
	if d1 != d2 {
		t.Fatalf("not deterministic: %q != %q", d1, d2)
	}
	if len(d1) != 64 {
		t.Fatalf("not a 64-char hex digest: %q", d1)
	}

	snap.DigestSHA256 = "anything-should-be-ignored"
	d3, err := ComputeDigestSHA256(snap)
	if err != nil {
		t.Fatalf("ComputeDigestSHA256: %v", err)
	}
	if d3 != d1 {
		t.Fatalf("digest should ignore pre-existing DigestSHA256 field: %q != %q", d3, d1)
	}

	other := validSnapshot()
	other.SnapshotID = "different"
	dOther, err := ComputeDigestSHA256(other)
	if err != nil {
		t.Fatalf("ComputeDigestSHA256: %v", err)
	}
	if dOther == d1 {
		t.Fatalf("different snapshots produced the same digest")
	}
}

func TestEmptySliceEncodesAsEmptyArray(t *testing.T) {
	hb := Heartbeat{}
	hb.Sanitize()
	raw := marshal(t, hb)
	if !strings.Contains(string(raw), `"targets":[]`) {
		t.Fatalf("expected targets to encode as [], got %s", raw)
	}

	snap := FleetSnapshot{}
	snap.Sanitize()
	raw2 := marshal(t, snap)
	if !strings.Contains(string(raw2), `"instances":[]`) {
		t.Fatalf("expected instances to encode as [], got %s", raw2)
	}
}

func TestDistroAndLibcValidation(t *testing.T) {
	hb := validHeartbeat()
	hb.Host.Distro = "Not Valid!"
	if _, err := DecodeHeartbeat(marshal(t, hb)); err == nil {
		t.Fatalf("expected distro regex rejection")
	}

	hb2 := validHeartbeat()
	hb2.Host.Libc = "bionic"
	if _, err := DecodeHeartbeat(marshal(t, hb2)); err == nil {
		t.Fatalf("expected libc enum rejection")
	}
}
