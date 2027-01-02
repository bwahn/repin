// Package telemetry defines the fleet telemetry document shapes
// (heartbeat, snapshot) repin-agent will eventually emit to a future
// control plane, per docs/telemetry-schema.md. This package does not send
// anything over the network and repin-agent stays strictly one-shot: it
// only defines types, strict decoders, masking, and a canonical digest.
//
// "snapshot" here (FleetSnapshot, kind "snapshot") is a fleet-telemetry
// document describing a host's repin-managed instances for a future
// dashboard; it is strictly distinct from the on-disk rollback snapshot
// (spec.SnapshotMetadata, addressed via --snapshot-id), which this package
// never touches.
package telemetry

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/bwahn/repin/internal/masker"
	"github.com/bwahn/repin/internal/strictjson"
)

// SchemaVersion is the current version of both telemetry document shapes.
const SchemaVersion = 1

// Kind values for Heartbeat.Kind and FleetSnapshot.Kind.
const (
	KindHeartbeat = "heartbeat"
	KindSnapshot  = "snapshot"
)

// Byte caps enforced by Decode{Heartbeat,FleetSnapshot} before any JSON
// parsing happens, and count caps on targets/instances.
const (
	MaxHeartbeatBytes = 16 * 1024
	MaxSnapshotBytes  = 128 * 1024
	MaxTargets        = 64

	// maxJSONDepth mirrors internal/manifest's bound via the shared
	// internal/strictjson walker.
	maxJSONDepth = 64

	maxStderrRedactedBytes  = 4096
	maxUnmanagedReasonBytes = 512
)

// HostInfo identifies the host a heartbeat or snapshot was emitted from.
type HostInfo struct {
	HostID       string `json:"host_id"`
	Arch         string `json:"arch"`
	OS           string `json:"os,omitempty"`
	AgentVersion string `json:"agent_version"`
	Env          string `json:"env"`
	Region       string `json:"region"`

	// Distro/DistroMajor/Libc/LibcVersion are optional, populated from
	// internal/platform.Detect when available, for future dashboard
	// OS/libc distribution views.
	Distro      string `json:"distro,omitempty"`
	DistroMajor string `json:"distro_major,omitempty"`
	Libc        string `json:"libc,omitempty"`
	LibcVersion string `json:"libc_version,omitempty"`
}

// HeartbeatSummary aggregates the host's instances for a heartbeat.
type HeartbeatSummary struct {
	InstanceCount   int    `json:"instance_count"`
	ManagedCount    int    `json:"managed_count"`
	UnmanagedCount  int    `json:"unmanaged_count"`
	InProgressCount int    `json:"in_progress_count"`
	LastCommand     string `json:"last_command"`
	LastExitCode    int    `json:"last_exit_code"`
	LastRunAt       string `json:"last_run_at"`
}

// HeartbeatTarget is one instance's state as carried by a Heartbeat.
type HeartbeatTarget struct {
	InstanceID        string `json:"instance_id"`
	Target            string `json:"target"`
	RunnerMode        string `json:"runner_mode"`
	ManagementState   string `json:"management_state"`
	ActiveVersion     string `json:"active_version"`
	InProgress        bool   `json:"in_progress"`
	InProgressState   string `json:"in_progress_state"`
	ManifestExpiresAt string `json:"manifest_expires_at,omitempty"`
}

// JitterMeta records the jitter/backoff parameters used to schedule the
// emission of this heartbeat, per internal/backoff.
type JitterMeta struct {
	BaseIntervalSec  int64 `json:"base_interval_sec"`
	AppliedJitterSec int64 `json:"applied_jitter_sec"`
	BackoffAttempt   int   `json:"backoff_attempt"`
}

// Heartbeat is a lightweight, frequent fleet telemetry document.
type Heartbeat struct {
	SchemaVersion int               `json:"schema_version"`
	Kind          string            `json:"kind"`
	EmittedAt     string            `json:"emitted_at"`
	Seq           uint64            `json:"seq,omitempty"`
	Host          HostInfo          `json:"host"`
	Summary       HeartbeatSummary  `json:"summary"`
	Targets       []HeartbeatTarget `json:"targets"`
	JitterMeta    JitterMeta        `json:"jitter_meta"`
}

// PreflightSummary is the last preflight outcome for one instance, carried
// by a FleetSnapshot.
type PreflightSummary struct {
	OK             bool   `json:"ok"`
	At             string `json:"at"`
	DurationMs     int64  `json:"duration_ms"`
	StderrRedacted string `json:"stderr_redacted"`
}

// ApplySummary is the last apply outcome for one instance, carried by a
// FleetSnapshot.
type ApplySummary struct {
	ManifestID            string `json:"manifest_id"`
	ManifestExpiresAt     string `json:"manifest_expires_at"`
	ExitCode              int    `json:"exit_code"`
	At                    string `json:"at"`
	Noop                  bool   `json:"noop"`
	AutoRollbackTriggered bool   `json:"auto_rollback_triggered"`
	AutoRollbackOK        bool   `json:"auto_rollback_ok"`
}

// SnapshotInstance is one discovered/managed instance as carried by a
// FleetSnapshot.
type SnapshotInstance struct {
	InstanceID          string           `json:"instance_id"`
	Target              string           `json:"target"`
	RunnerMode          string           `json:"runner_mode"`
	ManagementState     string           `json:"management_state"`
	UnmanagedReason     string           `json:"unmanaged_reason,omitempty"`
	SymlinkPath         string           `json:"symlink_path"`
	ActiveTarget        string           `json:"active_target"`
	ActiveVersion       string           `json:"active_version"`
	PIDAlive            bool             `json:"pid_alive"`
	InProgressState     string           `json:"in_progress_state"`
	LastLocalSnapshotID string           `json:"last_local_snapshot_id"`
	LastPreflight       PreflightSummary `json:"last_preflight"`
	LastApply           ApplySummary     `json:"last_apply"`
}

// FleetSnapshot is a fuller, less frequent fleet telemetry document
// describing every repin-managed instance on a host.
type FleetSnapshot struct {
	SchemaVersion  int                `json:"schema_version"`
	Kind           string             `json:"kind"`
	SnapshotID     string             `json:"snapshot_id"`
	EmittedAt      string             `json:"emitted_at"`
	Host           HostInfo           `json:"host"`
	AllowPathCount int                `json:"allow_path_count"`
	Instances      []SnapshotInstance `json:"instances"`
	DigestSHA256   string             `json:"digest_sha256"`
}

// Sanitize masks and bounds every free-text field of h in place via
// internal/masker, and ensures Targets encodes as "[]" rather than "null"
// when empty.
func (h *Heartbeat) Sanitize() {
	if h.Targets == nil {
		h.Targets = []HeartbeatTarget{}
	}
	h.Summary.LastCommand = masker.MaskText(h.Summary.LastCommand)
}

// Sanitize masks and bounds every free-text field of s in place via
// internal/masker (StderrRedacted to 4096 bytes, UnmanagedReason to 512
// bytes), and ensures Instances encodes as "[]" rather than "null" when
// empty. It does not touch DigestSHA256; call ComputeDigestSHA256
// afterward.
func (s *FleetSnapshot) Sanitize() {
	if s.Instances == nil {
		s.Instances = []SnapshotInstance{}
	}
	for i := range s.Instances {
		inst := &s.Instances[i]
		inst.UnmanagedReason = masker.MaskAndTruncate(inst.UnmanagedReason, maxUnmanagedReasonBytes)
		inst.LastPreflight.StderrRedacted = masker.MaskAndTruncate(inst.LastPreflight.StderrRedacted, maxStderrRedactedBytes)
	}
}

// ComputeDigestSHA256 returns the lowercase hex SHA-256 of s's canonical
// JSON encoding, with DigestSHA256 cleared before marshaling. It does not
// mutate s.
func ComputeDigestSHA256(s FleetSnapshot) (string, error) {
	s.DigestSHA256 = ""
	raw, err := json.Marshal(s)
	if err != nil {
		return "", fmt.Errorf("telemetry: marshaling snapshot for digest: %w", err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

var (
	hostIDRe = regexp.MustCompile(`^[a-zA-Z0-9._:-]{1,64}$`)
	distroRe = regexp.MustCompile(`^[a-z0-9._-]{1,32}$`)
)

func validateHostInfo(h HostInfo) error {
	if !hostIDRe.MatchString(h.HostID) {
		return fmt.Errorf("telemetry: host.host_id %q is invalid", h.HostID)
	}
	if h.Distro != "" && !distroRe.MatchString(h.Distro) {
		return fmt.Errorf("telemetry: host.distro %q is invalid", h.Distro)
	}
	if h.Libc != "" && h.Libc != "glibc" && h.Libc != "musl" {
		return fmt.Errorf("telemetry: host.libc %q must be \"glibc\" or \"musl\"", h.Libc)
	}
	return nil
}

func validateManagementState(s string) error {
	if s != "MANAGED" && s != "UNMANAGED" {
		return fmt.Errorf("telemetry: management_state %q must be \"MANAGED\" or \"UNMANAGED\"", s)
	}
	return nil
}

func validateExitCode(c int) error {
	if c < 0 || c > 3 {
		return fmt.Errorf("telemetry: exit_code %d out of range 0-3", c)
	}
	return nil
}

func validateRFC3339UTC(field, s string) error {
	if s == "" {
		return fmt.Errorf("telemetry: %s is required", field)
	}
	if s[len(s)-1] != 'Z' {
		return fmt.Errorf("telemetry: %s %q must be UTC RFC3339 ending in \"Z\"", field, s)
	}
	if _, err := time.Parse(time.RFC3339, s); err != nil {
		return fmt.Errorf("telemetry: %s %q is not valid RFC3339: %w", field, s, err)
	}
	return nil
}

func validateTargetRunnerMode(target, runnerMode string) error {
	switch target {
	case "tomcat", "jdk":
		switch runnerMode {
		case "systemd", "catalina":
			return nil
		}
	case "nginx", "apache":
		switch runnerMode {
		case "systemd", "direct":
			return nil
		}
	default:
		return fmt.Errorf("telemetry: target %q is not a recognized target", target)
	}
	return fmt.Errorf("telemetry: runner_mode %q is not valid for target %q", runnerMode, target)
}

// heartbeatRootKeys are the exact (case-sensitive) field names allowed at
// the root of a Heartbeat JSON document.
var heartbeatRootKeys = map[string]bool{
	"schema_version": true,
	"kind":           true,
	"emitted_at":     true,
	"seq":            true,
	"host":           true,
	"summary":        true,
	"targets":        true,
	"jitter_meta":    true,
}

// snapshotRootKeys are the exact (case-sensitive) field names allowed at
// the root of a FleetSnapshot JSON document.
var snapshotRootKeys = map[string]bool{
	"schema_version":   true,
	"kind":             true,
	"snapshot_id":      true,
	"emitted_at":       true,
	"host":             true,
	"allow_path_count": true,
	"instances":        true,
	"digest_sha256":    true,
}

// DecodeHeartbeat strictly parses raw as a Heartbeat: enforces
// MaxHeartbeatBytes before parsing, rejects duplicate keys/excess
// nesting/trailing data/unknown fields via the same strict-JSON machinery
// internal/manifest uses, and validates every typed field.
func DecodeHeartbeat(raw []byte) (*Heartbeat, error) {
	if len(raw) == 0 {
		return nil, errors.New("telemetry: empty input")
	}
	if len(raw) > MaxHeartbeatBytes {
		return nil, fmt.Errorf("telemetry: heartbeat size %d exceeds max %d bytes", len(raw), MaxHeartbeatBytes)
	}
	if err := strictjson.CheckStructure(raw, maxJSONDepth, func(k string) bool { return heartbeatRootKeys[k] }); err != nil {
		return nil, fmt.Errorf("telemetry: %w", err)
	}

	var h Heartbeat
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&h); err != nil {
		return nil, fmt.Errorf("telemetry: decode: %w", err)
	}
	if err := strictjson.CheckTrailing(dec); err != nil {
		return nil, fmt.Errorf("telemetry: %w", err)
	}

	if h.SchemaVersion != SchemaVersion {
		return nil, fmt.Errorf("telemetry: schema_version %d must be %d", h.SchemaVersion, SchemaVersion)
	}
	if h.Kind != KindHeartbeat {
		return nil, fmt.Errorf("telemetry: kind %q must be %q", h.Kind, KindHeartbeat)
	}
	if err := validateRFC3339UTC("emitted_at", h.EmittedAt); err != nil {
		return nil, err
	}
	if err := validateHostInfo(h.Host); err != nil {
		return nil, err
	}
	if len(h.Targets) > MaxTargets {
		return nil, fmt.Errorf("telemetry: targets has %d entries, exceeds max %d", len(h.Targets), MaxTargets)
	}
	for i, tgt := range h.Targets {
		if err := validateTargetRunnerMode(tgt.Target, tgt.RunnerMode); err != nil {
			return nil, fmt.Errorf("telemetry: targets[%d]: %w", i, err)
		}
		if err := validateManagementState(tgt.ManagementState); err != nil {
			return nil, fmt.Errorf("telemetry: targets[%d]: %w", i, err)
		}
		if tgt.ManifestExpiresAt != "" {
			if err := validateRFC3339UTC("targets[].manifest_expires_at", tgt.ManifestExpiresAt); err != nil {
				return nil, err
			}
		}
	}
	if err := validateExitCode(h.Summary.LastExitCode); err != nil {
		return nil, err
	}
	if h.Summary.LastRunAt != "" {
		if err := validateRFC3339UTC("summary.last_run_at", h.Summary.LastRunAt); err != nil {
			return nil, err
		}
	}

	return &h, nil
}

// DecodeFleetSnapshot strictly parses raw as a FleetSnapshot: enforces
// MaxSnapshotBytes before parsing, rejects duplicate keys/excess
// nesting/trailing data/unknown fields via the same strict-JSON machinery
// internal/manifest uses, and validates every typed field.
func DecodeFleetSnapshot(raw []byte) (*FleetSnapshot, error) {
	if len(raw) == 0 {
		return nil, errors.New("telemetry: empty input")
	}
	if len(raw) > MaxSnapshotBytes {
		return nil, fmt.Errorf("telemetry: snapshot size %d exceeds max %d bytes", len(raw), MaxSnapshotBytes)
	}
	if err := strictjson.CheckStructure(raw, maxJSONDepth, func(k string) bool { return snapshotRootKeys[k] }); err != nil {
		return nil, fmt.Errorf("telemetry: %w", err)
	}

	var s FleetSnapshot
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return nil, fmt.Errorf("telemetry: decode: %w", err)
	}
	if err := strictjson.CheckTrailing(dec); err != nil {
		return nil, fmt.Errorf("telemetry: %w", err)
	}

	if s.SchemaVersion != SchemaVersion {
		return nil, fmt.Errorf("telemetry: schema_version %d must be %d", s.SchemaVersion, SchemaVersion)
	}
	if s.Kind != KindSnapshot {
		return nil, fmt.Errorf("telemetry: kind %q must be %q", s.Kind, KindSnapshot)
	}
	if err := validateRFC3339UTC("emitted_at", s.EmittedAt); err != nil {
		return nil, err
	}
	if err := validateHostInfo(s.Host); err != nil {
		return nil, err
	}
	if len(s.Instances) > MaxTargets {
		return nil, fmt.Errorf("telemetry: instances has %d entries, exceeds max %d", len(s.Instances), MaxTargets)
	}
	for i, inst := range s.Instances {
		if err := validateTargetRunnerMode(inst.Target, inst.RunnerMode); err != nil {
			return nil, fmt.Errorf("telemetry: instances[%d]: %w", i, err)
		}
		if err := validateManagementState(inst.ManagementState); err != nil {
			return nil, fmt.Errorf("telemetry: instances[%d]: %w", i, err)
		}
		if err := validateExitCode(inst.LastApply.ExitCode); err != nil {
			return nil, fmt.Errorf("telemetry: instances[%d]: %w", i, err)
		}
		if inst.LastPreflight.At != "" {
			if err := validateRFC3339UTC("instances[].last_preflight.at", inst.LastPreflight.At); err != nil {
				return nil, err
			}
		}
		if inst.LastApply.At != "" {
			if err := validateRFC3339UTC("instances[].last_apply.at", inst.LastApply.At); err != nil {
				return nil, err
			}
		}
		if inst.LastApply.ManifestExpiresAt != "" {
			if err := validateRFC3339UTC("instances[].last_apply.manifest_expires_at", inst.LastApply.ManifestExpiresAt); err != nil {
				return nil, err
			}
		}
	}

	return &s, nil
}
