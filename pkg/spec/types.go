// Package spec defines the shared types used across repin-agent packages:
// manifest/payload shapes, runtime inventory, on-disk state, and execution
// results. See docs/architecture.md and docs/manifest-schema.md for the
// authoritative field semantics; this file follows them verbatim.
package spec

// TargetKind identifies the runtime a manifest upgrades.
type TargetKind string

const (
	TargetTomcat TargetKind = "tomcat"
	TargetJDK    TargetKind = "jdk"
	TargetNginx  TargetKind = "nginx"
	TargetApache TargetKind = "apache"
)

// RunnerMode selects how the service is stopped/started around a swap.
type RunnerMode string

const (
	RunnerModeSystemd  RunnerMode = "systemd"
	RunnerModeCatalina RunnerMode = "catalina"
	// RunnerModeDirect is nginx/apache-only: stop/swap/start driven
	// directly via the nginx binary's own -s stop / -p/-c start argv, or
	// the httpd binary's own -k stop / -k start argv (no systemd unit).
	RunnerModeDirect RunnerMode = "direct"
)

// LayoutStatus classifies whether repin can safely manage an instance.
type LayoutStatus string

const (
	LayoutManaged   LayoutStatus = "MANAGED"
	LayoutUnmanaged LayoutStatus = "UNMANAGED"
)

// Exit codes, per docs/architecture.md "Exit codes".
const (
	ExitSuccess             = 0
	ExitValidationOrRefused = 1
	ExitRolledBack          = 2
	ExitCriticalFailure     = 3
)

// DefaultFatalLogPatterns are always active, in addition to any patterns a
// manifest adds within the bound enforced at verify time.
var DefaultFatalLogPatterns = []string{
	"UnsupportedClassVersionError",
	"NoSuchMethodError",
	"ClassNotFoundException",
	"Address already in use",
}

// ArtifactSpec describes exactly one of url or local_path (XOR), per
// docs/manifest-schema.md "Artifact rules".
type ArtifactSpec struct {
	Version   string `json:"version"`
	URL       string `json:"url,omitempty"`
	LocalPath string `json:"local_path,omitempty"`
	SHA256    string `json:"sha256"`
}

// HTTPHealthcheck polls a loopback-only URL after swap/restart.
type HTTPHealthcheck struct {
	URL            string `json:"url"`
	ExpectedStatus int    `json:"expected_status"`
	TimeoutSeconds int    `json:"timeout_seconds"`
}

// LogPatternHealthcheck tails a fixed, literal file path for fatal patterns.
type LogPatternHealthcheck struct {
	Path string `json:"path"`
}

// HealthcheckSpec requires at least one of HTTP or LogPattern to be set.
type HealthcheckSpec struct {
	HTTP       *HTTPHealthcheck       `json:"http,omitempty"`
	LogPattern *LogPatternHealthcheck `json:"log_pattern,omitempty"`
}

// ManifestPayload is the signed payload: the manifest's fields in their
// declared struct order, with signature entirely omitted. Canonical JSON
// serialization (belongs in internal/manifest) must use json.NewEncoder
// with SetEscapeHTML(false), with the single trailing newline Encode
// appends trimmed before Ed25519 sign/verify, per
// docs/manifest-schema.md "Canonicalization rule".
type ManifestPayload struct {
	TaskID       string     `json:"task_id"`
	Target       TargetKind `json:"target"`
	SymlinkPath  string     `json:"symlink_path"`
	CatalinaBase string     `json:"catalina_base,omitempty"`
	ServiceName  string     `json:"service_name"`
	RunnerMode   RunnerMode `json:"runner_mode"`
	// NginxPrefix, NginxConf, and SystemdUnit are nginx-only (target ==
	// "nginx"); omitted/ignored for "tomcat" and "jdk". NginxPrefix/
	// NginxConf back the fixed `nginx -p <prefix> -c <conf>` argv used for
	// preflight ("-t"), stop ("-s stop"), and start; SystemdUnit is the
	// unit name used when runner_mode == "systemd".
	NginxPrefix string `json:"nginx_prefix,omitempty"`
	NginxConf   string `json:"nginx_conf,omitempty"`
	// ApacheServerRoot and ApacheConf are apache-only (target ==
	// "apache"); omitted/ignored for every other target. They back the
	// fixed `httpd -d <server_root> -f <conf>` argv used for preflight
	// ("-t"), stop ("-k stop"), and start ("-k start"); SystemdUnit (below)
	// is reused for apache's "systemd" runner_mode the same way it is for
	// nginx.
	ApacheServerRoot string          `json:"apache_server_root,omitempty"`
	ApacheConf       string          `json:"apache_conf,omitempty"`
	SystemdUnit      string          `json:"systemd_unit,omitempty"`
	Artifact         ArtifactSpec    `json:"artifact"`
	Healthcheck      HealthcheckSpec `json:"healthcheck"`
	FatalLogPatterns []string        `json:"fatal_log_patterns"`
	ExpiresAt        string          `json:"expires_at"`
	// ArtifactOrigin and Platform are optional, backwards-compatible
	// fields letting a manifest declare the artifact's build provenance
	// and the host platform it requires. Both are omitted by every
	// existing manifest, which continues to pass validation unchanged.
	ArtifactOrigin string        `json:"artifact_origin,omitempty"`
	Platform       *PlatformSpec `json:"platform,omitempty"`
}

// PlatformSpec declares the host platform a manifest's artifact requires,
// checked by internal/platform.CheckCompatibility. Every field is
// optional; an unset field is never checked against the host.
type PlatformSpec struct {
	OS          string `json:"os,omitempty"`
	Arch        string `json:"arch,omitempty"`
	Distro      string `json:"distro,omitempty"`
	DistroMajor string `json:"distro_major,omitempty"`
	Libc        string `json:"libc,omitempty"`
	LibcMin     string `json:"libc_min,omitempty"`
}

// Manifest wraps the signed payload with its detached signature.
type Manifest struct {
	ManifestPayload
	Signature string `json:"signature"`
}

// InstanceInfo describes one discovered Tomcat or JDK instance.
type InstanceInfo struct {
	PID                  int               `json:"pid,omitempty"`
	JavaHome             string            `json:"java_home"`
	CatalinaHome         string            `json:"catalina_home,omitempty"`
	CatalinaBase         string            `json:"catalina_base,omitempty"`
	ResolvedJavaHome     string            `json:"resolved_java_home"`
	ResolvedCatalinaHome string            `json:"resolved_catalina_home,omitempty"`
	JVMVersion           string            `json:"jvm_version,omitempty"`
	Status               LayoutStatus      `json:"status"`
	UnmanagedReason      string            `json:"unmanaged_reason,omitempty"`
	MaskedConfigSnippets map[string]string `json:"masked_config_snippets,omitempty"`
}

// HostInventory is the full set of instances discovered by scan.
type HostInventory struct {
	Instances []InstanceInfo `json:"instances"`
}

// InProgressMarker records a task interrupted mid-swap, used for crash
// recovery per docs/architecture.md "Crash-recovery behavior".
type InProgressMarker struct {
	TaskID string `json:"task_id"`
	Phase  string `json:"phase"`
}

// StateFile is the atomically-written /var/lib/repin/state.json contents.
type StateFile struct {
	ActiveSnapshotID     string            `json:"active_snapshot_id"`
	LastSuccessfulTaskID string            `json:"last_successful_task_id"`
	InProgress           *InProgressMarker `json:"in_progress,omitempty"`
}

// SnapshotMetadata is written to snapshots/<timestamp>-<task-id>/metadata.json
// before a swap, referencing (not copying) the previous version directory.
type SnapshotMetadata struct {
	TaskID               string `json:"task_id"`
	Timestamp            string `json:"timestamp"`
	PreviousTargetPath   string `json:"previous_target_path"`
	ManifestSnapshotPath string `json:"manifest_snapshot_path"`
	PreRestartLogOffset  int64  `json:"pre_restart_log_offset"`
}

// ExecutionResult is the outcome of running a subcommand. SnapshotID,
// PreviousTarget, DesiredTarget, and Idempotent are populated on a
// best-effort basis by internal/swapper wherever that data is already known
// at the point of return, for cmd/repin-agent's --json output
// (pkg/spec/cli_output.go); none of them affect exit codes or control flow.
type ExecutionResult struct {
	ExitCode       int    `json:"exit_code"`
	Status         string `json:"status"`
	Phase          string `json:"phase"`
	Message        string `json:"message"`
	MaskedLogTail  string `json:"masked_log_tail,omitempty"`
	SnapshotID     string `json:"snapshot_id,omitempty"`
	PreviousTarget string `json:"previous_target,omitempty"`
	DesiredTarget  string `json:"desired_target,omitempty"`
	Idempotent     bool   `json:"idempotent,omitempty"`
}
