// CLI JSON output envelope for repin-agent's --json flag, per
// docs/manifest-schema.md and the v0.3.0 PR1 CLI JSON schema. This file has
// no dependency on any other repin-agent package (acyclic): it only adds
// types layered on top of the existing spec.InstanceInfo /
// spec.ExecutionResult shapes.
package spec

// CLISchemaVersion is the current version of the --json envelope shape.
const CLISchemaVersion = 1

// CLIKindResult is the fixed "kind" value for every --json envelope emitted
// by repin-agent.
const CLIKindResult = "cli_result"

// Stage values for CLIError.Stage, naming the pipeline step a failure
// occurred in.
const (
	StageFlagParse    = "flag_parse"
	StageManifestRead = "manifest_read"
	StageVerify       = "verify"
	StageLock         = "lock"
	StageClassify     = "classify"
	StagePreflight    = "preflight"
	StageStage        = "stage"
	StageSnapshot     = "snapshot"
	StageStop         = "stop"
	StageSwap         = "swap"
	StageStart        = "start"
	StageHealthcheck  = "healthcheck"
	StageRollback     = "rollback"
	StageInternal     = "internal"
)

// CLI status values for CLIResult.Status.
const (
	CLIStatusOK         = "ok"
	CLIStatusRefused    = "refused"
	CLIStatusError      = "error"
	CLIStatusRolledBack = "rolled_back"
	CLIStatusCritical   = "critical"
)

// CLIError is the envelope's error detail, populated whenever Status is
// anything other than "ok" or "rolled_back". Message is always masked and
// bounded (internal/masker.MaskAndTruncate) before being placed here.
type CLIError struct {
	Code    string `json:"code"`
	Stage   string `json:"stage"`
	Message string `json:"message"`
}

// CLIResult is the single top-level JSON document emitted to stdout when
// --json is passed to scan, verify, apply, or rollback.
type CLIResult struct {
	SchemaVersion int         `json:"schema_version"`
	Kind          string      `json:"kind"`
	Command       string      `json:"command"`
	AgentVersion  string      `json:"agent_version"`
	StartedAt     string      `json:"started_at"`
	FinishedAt    string      `json:"finished_at"`
	DurationMs    int64       `json:"duration_ms"`
	ExitCode      int         `json:"exit_code"`
	Status        string      `json:"status"`
	Error         *CLIError   `json:"error,omitempty"`
	Result        interface{} `json:"result,omitempty"`
}

// CLIScanResult is CLIResult.Result for "scan". Instances is always a
// non-nil slice so an empty scan encodes as "[]", never "null".
type CLIScanResult struct {
	Instances []InstanceInfo `json:"instances"`
}

// CLIVerifyResult is CLIResult.Result for "verify". It never includes a raw
// public key or signature.
type CLIVerifyResult struct {
	ManifestID         string `json:"manifest_id"`
	Target             string `json:"target"`
	RunnerMode         string `json:"runner_mode"`
	Version            string `json:"version"`
	ExpiresAt          string `json:"expires_at"`
	SignatureValid     bool   `json:"signature_valid"`
	SHA256Verified     bool   `json:"sha256_verified"`
	KeyFingerprint     string `json:"key_fingerprint"`
	ArtifactSourceType string `json:"artifact_source_type"`
	// ArtifactOrigin, PlatformRequired, and PlatformCompatible surface the
	// manifest's optional artifact_origin/platform fields and the result
	// of checking them against the current host. PlatformCompatible is
	// nil when the manifest omits platform entirely (no check was made).
	ArtifactOrigin     string        `json:"artifact_origin,omitempty"`
	PlatformRequired   *PlatformSpec `json:"platform_required,omitempty"`
	PlatformCompatible *bool         `json:"platform_compatible,omitempty"`
}

// CLIPreflightResult describes the apply pipeline's optional preflight gate
// (nginx -t / httpd -t), per cmd/repin-agent's nginxPreflight/apachePreflight.
type CLIPreflightResult struct {
	Executed       bool   `json:"executed"`
	OK             bool   `json:"ok"`
	ExitCode       int    `json:"exit_code"`
	DurationMs     int64  `json:"duration_ms"`
	StderrRedacted string `json:"stderr_redacted"`
}

// CLIHealthcheckResult describes a single post-swap/post-restart healthcheck
// outcome.
type CLIHealthcheckResult struct {
	Executed       bool   `json:"executed"`
	OK             bool   `json:"ok"`
	ReasonRedacted string `json:"reason_redacted"`
}

// CLIAutoRollbackResult describes whether apply's automatic rollback fired,
// and if so, whether it (and its own healthcheck) succeeded.
type CLIAutoRollbackResult struct {
	Triggered     bool `json:"triggered"`
	OK            bool `json:"ok"`
	HealthcheckOK bool `json:"healthcheck_ok"`
}

// CLIApplyResult is CLIResult.Result for "apply".
type CLIApplyResult struct {
	ManifestID      string                `json:"manifest_id"`
	Target          string                `json:"target"`
	RunnerMode      string                `json:"runner_mode"`
	Noop            bool                  `json:"noop"`
	Preflight       CLIPreflightResult    `json:"preflight"`
	SnapshotID      string                `json:"snapshot_id,omitempty"`
	PreviousTarget  string                `json:"previous_target,omitempty"`
	DesiredTarget   string                `json:"desired_target,omitempty"`
	InProgressState bool                  `json:"in_progress_state"`
	Healthcheck     CLIHealthcheckResult  `json:"healthcheck"`
	AutoRollback    CLIAutoRollbackResult `json:"auto_rollback"`
}

// CLIRollbackResult is CLIResult.Result for "rollback".
type CLIRollbackResult struct {
	SnapshotID      string               `json:"snapshot_id"`
	Target          string               `json:"target"`
	RunnerMode      string               `json:"runner_mode"`
	PreviousTarget  string               `json:"previous_target,omitempty"`
	RestoredTarget  string               `json:"restored_target,omitempty"`
	Idempotent      bool                 `json:"idempotent"`
	Healthcheck     CLIHealthcheckResult `json:"healthcheck"`
	InProgressState bool                 `json:"in_progress_state"`
}
