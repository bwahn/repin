// Package swapper implements the `apply` swap/snapshot/healthcheck/rollback
// state machine and the standalone `rollback` command, per
// docs/architecture.md "State machine" and "Crash-recovery behavior".
// Stdlib only: no shell, fixed exec.Command argv slices, flock-guarded
// atomic state, and symlink swaps done via temp-symlink + os.Rename.
package swapper

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/bwahn/repin/internal/adapter"
	"github.com/bwahn/repin/internal/health"
	"github.com/bwahn/repin/internal/masker"
	"github.com/bwahn/repin/pkg/spec"
)

// in_progress.phase values set by this package, per docs/architecture.md
// "Failure before healthcheck" and "healthcheck / rollback".
const (
	phaseSwap           = "swap"
	phaseStopFailed     = "stop_failed"
	phaseSwapFailed     = "swap_failed"
	phaseRollingBack    = "rolling_back"
	phaseRollbackFailed = "rollback_failed"
)

// ErrLockContention is returned by acquireLock when another process already
// holds the non-blocking flock.
var ErrLockContention = errors.New("swapper: lock held by another process")

// RunnerEnv is the fixed environment and identity passed to a Runner. No
// field here is ever assembled into a shell string.
type RunnerEnv struct {
	Mode         spec.RunnerMode
	Target       spec.TargetKind
	ServiceName  string
	CatalinaHome string
	CatalinaBase string
	JavaHome     string

	// NginxHome, NginxPrefix, NginxConf, and SystemdUnit are nginx-only
	// (Target == spec.TargetNginx); zero-valued otherwise. NginxHome is
	// the stable repin-owned symlink (the same path before and after
	// swap, analogous to CatalinaHome), used to locate the nginx binary
	// at <NginxHome>/sbin/nginx.
	NginxHome   string
	NginxPrefix string
	NginxConf   string

	// ApacheHome, ApacheServerRoot, and ApacheConf are apache-only (Target
	// == spec.TargetApache); zero-valued otherwise. ApacheHome is the
	// stable repin-owned symlink (the same path before and after swap,
	// analogous to CatalinaHome/NginxHome), used to locate the httpd
	// binary at <ApacheHome>/bin/httpd. SystemdUnit (below) is reused for
	// apache's "systemd" runner_mode the same way it is for nginx.
	ApacheHome       string
	ApacheServerRoot string
	ApacheConf       string

	SystemdUnit string
}

// Runner stops and starts the managed service using fixed argv only.
type Runner interface {
	Stop(ctx context.Context, env RunnerEnv) error
	Start(ctx context.Context, env RunnerEnv) error
}

// HealthChecker is the subset of internal/health used by swapper, injectable
// for tests.
type HealthChecker interface {
	Check(ctx context.Context, hc spec.HealthcheckSpec, fatalPatterns []string, offset int64, opts health.Options) health.Result
}

// Dependencies configures Apply/Rollback with injectable, testable defaults.
type Dependencies struct {
	StateDir      string
	AllowPaths    []string
	Runner        Runner
	Health        HealthChecker
	HealthOptions health.Options
	Clock         func() time.Time

	// Preflight is an optional fail-closed gate run by Apply after basic
	// request/path validation, strictly before any state is mutated
	// (before the snapshot is written, before in_progress is recorded,
	// and before Stop/Swap). If nil, Apply behaves exactly as before. If
	// it returns an error, Apply returns a normal pre-stop refusal (exit
	// 1, not auto-rollback or manual-intervention): no snapshot or
	// in_progress marker is written and Stop/Swap are never called. The
	// error is masked before being returned.
	Preflight func(ctx context.Context, req ApplyRequest) error
}

func (d Dependencies) withDefaults() Dependencies {
	if d.Runner == nil {
		d.Runner = execRunner{}
	}
	if d.Health == nil {
		d.Health = defaultHealthChecker{}
	}
	if d.Clock == nil {
		d.Clock = time.Now
	}
	return d
}

type defaultHealthChecker struct{}

func (defaultHealthChecker) Check(ctx context.Context, hc spec.HealthcheckSpec, fatalPatterns []string, offset int64, opts health.Options) health.Result {
	return health.Check(ctx, hc, fatalPatterns, offset, opts)
}

// targetParams is the subset of ApplyRequest/RollbackRequest needed to build
// a RunnerEnv.
type targetParams struct {
	Target           spec.TargetKind
	SymlinkPath      string
	CatalinaBase     string
	JavaHome         string
	ServiceName      string
	RunnerMode       spec.RunnerMode
	NginxPrefix      string
	NginxConf        string
	ApacheServerRoot string
	ApacheConf       string
	SystemdUnit      string
}

func runnerEnvFor(p targetParams) RunnerEnv {
	env := RunnerEnv{Mode: p.RunnerMode, Target: p.Target, ServiceName: p.ServiceName, CatalinaBase: p.CatalinaBase, JavaHome: p.JavaHome}
	switch p.Target {
	case spec.TargetJDK:
		env.JavaHome = p.SymlinkPath
	case spec.TargetNginx:
		env.NginxHome = p.SymlinkPath
		env.NginxPrefix = p.NginxPrefix
		env.NginxConf = p.NginxConf
		env.SystemdUnit = p.SystemdUnit
	case spec.TargetApache:
		env.ApacheHome = p.SymlinkPath
		env.ApacheServerRoot = p.ApacheServerRoot
		env.ApacheConf = p.ApacheConf
		env.SystemdUnit = p.SystemdUnit
	default:
		env.CatalinaHome = p.SymlinkPath
	}
	return env
}

// ApplyRequest describes one `apply` task. Target, Healthcheck, and
// FatalLogPatterns come straight from a verified spec.Manifest; SymlinkPath,
// NewVersionDir, and LogPath are resolved, allowlist-checked paths supplied
// by the caller (inventory/stage), not raw manifest strings.
type ApplyRequest struct {
	TaskID           string
	Target           spec.TargetKind
	SymlinkPath      string
	CatalinaBase     string
	JavaHome         string
	ServiceName      string
	RunnerMode       spec.RunnerMode
	NginxPrefix      string
	NginxConf        string
	ApacheServerRoot string
	ApacheConf       string
	SystemdUnit      string
	NewVersionDir    string
	ManifestRaw      []byte
	Healthcheck      spec.HealthcheckSpec
	FatalLogPatterns []string
	HealthTimeout    time.Duration
	LogPath          string
}

func (r ApplyRequest) targetParams() targetParams {
	return targetParams{r.Target, r.SymlinkPath, r.CatalinaBase, r.JavaHome, r.ServiceName, r.RunnerMode, r.NginxPrefix, r.NginxConf, r.ApacheServerRoot, r.ApacheConf, r.SystemdUnit}
}

// RollbackRequest describes the target identity and healthcheck for a
// standalone `rollback` invocation (operator-triggered or crash-recovery).
type RollbackRequest struct {
	TaskID           string
	Target           spec.TargetKind
	SymlinkPath      string
	CatalinaBase     string
	JavaHome         string
	ServiceName      string
	RunnerMode       spec.RunnerMode
	NginxPrefix      string
	NginxConf        string
	ApacheServerRoot string
	ApacheConf       string
	SystemdUnit      string
	Healthcheck      spec.HealthcheckSpec
	FatalLogPatterns []string
	HealthTimeout    time.Duration
	LogPath          string
}

func (r RollbackRequest) targetParams() targetParams {
	return targetParams{r.Target, r.SymlinkPath, r.CatalinaBase, r.JavaHome, r.ServiceName, r.RunnerMode, r.NginxPrefix, r.NginxConf, r.ApacheServerRoot, r.ApacheConf, r.SystemdUnit}
}

// Apply runs stage(already done by caller)->snapshot->swap->healthcheck,
// with automatic rollback on a post-swap failure, per docs/architecture.md
// "State machine".
func Apply(ctx context.Context, req ApplyRequest, deps Dependencies) spec.ExecutionResult {
	deps = deps.withDefaults()
	allowRoots := resolveAllowRoots(deps.AllowPaths)

	if _, err := resolveAllowed(req.NewVersionDir, allowRoots); err != nil {
		return refused("validate", fmt.Sprintf("new version dir rejected: %v", err))
	}
	fi, err := os.Lstat(req.SymlinkPath)
	if err != nil {
		return refused("validate", fmt.Sprintf("symlink_path stat failed: %v", err))
	}
	if fi.Mode()&os.ModeSymlink == 0 {
		return refused("validate", "symlink_path is not a symlink (UNMANAGED)")
	}
	if _, err := resolveAllowed(req.SymlinkPath, allowRoots); err != nil {
		return refused("validate", fmt.Sprintf("symlink_path rejected: %v", err))
	}

	lockPath := filepath.Join(deps.StateDir, "lock")
	lock, err := acquireLock(lockPath)
	if err != nil {
		return refused("lock", err.Error())
	}
	defer lock.Close()

	statePath := filepath.Join(deps.StateDir, "state.json")
	st, err := readState(statePath)
	if err != nil {
		return refused("state", fmt.Sprintf("reading state.json: %v", err))
	}
	if st.InProgress != nil {
		return refused("state", fmt.Sprintf("in-progress task %q (phase %q); run rollback", st.InProgress.TaskID, st.InProgress.Phase))
	}

	prevTarget, err := os.Readlink(req.SymlinkPath)
	if err != nil {
		return refused("validate", fmt.Sprintf("reading current symlink target: %v", err))
	}
	prevTargetClean := strings.TrimRight(prevTarget, string(filepath.Separator))
	newTargetClean := strings.TrimRight(req.NewVersionDir, string(filepath.Separator))

	if prevTargetClean == newTargetClean {
		return spec.ExecutionResult{ExitCode: spec.ExitSuccess, Status: "noop", Phase: "swap", Message: "target already at requested version"}
	}

	if deps.Preflight != nil {
		if err := deps.Preflight(ctx, req); err != nil {
			return refused("preflight", err.Error())
		}
	}

	ts := deps.Clock().UTC().Format("20060102T150405Z")
	snapshotID := ts + "-" + req.TaskID
	snapDir := filepath.Join(deps.StateDir, "snapshots", snapshotID)
	if err := os.MkdirAll(snapDir, 0o755); err != nil {
		return refused("snapshot", fmt.Sprintf("creating snapshot dir: %v", err))
	}
	if err := os.WriteFile(filepath.Join(snapDir, "manifest.json"), req.ManifestRaw, 0o644); err != nil {
		return refused("snapshot", fmt.Sprintf("writing manifest snapshot: %v", err))
	}
	meta := spec.SnapshotMetadata{
		TaskID:               req.TaskID,
		Timestamp:            ts,
		PreviousTargetPath:   prevTargetClean,
		ManifestSnapshotPath: "manifest.json",
		PreRestartLogOffset:  0,
	}
	metaPath := filepath.Join(snapDir, "metadata.json")
	if err := atomicWriteJSON(metaPath, meta); err != nil {
		return refused("snapshot", fmt.Sprintf("writing metadata.json: %v", err))
	}

	// Past this point in_progress is written: any failure below is exit 3
	// (stop_failed/swap_failed) or exit 2/3 (post-swap, via rollback), never
	// exit 1. See docs/architecture.md "Failure before healthcheck".
	st.InProgress = &spec.InProgressMarker{TaskID: req.TaskID, Phase: phaseSwap}
	if err := atomicWriteJSON(statePath, st); err != nil {
		return refused("snapshot", fmt.Sprintf("writing state.json: %v", err))
	}

	params := req.targetParams()
	env := runnerEnvFor(params)

	if err := deps.Runner.Stop(ctx, env); err != nil {
		st.InProgress.Phase = phaseStopFailed
		_ = atomicWriteJSON(statePath, st)
		return spec.ExecutionResult{ExitCode: spec.ExitCriticalFailure, Status: "stop_failed", Phase: phaseStopFailed, Message: maskLine(fmt.Sprintf("stop failed, symlink unchanged: %v", err))}
	}

	if err := atomicSymlinkSwap(req.SymlinkPath, newTargetClean); err != nil {
		st.InProgress.Phase = phaseSwapFailed
		_ = atomicWriteJSON(statePath, st)
		return spec.ExecutionResult{ExitCode: spec.ExitCriticalFailure, Status: "swap_failed", Phase: phaseSwapFailed, Message: maskLine(fmt.Sprintf("symlink swap failed: %v", err))}
	}

	offset, _ := health.CaptureOffset(req.LogPath)
	meta.PreRestartLogOffset = offset
	_ = atomicWriteJSON(metaPath, meta)

	fatalPatterns := mergeFatalPatterns(req.FatalLogPatterns)

	if err := deps.Runner.Start(ctx, env); err != nil {
		return runRollback(ctx, deps, params, meta, statePath, metaPath, req.Healthcheck, fatalPatterns, req.HealthTimeout, req.LogPath, fmt.Sprintf("start failed: %v", err))
	}

	result := checkHealth(ctx, deps, req.Healthcheck, fatalPatterns, offset, req.HealthTimeout)
	if result.Status == health.StatusHealthy {
		st.ActiveSnapshotID = snapshotID
		st.LastSuccessfulTaskID = req.TaskID
		st.InProgress = nil
		if err := atomicWriteJSON(statePath, st); err != nil {
			return spec.ExecutionResult{ExitCode: spec.ExitCriticalFailure, Status: "state_write_failed", Phase: "commit", Message: maskLine(err.Error())}
		}
		return spec.ExecutionResult{ExitCode: spec.ExitSuccess, Status: "healthy", Phase: "healthcheck", Message: "apply succeeded", MaskedLogTail: result.MaskedLogTail}
	}

	return runRollback(ctx, deps, params, meta, statePath, metaPath, req.Healthcheck, fatalPatterns, req.HealthTimeout, req.LogPath, fmt.Sprintf("healthcheck failed: %s (%s)", result.Status, result.MatchedPattern))
}

// runRollback is the shared tail of Apply's auto-rollback and the standalone
// Rollback: swap back (idempotent), fresh offset, restart, healthcheck.
func runRollback(ctx context.Context, deps Dependencies, params targetParams, meta spec.SnapshotMetadata, statePath, metaPath string, hc spec.HealthcheckSpec, fatalPatterns []string, timeout time.Duration, logPath, reason string) spec.ExecutionResult {
	st, _ := readState(statePath)
	if st.InProgress == nil {
		st.InProgress = &spec.InProgressMarker{TaskID: meta.TaskID, Phase: phaseRollingBack}
	} else {
		st.InProgress.Phase = phaseRollingBack
	}
	_ = atomicWriteJSON(statePath, st)

	fail := func(detail string) spec.ExecutionResult {
		st.InProgress.Phase = phaseRollbackFailed
		_ = atomicWriteJSON(statePath, st)
		msg := reason
		if detail != "" {
			msg = reason + "; " + detail
		}
		return spec.ExecutionResult{ExitCode: spec.ExitCriticalFailure, Status: "rollback_failed", Phase: phaseRollbackFailed, Message: maskLine(msg)}
	}

	current, err := os.Readlink(params.SymlinkPath)
	if err != nil {
		return fail(fmt.Sprintf("reading current symlink target: %v", err))
	}
	currentClean := strings.TrimRight(current, string(filepath.Separator))
	prevClean := strings.TrimRight(meta.PreviousTargetPath, string(filepath.Separator))
	if currentClean != prevClean {
		if params.Target == spec.TargetNginx || params.Target == spec.TargetApache {
			// Unlike a crashed JVM (tomcat/jdk), the new nginx/httpd
			// master may still be alive and bound to the listening
			// socket even though the HTTP healthcheck failed (e.g. a 404
			// on /health): stop it before swapping back, or the old
			// binary's subsequent start races it for the same port. For
			// apache, directApacheStop already tolerates an already-
			// exited process or a missing pidfile (returning nil), so
			// this only actually fails (escalating to rollback_failed,
			// exit 3) when a live httpd master refuses to stop.
			if err := deps.Runner.Stop(ctx, runnerEnvFor(params)); err != nil {
				return fail(fmt.Sprintf("pre-rollback stop failed: %v", err))
			}
		}
		if err := atomicSymlinkSwap(params.SymlinkPath, prevClean); err != nil {
			return fail(fmt.Sprintf("rollback swap failed: %v", err))
		}
	}

	offset, _ := health.CaptureOffset(logPath)
	meta.PreRestartLogOffset = offset
	_ = atomicWriteJSON(metaPath, meta)

	env := runnerEnvFor(params)
	if err := deps.Runner.Start(ctx, env); err != nil {
		return fail(fmt.Sprintf("rollback restart failed: %v", err))
	}

	result := checkHealth(ctx, deps, hc, fatalPatterns, offset, timeout)
	if result.Status != health.StatusHealthy {
		r := fail(fmt.Sprintf("rollback healthcheck failed: %s", result.Status))
		r.MaskedLogTail = result.MaskedLogTail
		return r
	}

	st.InProgress = nil
	_ = atomicWriteJSON(statePath, st)
	return spec.ExecutionResult{ExitCode: spec.ExitRolledBack, Status: "rolled_back", Phase: "healthcheck", Message: maskLine(reason), MaskedLogTail: result.MaskedLogTail}
}

// Rollback performs a standalone, operator-triggered (or crash-recovery)
// rollback to the given snapshot. It is idempotent: if the symlink already
// points at the snapshot's previous target, the swap step is skipped but
// the service is still (re)started and healthchecked before the marker is
// cleared, per docs/architecture.md "Crash-recovery behavior".
func Rollback(ctx context.Context, snapshotID string, req RollbackRequest, deps Dependencies) spec.ExecutionResult {
	deps = deps.withDefaults()

	lockPath := filepath.Join(deps.StateDir, "lock")
	lock, err := acquireLock(lockPath)
	if err != nil {
		return refused("lock", err.Error())
	}
	defer lock.Close()

	statePath := filepath.Join(deps.StateDir, "state.json")
	st, err := readState(statePath)
	if err != nil {
		return refused("state", fmt.Sprintf("reading state.json: %v", err))
	}
	if snapshotID == "" {
		snapshotID = st.ActiveSnapshotID
	}
	if snapshotID == "" {
		return refused("state", "no snapshot id available to roll back to")
	}

	metaPath := filepath.Join(deps.StateDir, "snapshots", snapshotID, "metadata.json")
	meta, err := readMetadata(metaPath)
	if err != nil {
		return refused("state", fmt.Sprintf("reading snapshot metadata: %v", err))
	}

	fatalPatterns := mergeFatalPatterns(req.FatalLogPatterns)
	result := runRollback(ctx, deps, req.targetParams(), meta, statePath, metaPath, req.Healthcheck, fatalPatterns, req.HealthTimeout, req.LogPath, "operator rollback")
	if result.ExitCode == spec.ExitRolledBack {
		// A standalone rollback that succeeds is a clean `rollback`
		// completion (exit 0), not an apply's auto-rollback (exit 2).
		result.ExitCode = spec.ExitSuccess
		result.Status = "rolled_back"
		result.Message = "rollback succeeded"
	}
	return result
}

func checkHealth(ctx context.Context, deps Dependencies, hc spec.HealthcheckSpec, fatalPatterns []string, offset int64, timeout time.Duration) health.Result {
	hctx := ctx
	if timeout > 0 {
		var cancel context.CancelFunc
		hctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	return deps.Health.Check(hctx, hc, fatalPatterns, offset, deps.HealthOptions)
}

func mergeFatalPatterns(extra []string) []string {
	out := make([]string, 0, len(spec.DefaultFatalLogPatterns)+len(extra))
	out = append(out, spec.DefaultFatalLogPatterns...)
	out = append(out, extra...)
	return out
}

func refused(phase, msg string) spec.ExecutionResult {
	return spec.ExecutionResult{ExitCode: spec.ExitValidationOrRefused, Status: "refused", Phase: phase, Message: maskLine(msg)}
}

func maskLine(s string) string {
	return masker.MaskLine(s)
}

// --- lock ---

type lockHandle struct{ f *os.File }

func acquireLock(path string) (*lockHandle, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if err == syscall.EWOULDBLOCK {
			return nil, ErrLockContention
		}
		return nil, err
	}
	return &lockHandle{f: f}, nil
}

// Close releases the flock and closes the fd. The lock file itself is never
// unlinked, per docs/architecture.md "`/var/lib/repin/` directory layout".
func (l *lockHandle) Close() error {
	return l.f.Close()
}

// --- state / metadata persistence ---

func readState(path string) (spec.StateFile, error) {
	var st spec.StateFile
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return st, nil
		}
		return st, err
	}
	if len(b) == 0 {
		return st, nil
	}
	err = json.Unmarshal(b, &st)
	return st, err
}

func readMetadata(path string) (spec.SnapshotMetadata, error) {
	var m spec.SnapshotMetadata
	b, err := os.ReadFile(path)
	if err != nil {
		return m, err
	}
	err = json.Unmarshal(b, &m)
	return m, err
}

// atomicWriteJSON writes v to path via temp file -> fsync -> rename ->
// fsync(parent dir), per docs/architecture.md "state.json" and "metadata.json".
func atomicWriteJSON(path string, v interface{}) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	enc := json.NewEncoder(tmp)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		tmp.Close()
		os.Remove(tmpPath)
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		os.Remove(tmpPath)
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// --- symlink swap ---

// atomicSymlinkSwap points symlinkPath at newTarget via a temp symlink in
// the same directory, then os.Rename, per docs/architecture.md "swap" steps
// 4-5 and "Edge cases: Symlink swap".
func atomicSymlinkSwap(symlinkPath, newTarget string) error {
	newTarget = strings.TrimRight(newTarget, string(filepath.Separator))
	symlinkPath = strings.TrimRight(symlinkPath, string(filepath.Separator))
	dir := filepath.Dir(symlinkPath)
	tmp := filepath.Join(dir, ".repin-tmp-"+filepath.Base(symlinkPath))
	os.Remove(tmp)
	if err := os.Symlink(newTarget, tmp); err != nil {
		return err
	}
	if err := os.Rename(tmp, symlinkPath); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// --- allowlist ---

func resolveAllowRoots(paths []string) []string {
	roots := make([]string, 0, len(paths))
	for _, p := range paths {
		if r, err := filepath.EvalSymlinks(filepath.Clean(p)); err == nil {
			roots = append(roots, r)
		} else {
			roots = append(roots, filepath.Clean(p))
		}
	}
	return roots
}

func resolveAllowed(path string, allowRoots []string) (string, error) {
	resolved, err := filepath.EvalSymlinks(filepath.Clean(path))
	if err != nil {
		return "", err
	}
	for _, root := range allowRoots {
		if resolved == root || strings.HasPrefix(resolved, root+string(filepath.Separator)) {
			return resolved, nil
		}
	}
	return "", fmt.Errorf("path %q outside allowlist", path)
}

// --- runner (fixed argv, no shell) ---

var serviceNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@-]*$`)

func validateServiceName(name string) error {
	if name == "" {
		return errors.New("swapper: service_name must not be empty")
	}
	if strings.HasPrefix(name, "-") {
		return errors.New("swapper: service_name must not start with '-'")
	}
	if !serviceNamePattern.MatchString(name) {
		return fmt.Errorf("swapper: service_name %q has disallowed characters", name)
	}
	return nil
}

// BuildArgv returns the fixed binary path, argv, and environment for the
// given action ("stop" or "start") against env, with zero shell
// interpolation. For RunnerModeSystemd, action "stop" returns a nil argv
// (no separate stop step; systemctl restart handles both, per
// docs/architecture.md "swap" step 3).
func BuildArgv(env RunnerEnv, action string) (bin string, argv []string, environ []string, err error) {
	if err := validateServiceName(env.ServiceName); err != nil {
		return "", nil, nil, err
	}
	switch env.Mode {
	case spec.RunnerModeSystemd:
		if env.Target == spec.TargetNginx || env.Target == spec.TargetApache {
			// nginx/apache systemd mode runs two separate steps (stop,
			// then start after the binary swap) rather than tomcat/jdk's
			// single restart, because the binary under the unit must
			// change between the two, per the "direct" mode rationale.
			switch action {
			case "stop", "start":
			default:
				return "", nil, nil, fmt.Errorf("swapper: unknown action %q", action)
			}
			argv, err = adapter.SystemdArgs(action, env.SystemdUnit)
			if err != nil {
				return "", nil, nil, err
			}
			return "systemctl", argv, os.Environ(), nil
		}
		if action == "stop" {
			return "", nil, nil, nil
		}
		if action != "start" {
			return "", nil, nil, fmt.Errorf("swapper: unknown action %q", action)
		}
		return "systemctl", []string{"restart", env.ServiceName}, os.Environ(), nil
	case spec.RunnerModeDirect:
		switch env.Target {
		case spec.TargetNginx:
			if env.NginxHome == "" {
				return "", nil, nil, errors.New("swapper: direct mode requires NginxHome")
			}
			bin = filepath.Join(env.NginxHome, "sbin", "nginx")
			switch action {
			case "stop":
				argv, err = adapter.NginxStopArgs(env.NginxPrefix, env.NginxConf)
			case "start":
				argv, err = adapter.NginxStartArgs(env.NginxPrefix, env.NginxConf)
			default:
				return "", nil, nil, fmt.Errorf("swapper: unknown action %q", action)
			}
			if err != nil {
				return "", nil, nil, err
			}
			if err := adapter.ValidateNginxBinary(bin); err != nil {
				return "", nil, nil, err
			}
			return bin, argv, os.Environ(), nil
		case spec.TargetApache:
			if env.ApacheHome == "" {
				return "", nil, nil, errors.New("swapper: direct mode requires ApacheHome")
			}
			bin = filepath.Join(env.ApacheHome, "bin", "httpd")
			switch action {
			case "stop":
				argv, err = adapter.ApacheStopArgs(env.ApacheServerRoot, env.ApacheConf)
			case "start":
				argv, err = adapter.ApacheStartArgs(env.ApacheServerRoot, env.ApacheConf)
			default:
				return "", nil, nil, fmt.Errorf("swapper: unknown action %q", action)
			}
			if err != nil {
				return "", nil, nil, err
			}
			if err := adapter.ValidateApacheBinary(bin); err != nil {
				return "", nil, nil, err
			}
			return bin, argv, os.Environ(), nil
		default:
			return "", nil, nil, fmt.Errorf("swapper: runner_mode %q is nginx/apache-only", spec.RunnerModeDirect)
		}
	case spec.RunnerModeCatalina:
		if env.CatalinaHome == "" {
			return "", nil, nil, errors.New("swapper: catalina mode requires CatalinaHome")
		}
		switch action {
		case "stop":
			argv = []string{"stop"}
		case "start":
			argv = []string{"start"}
		default:
			return "", nil, nil, fmt.Errorf("swapper: unknown action %q", action)
		}
		bin = filepath.Join(env.CatalinaHome, "bin", "catalina.sh")
		environ = append(os.Environ(),
			"CATALINA_HOME="+env.CatalinaHome,
			"CATALINA_BASE="+env.CatalinaBase,
			"JAVA_HOME="+env.JavaHome,
		)
		return bin, argv, environ, nil
	default:
		return "", nil, nil, fmt.Errorf("swapper: unknown runner mode %q", env.Mode)
	}
}

// execRunner is the real Runner: exec.Command with a fixed argv slice, never
// a shell.
type execRunner struct{}

func (execRunner) Stop(ctx context.Context, env RunnerEnv) error {
	if env.Mode == spec.RunnerModeDirect {
		switch env.Target {
		case spec.TargetNginx:
			return directNginxStop(ctx, env)
		case spec.TargetApache:
			return directApacheStop(ctx, env)
		}
	}
	return runFixed(ctx, env, "stop")
}

func (execRunner) Start(ctx context.Context, env RunnerEnv) error {
	return runFixed(ctx, env, "start")
}

func runFixed(ctx context.Context, env RunnerEnv, action string) error {
	bin, argv, environ, err := BuildArgv(env, action)
	if err != nil {
		return err
	}
	if bin == "" {
		return nil
	}
	cmd := exec.CommandContext(ctx, bin, argv...)
	cmd.Env = environ
	return cmd.Run()
}

// nginxStopPIDWaitTimeout bounds how long directNginxStop polls for the old
// nginx master PID to disappear after `nginx -s stop` returns 0, before
// returning to the caller (and thus to the symlink swap / start step) —
// avoiding an "Address already in use" race on the subsequent start.
const nginxStopPIDWaitTimeout = 10 * time.Second

// nginxStopPIDPollInterval is the poll interval used while waiting for the
// nginx master PID to disappear.
const nginxStopPIDPollInterval = 100 * time.Millisecond

// directNginxStop runs the fixed `nginx -s stop` argv, then — best effort —
// polls for the previously-recorded master PID to exit before returning, so
// the caller's subsequent symlink swap + start do not race the still-
// shutting-down old master for the listening socket. Per docs/architecture
// (swap ordering), stop -> swap -> start is used instead of reload, which
// would keep the old master binary running.
func directNginxStop(ctx context.Context, env RunnerEnv) error {
	pidPath := filepath.Join(env.NginxPrefix, "logs", "nginx.pid")
	pid, pidErr := readNginxPID(pidPath)

	if err := runFixed(ctx, env, "stop"); err != nil {
		return err
	}

	if pidErr != nil {
		// No PID file (e.g. nginx was not already running): nothing to
		// wait for.
		return nil
	}
	return waitForPIDExit(ctx, pid, nginxStopPIDWaitTimeout, nginxStopPIDPollInterval)
}

// readNginxPID reads and parses a nginx-style PID file (a single integer,
// optionally followed by whitespace/newline).
func readNginxPID(path string) (int, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || pid <= 0 {
		return 0, fmt.Errorf("swapper: invalid nginx pid file %q", path)
	}
	return pid, nil
}

// waitForPIDExit polls, at pollInterval, for pid to stop existing (checked
// via a zero-signal kill(2), which reports ESRCH once the process is gone
// without actually signaling it), for up to timeout, bounded by ctx.
func waitForPIDExit(ctx context.Context, pid int, timeout, pollInterval time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		if err := syscall.Kill(pid, 0); err != nil {
			// ESRCH (or any other error, e.g. EPERM across a PID reuse
			// boundary) means the original process is no longer
			// signalable by us: treat it as exited.
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("swapper: nginx master pid %d still running after %s", pid, timeout)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(pollInterval):
		}
	}
}

// apacheStopPIDWaitTimeout and apacheStopPIDPollInterval mirror the nginx
// direct-stop poll bounds exactly, per docs/architecture.md (swap ordering):
// stop -> swap -> start, never "graceful"/"restart".
const (
	apacheStopPIDWaitTimeout  = 10 * time.Second
	apacheStopPIDPollInterval = 100 * time.Millisecond
)

// apachePIDAlive reports whether pid is still alive via a zero-signal
// kill(2). Unlike waitForPIDExit's nginx-era treatment of every error as
// "exited", EPERM here is explicitly treated as still alive: EPERM means
// the process exists but this process lacks permission to signal it, never
// that it has exited (only ESRCH, or any other lookup failure, means that).
func apachePIDAlive(pid int) bool {
	err := syscall.Kill(pid, 0)
	return err == nil || err == syscall.EPERM
}

// readApachePID reads and parses an apache-style PID file (a single
// integer, optionally followed by whitespace/newline).
func readApachePID(path string) (int, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || pid <= 0 {
		return 0, fmt.Errorf("swapper: invalid apache pid file %q", path)
	}
	return pid, nil
}

// directApacheStop runs the fixed `httpd -k stop` argv, then — best effort
// — polls for the previously-recorded master PID to exit before returning,
// so the caller's subsequent symlink swap + start do not race the still-
// shutting-down old master for the listening socket. Per docs/architecture
// (swap ordering), stop -> swap -> start is used instead of "graceful"
// (which would keep the old master binary running) or "restart" (which
// complicates rollback).
//
// If no pidfile exists, or the pid it names is no longer alive, the
// instance is treated as already stopped and `httpd -k stop` is never
// run: calling stop against an already-stopped httpd instance fails
// (httpd: no pid file exists), which would otherwise escalate a rollback's
// pre-rollback stop from a tolerated already-stopped state into a
// rollback_failed (exit 3) — this tolerance is what keeps that case at the
// normal auto-rollback exit code (2).
func directApacheStop(ctx context.Context, env RunnerEnv) error {
	pidPath := filepath.Join(env.ApacheServerRoot, "logs", "httpd.pid")
	pid, pidErr := readApachePID(pidPath)
	if pidErr != nil || !apachePIDAlive(pid) {
		return nil
	}

	if err := runFixed(ctx, env, "stop"); err != nil {
		return err
	}
	return waitForApachePIDExit(ctx, pid, apacheStopPIDWaitTimeout, apacheStopPIDPollInterval)
}

// waitForApachePIDExit polls, at pollInterval, for pid to stop existing, for
// up to timeout, bounded by ctx. EPERM is treated as still alive (never as
// exited); only ESRCH (or any other kill(2) failure) means the process is
// gone.
func waitForApachePIDExit(ctx context.Context, pid int, timeout, pollInterval time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		if !apachePIDAlive(pid) {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("swapper: apache httpd pid %d still running after %s", pid, timeout)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(pollInterval):
		}
	}
}
