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
	"strings"
	"syscall"
	"time"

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
	ServiceName  string
	CatalinaHome string
	CatalinaBase string
	JavaHome     string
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
	Target       spec.TargetKind
	SymlinkPath  string
	CatalinaBase string
	JavaHome     string
	ServiceName  string
	RunnerMode   spec.RunnerMode
}

func runnerEnvFor(p targetParams) RunnerEnv {
	env := RunnerEnv{Mode: p.RunnerMode, ServiceName: p.ServiceName, CatalinaBase: p.CatalinaBase, JavaHome: p.JavaHome}
	if p.Target == spec.TargetJDK {
		env.JavaHome = p.SymlinkPath
	} else {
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
	NewVersionDir    string
	ManifestRaw      []byte
	Healthcheck      spec.HealthcheckSpec
	FatalLogPatterns []string
	HealthTimeout    time.Duration
	LogPath          string
}

func (r ApplyRequest) targetParams() targetParams {
	return targetParams{r.Target, r.SymlinkPath, r.CatalinaBase, r.JavaHome, r.ServiceName, r.RunnerMode}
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
	Healthcheck      spec.HealthcheckSpec
	FatalLogPatterns []string
	HealthTimeout    time.Duration
	LogPath          string
}

func (r RollbackRequest) targetParams() targetParams {
	return targetParams{r.Target, r.SymlinkPath, r.CatalinaBase, r.JavaHome, r.ServiceName, r.RunnerMode}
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
		if action == "stop" {
			return "", nil, nil, nil
		}
		if action != "start" {
			return "", nil, nil, fmt.Errorf("swapper: unknown action %q", action)
		}
		return "systemctl", []string{"restart", env.ServiceName}, os.Environ(), nil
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
