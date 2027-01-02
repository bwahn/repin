package swapper

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/bwahn/repin/internal/health"
	"github.com/bwahn/repin/pkg/spec"
)

type fakeRunner struct {
	stopErr      error
	startErr     error
	startErrOnce bool // if set, startErr only fires on the first Start call
	stopCalls    []RunnerEnv
	startCalls   []RunnerEnv
}

func (f *fakeRunner) Stop(ctx context.Context, env RunnerEnv) error {
	f.stopCalls = append(f.stopCalls, env)
	return f.stopErr
}

func (f *fakeRunner) Start(ctx context.Context, env RunnerEnv) error {
	f.startCalls = append(f.startCalls, env)
	if f.startErrOnce && len(f.startCalls) > 1 {
		return nil
	}
	return f.startErr
}

type fakeHealth struct {
	results []health.Result
	calls   int
}

func (f *fakeHealth) Check(ctx context.Context, hc spec.HealthcheckSpec, fatalPatterns []string, offset int64, opts health.Options) health.Result {
	i := f.calls
	if i >= len(f.results) {
		i = len(f.results) - 1
	}
	f.calls++
	return f.results[i]
}

// testEnv builds an allowlisted app root with a "current" symlink pointing
// at v1, plus a sibling state dir, resolved through EvalSymlinks so macOS's
// /var -> /private/var symlink doesn't break containment checks.
type testEnv struct {
	root, appRoot, stateDir, v1, v2, symlinkPath string
}

func newTestEnv(t *testing.T) testEnv {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	appRoot := filepath.Join(root, "app")
	stateDir := filepath.Join(root, "state")
	v1 := filepath.Join(appRoot, "versions", "v1")
	v2 := filepath.Join(appRoot, "versions", "v2")
	for _, d := range []string{v1, v2, stateDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	symlinkPath := filepath.Join(appRoot, "current")
	if err := os.Symlink(v1, symlinkPath); err != nil {
		t.Fatal(err)
	}
	return testEnv{root: root, appRoot: appRoot, stateDir: stateDir, v1: v1, v2: v2, symlinkPath: symlinkPath}
}

func (e testEnv) deps(runner Runner, hc HealthChecker) Dependencies {
	return Dependencies{
		StateDir:   e.stateDir,
		AllowPaths: []string{e.appRoot},
		Runner:     runner,
		Health:     hc,
		Clock:      func() time.Time { return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC) },
	}
}

func (e testEnv) applyRequest() ApplyRequest {
	return ApplyRequest{
		TaskID:        "task-1",
		Target:        spec.TargetTomcat,
		SymlinkPath:   e.symlinkPath,
		CatalinaBase:  e.appRoot,
		ServiceName:   "tomcat",
		RunnerMode:    spec.RunnerModeSystemd,
		NewVersionDir: e.v2,
		ManifestRaw:   []byte(`{}`),
		HealthTimeout: time.Second,
		LogPath:       filepath.Join(e.appRoot, "catalina.out"),
	}
}

func readStateFile(t *testing.T, stateDir string) spec.StateFile {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(stateDir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	var st spec.StateFile
	if err := json.Unmarshal(b, &st); err != nil {
		t.Fatal(err)
	}
	return st
}

func TestApplyHappyPath(t *testing.T) {
	env := newTestEnv(t)
	runner := &fakeRunner{}
	hc := &fakeHealth{results: []health.Result{{Status: health.StatusHealthy}}}
	deps := env.deps(runner, hc)

	res := Apply(context.Background(), env.applyRequest(), deps)
	if res.ExitCode != spec.ExitSuccess {
		t.Fatalf("exit code = %d, want 0: %+v", res.ExitCode, res)
	}
	target, err := os.Readlink(env.symlinkPath)
	if err != nil || target != env.v2 {
		t.Fatalf("symlink target = %q, err=%v, want %q", target, err, env.v2)
	}
	st := readStateFile(t, env.stateDir)
	if st.InProgress != nil {
		t.Fatalf("in_progress left set: %+v", st.InProgress)
	}
	if st.LastSuccessfulTaskID != "task-1" {
		t.Fatalf("last_successful_task_id = %q", st.LastSuccessfulTaskID)
	}

	snapDir := filepath.Join(env.stateDir, "snapshots", st.ActiveSnapshotID)
	meta, err := readMetadata(filepath.Join(snapDir, "metadata.json"))
	if err != nil {
		t.Fatal(err)
	}
	if meta.PreviousTargetPath != env.v1 {
		t.Fatalf("previous_target_path = %q, want %q", meta.PreviousTargetPath, env.v1)
	}
}

func TestApplyPreflightNilKeepsExistingBehavior(t *testing.T) {
	env := newTestEnv(t)
	runner := &fakeRunner{}
	hc := &fakeHealth{results: []health.Result{{Status: health.StatusHealthy}}}
	deps := env.deps(runner, hc)
	deps.Preflight = nil

	res := Apply(context.Background(), env.applyRequest(), deps)
	if res.ExitCode != spec.ExitSuccess {
		t.Fatalf("exit code = %d, want 0: %+v", res.ExitCode, res)
	}
	if len(runner.stopCalls) != 1 || len(runner.startCalls) != 1 {
		t.Fatalf("runner calls = %+v, want one stop and one start", runner)
	}
}

func TestApplyPreflightFailureBlocksSwap(t *testing.T) {
	env := newTestEnv(t)
	runner := &fakeRunner{}
	deps := env.deps(runner, &fakeHealth{})
	var preflightCalled bool
	deps.Preflight = func(ctx context.Context, req ApplyRequest) error {
		preflightCalled = true
		return errors.New("preflight boom password=FAKE_SECRET_DO_NOT_USE")
	}

	res := Apply(context.Background(), env.applyRequest(), deps)
	if !preflightCalled {
		t.Fatal("Preflight was not invoked")
	}
	if res.ExitCode != spec.ExitValidationOrRefused {
		t.Fatalf("exit code = %d, want 1 (pre-stop refusal): %+v", res.ExitCode, res)
	}
	if res.Phase != "preflight" {
		t.Fatalf("phase = %q, want %q", res.Phase, "preflight")
	}
	if strings.Contains(res.Message, "FAKE_SECRET_DO_NOT_USE") {
		t.Fatalf("preflight error not masked: %q", res.Message)
	}
	if len(runner.stopCalls) != 0 || len(runner.startCalls) != 0 {
		t.Fatalf("runner invoked despite failing preflight: %+v", runner)
	}
	target, err := os.Readlink(env.symlinkPath)
	if err != nil || target != env.v1 {
		t.Fatalf("symlink changed despite failing preflight: target=%q err=%v", target, err)
	}
	if _, err := os.Stat(filepath.Join(env.stateDir, "state.json")); !os.IsNotExist(err) {
		t.Fatalf("state.json written after failing preflight (stat err=%v), want no in_progress marker ever recorded", err)
	}
}

func TestApplyPreflightSuccessProceedsToSwap(t *testing.T) {
	env := newTestEnv(t)
	runner := &fakeRunner{}
	hc := &fakeHealth{results: []health.Result{{Status: health.StatusHealthy}}}
	deps := env.deps(runner, hc)
	var preflightCalled bool
	deps.Preflight = func(ctx context.Context, req ApplyRequest) error {
		preflightCalled = true
		return nil
	}

	res := Apply(context.Background(), env.applyRequest(), deps)
	if !preflightCalled {
		t.Fatal("Preflight was not invoked")
	}
	if res.ExitCode != spec.ExitSuccess {
		t.Fatalf("exit code = %d, want 0: %+v", res.ExitCode, res)
	}
	if len(runner.stopCalls) != 1 || len(runner.startCalls) != 1 || hc.calls != 1 {
		t.Fatalf("runner/health calls = stop:%d start:%d health:%d, want 1/1/1", len(runner.stopCalls), len(runner.startCalls), hc.calls)
	}
}

func TestApplyLockContention(t *testing.T) {
	env := newTestEnv(t)
	lockPath := filepath.Join(env.stateDir, "lock")
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}

	runner := &fakeRunner{}
	deps := env.deps(runner, &fakeHealth{})
	res := Apply(context.Background(), env.applyRequest(), deps)
	if res.ExitCode != spec.ExitValidationOrRefused {
		t.Fatalf("exit code = %d, want 1: %+v", res.ExitCode, res)
	}
	if len(runner.stopCalls) != 0 || len(runner.startCalls) != 0 {
		t.Fatalf("runner called under lock contention: %+v", runner)
	}
}

func TestApplyStaleInProgress(t *testing.T) {
	env := newTestEnv(t)
	st := spec.StateFile{InProgress: &spec.InProgressMarker{TaskID: "old-task", Phase: phaseSwap}}
	if err := atomicWriteJSON(filepath.Join(env.stateDir, "state.json"), st); err != nil {
		t.Fatal(err)
	}

	runner := &fakeRunner{}
	deps := env.deps(runner, &fakeHealth{})
	res := Apply(context.Background(), env.applyRequest(), deps)
	if res.ExitCode != spec.ExitValidationOrRefused {
		t.Fatalf("exit code = %d, want 1: %+v", res.ExitCode, res)
	}
	if len(runner.stopCalls) != 0 {
		t.Fatalf("runner.Stop called despite stale in_progress: %+v", runner.stopCalls)
	}
}

func TestApplyNonSymlinkOutsideAllowlist(t *testing.T) {
	env := newTestEnv(t)

	t.Run("not a symlink", func(t *testing.T) {
		req := env.applyRequest()
		plainDir := filepath.Join(env.appRoot, "current-plain")
		if err := os.MkdirAll(plainDir, 0o755); err != nil {
			t.Fatal(err)
		}
		req.SymlinkPath = plainDir
		runner := &fakeRunner{}
		res := Apply(context.Background(), req, env.deps(runner, &fakeHealth{}))
		if res.ExitCode != spec.ExitValidationOrRefused {
			t.Fatalf("exit code = %d, want 1: %+v", res.ExitCode, res)
		}
		if len(runner.stopCalls) != 0 {
			t.Fatal("runner called for non-symlink target")
		}
	})

	t.Run("outside allowlist", func(t *testing.T) {
		outside := t.TempDir()
		req := env.applyRequest()
		req.NewVersionDir = outside
		runner := &fakeRunner{}
		res := Apply(context.Background(), req, env.deps(runner, &fakeHealth{}))
		if res.ExitCode != spec.ExitValidationOrRefused {
			t.Fatalf("exit code = %d, want 1: %+v", res.ExitCode, res)
		}
		if len(runner.stopCalls) != 0 {
			t.Fatal("runner called for out-of-allowlist target")
		}
	})
}

func TestApplyStopFailure(t *testing.T) {
	env := newTestEnv(t)
	runner := &fakeRunner{stopErr: errors.New("stop boom")}
	deps := env.deps(runner, &fakeHealth{})

	res := Apply(context.Background(), env.applyRequest(), deps)
	if res.ExitCode != spec.ExitCriticalFailure {
		t.Fatalf("exit code = %d, want 3: %+v", res.ExitCode, res)
	}
	target, err := os.Readlink(env.symlinkPath)
	if err != nil || target != env.v1 {
		t.Fatalf("symlink changed on stop failure: target=%q err=%v", target, err)
	}
	st := readStateFile(t, env.stateDir)
	if st.InProgress == nil || st.InProgress.Phase != phaseStopFailed {
		t.Fatalf("in_progress = %+v, want phase %q", st.InProgress, phaseStopFailed)
	}
	if len(runner.startCalls) != 0 {
		t.Fatal("start called after stop failure")
	}
}

func TestApplyStartFailureAutoRollback(t *testing.T) {
	env := newTestEnv(t)
	runner := &fakeRunner{startErr: errors.New("start boom"), startErrOnce: true}
	hc := &fakeHealth{results: []health.Result{{Status: health.StatusHealthy}}}
	deps := env.deps(runner, hc)

	if err := atomicWriteJSON(filepath.Join(env.stateDir, "state.json"), spec.StateFile{LastSuccessfulTaskID: "task-0", ActiveSnapshotID: "prev-snap"}); err != nil {
		t.Fatal(err)
	}

	res := Apply(context.Background(), env.applyRequest(), deps)
	if res.ExitCode != spec.ExitRolledBack {
		t.Fatalf("exit code = %d, want 2: %+v", res.ExitCode, res)
	}
	target, err := os.Readlink(env.symlinkPath)
	if err != nil || target != env.v1 {
		t.Fatalf("symlink not restored: target=%q err=%v", target, err)
	}
	st := readStateFile(t, env.stateDir)
	if st.InProgress != nil {
		t.Fatalf("in_progress left set: %+v", st.InProgress)
	}
	if st.LastSuccessfulTaskID != "task-0" || st.ActiveSnapshotID != "prev-snap" {
		t.Fatalf("state mutated on failed apply: %+v", st)
	}
	if len(runner.startCalls) != 2 {
		t.Fatalf("start calls = %d, want 2 (failed forward start + rollback restart)", len(runner.startCalls))
	}
}

func TestApplyHealthFailureAutoRollback(t *testing.T) {
	env := newTestEnv(t)
	runner := &fakeRunner{}
	hc := &fakeHealth{results: []health.Result{
		{Status: health.StatusFatal, MatchedPattern: "UnsupportedClassVersionError"},
		{Status: health.StatusHealthy},
	}}
	deps := env.deps(runner, hc)
	if err := atomicWriteJSON(filepath.Join(env.stateDir, "state.json"), spec.StateFile{LastSuccessfulTaskID: "task-0", ActiveSnapshotID: "prev-snap"}); err != nil {
		t.Fatal(err)
	}

	res := Apply(context.Background(), env.applyRequest(), deps)
	if res.ExitCode != spec.ExitRolledBack {
		t.Fatalf("exit code = %d, want 2: %+v", res.ExitCode, res)
	}
	target, err := os.Readlink(env.symlinkPath)
	if err != nil || target != env.v1 {
		t.Fatalf("symlink not restored: target=%q err=%v", target, err)
	}
	st := readStateFile(t, env.stateDir)
	if st.InProgress != nil {
		t.Fatalf("in_progress left set: %+v", st.InProgress)
	}
	if st.LastSuccessfulTaskID != "task-0" || st.ActiveSnapshotID != "prev-snap" {
		t.Fatalf("last_successful/active snapshot not preserved: %+v", st)
	}
	if len(runner.startCalls) != 2 {
		t.Fatalf("start calls = %d, want 2 (forward + rollback)", len(runner.startCalls))
	}
}

// TestNginxAutoRollbackStopsBeforeSwapBack guards against the exact race
// found against the real Docker nginx demo lab: unlike a crashed JVM
// (tomcat/jdk), a new nginx master can still be alive and bound to the
// listening socket even though its HTTP healthcheck failed (e.g. a 404 on
// /health). If runRollback swaps the symlink back and restarts without
// first stopping that still-running master, the restart races it for the
// same port. This only applies to target == nginx; tomcat/jdk are
// unaffected (matching "Tomcat zero regression").
func TestNginxAutoRollbackStopsBeforeSwapBack(t *testing.T) {
	env := newTestEnv(t)
	runner := &fakeRunner{}
	hc := &fakeHealth{results: []health.Result{{Status: health.StatusTimeout}, {Status: health.StatusHealthy}}}
	deps := env.deps(runner, hc)

	req := env.applyRequest()
	req.Target = spec.TargetNginx
	req.CatalinaBase = ""
	req.NginxPrefix = env.appRoot
	req.NginxConf = filepath.Join(env.appRoot, "nginx.conf")

	res := Apply(context.Background(), req, deps)
	if res.ExitCode != spec.ExitRolledBack {
		t.Fatalf("exit code = %d, want %d: %+v", res.ExitCode, spec.ExitRolledBack, res)
	}
	// stopCalls: [0] pre-swap stop (normal apply flow), [1] pre-rollback
	// stop (the fix under test, before swapping the symlink back).
	if len(runner.stopCalls) != 2 {
		t.Fatalf("stop calls = %d, want 2 (pre-swap + pre-rollback-swap-back): %+v", len(runner.stopCalls), runner.stopCalls)
	}
	if len(runner.startCalls) != 2 {
		t.Fatalf("start calls = %d, want 2 (post-swap + post-rollback-swap-back): %+v", len(runner.startCalls), runner.startCalls)
	}
	target, err := os.Readlink(env.symlinkPath)
	if err != nil || target != env.v1 {
		t.Fatalf("symlink target = %q, err=%v, want rolled back to %q", target, err, env.v1)
	}
}

// TestApacheAutoRollbackStopsBeforeSwapBack mirrors
// TestNginxAutoRollbackStopsBeforeSwapBack: a new httpd master may still be
// alive and bound to the listening socket even though its HTTP healthcheck
// failed, so runRollback must stop it before swapping the symlink back.
func TestApacheAutoRollbackStopsBeforeSwapBack(t *testing.T) {
	env := newTestEnv(t)
	runner := &fakeRunner{}
	hc := &fakeHealth{results: []health.Result{{Status: health.StatusTimeout}, {Status: health.StatusHealthy}}}
	deps := env.deps(runner, hc)

	req := env.applyRequest()
	req.Target = spec.TargetApache
	req.CatalinaBase = ""
	req.ApacheServerRoot = env.appRoot
	req.ApacheConf = filepath.Join(env.appRoot, "httpd.conf")

	res := Apply(context.Background(), req, deps)
	if res.ExitCode != spec.ExitRolledBack {
		t.Fatalf("exit code = %d, want %d: %+v", res.ExitCode, spec.ExitRolledBack, res)
	}
	if len(runner.stopCalls) != 2 {
		t.Fatalf("stop calls = %d, want 2 (pre-swap + pre-rollback-swap-back): %+v", len(runner.stopCalls), runner.stopCalls)
	}
	if len(runner.startCalls) != 2 {
		t.Fatalf("start calls = %d, want 2 (post-swap + post-rollback-swap-back): %+v", len(runner.startCalls), runner.startCalls)
	}
	target, err := os.Readlink(env.symlinkPath)
	if err != nil || target != env.v1 {
		t.Fatalf("symlink target = %q, err=%v, want rolled back to %q", target, err, env.v1)
	}
}

func TestApplyRollbackHealthFailure(t *testing.T) {
	env := newTestEnv(t)
	runner := &fakeRunner{}
	hc := &fakeHealth{results: []health.Result{
		{Status: health.StatusFatal},
		{Status: health.StatusFatal},
	}}
	deps := env.deps(runner, hc)

	res := Apply(context.Background(), env.applyRequest(), deps)
	if res.ExitCode != spec.ExitCriticalFailure {
		t.Fatalf("exit code = %d, want 3: %+v", res.ExitCode, res)
	}
	st := readStateFile(t, env.stateDir)
	if st.InProgress == nil || st.InProgress.Phase != phaseRollbackFailed {
		t.Fatalf("in_progress = %+v, want phase %q", st.InProgress, phaseRollbackFailed)
	}
}

func rollbackRequest(env testEnv) RollbackRequest {
	return RollbackRequest{
		TaskID:        "task-1",
		Target:        spec.TargetTomcat,
		SymlinkPath:   env.symlinkPath,
		CatalinaBase:  env.appRoot,
		ServiceName:   "tomcat",
		RunnerMode:    spec.RunnerModeSystemd,
		HealthTimeout: time.Second,
		LogPath:       filepath.Join(env.appRoot, "catalina.out"),
	}
}

func writeSnapshot(t *testing.T, env testEnv, snapshotID string, meta spec.SnapshotMetadata) {
	t.Helper()
	dir := filepath.Join(env.stateDir, "snapshots", snapshotID)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := atomicWriteJSON(filepath.Join(dir, "metadata.json"), meta); err != nil {
		t.Fatal(err)
	}
}

func TestRollbackNormal(t *testing.T) {
	env := newTestEnv(t)
	if err := atomicSymlinkSwap(env.symlinkPath, env.v2); err != nil {
		t.Fatal(err)
	}
	writeSnapshot(t, env, "snap-1", spec.SnapshotMetadata{TaskID: "task-1", PreviousTargetPath: env.v1, ManifestSnapshotPath: "manifest.json"})

	runner := &fakeRunner{}
	hc := &fakeHealth{results: []health.Result{{Status: health.StatusHealthy}}}
	deps := env.deps(runner, hc)

	res := Rollback(context.Background(), "snap-1", rollbackRequest(env), deps)
	if res.ExitCode != spec.ExitSuccess {
		t.Fatalf("exit code = %d, want 0: %+v", res.ExitCode, res)
	}
	target, err := os.Readlink(env.symlinkPath)
	if err != nil || target != env.v1 {
		t.Fatalf("symlink = %q, err=%v, want %q", target, err, env.v1)
	}
	st := readStateFile(t, env.stateDir)
	if st.InProgress != nil {
		t.Fatalf("in_progress left set: %+v", st.InProgress)
	}
	if len(runner.startCalls) != 1 {
		t.Fatalf("start calls = %d, want 1", len(runner.startCalls))
	}
}

func TestRollbackIdempotent(t *testing.T) {
	env := newTestEnv(t)
	// Symlink already at v1 == previous_target: swap is a no-op.
	writeSnapshot(t, env, "snap-1", spec.SnapshotMetadata{TaskID: "task-1", PreviousTargetPath: env.v1, ManifestSnapshotPath: "manifest.json"})

	runner := &fakeRunner{}
	hc := &fakeHealth{results: []health.Result{{Status: health.StatusHealthy}}}
	deps := env.deps(runner, hc)

	res := Rollback(context.Background(), "snap-1", rollbackRequest(env), deps)
	if res.ExitCode != spec.ExitSuccess {
		t.Fatalf("exit code = %d, want 0: %+v", res.ExitCode, res)
	}
	target, err := os.Readlink(env.symlinkPath)
	if err != nil || target != env.v1 {
		t.Fatalf("symlink changed on idempotent rollback: target=%q err=%v", target, err)
	}
	if len(runner.startCalls) != 1 {
		t.Fatalf("start calls = %d, want 1 (ensure started)", len(runner.startCalls))
	}
	st := readStateFile(t, env.stateDir)
	if st.InProgress != nil {
		t.Fatalf("in_progress left set: %+v", st.InProgress)
	}
}

// catalinaRollbackRequest mirrors the real Tomcat demo lab (runner_mode
// "catalina", not "systemd"): unlike systemd mode, where BuildArgv's stop
// action is a deliberate no-op (systemctl restart handles both halves),
// catalina mode's Stop is a real `catalina.sh stop` invocation, so it is the
// only RunnerMode where skipping Stop on the idempotent rollback path could
// actually race a still-running process for the port.
func catalinaRollbackRequest(env testEnv) RollbackRequest {
	return RollbackRequest{
		TaskID:        "task-1",
		Target:        spec.TargetTomcat,
		SymlinkPath:   env.symlinkPath,
		CatalinaBase:  env.appRoot,
		JavaHome:      env.appRoot,
		ServiceName:   "tomcat",
		RunnerMode:    spec.RunnerModeCatalina,
		HealthTimeout: time.Second,
		LogPath:       filepath.Join(env.appRoot, "catalina.out"),
	}
}

// TestRollbackIdempotentStopsRunningProcessBeforeStart reproduces the
// v0.2.1 Tomcat demo bug: symlink already at previous_target (idempotent,
// as left by a prior auto-rollback) and the runtime still running. Before
// the fix, runRollback skipped Stop entirely on this path and called Start
// directly, racing the still-running process for the port. The fix must
// call Stop before Start even though the symlink swap itself is a no-op.
func TestRollbackIdempotentStopsRunningProcessBeforeStart(t *testing.T) {
	env := newTestEnv(t)
	// Symlink already at v1 == previous_target: swap is a no-op, but the
	// runtime (per this scenario) is still running.
	writeSnapshot(t, env, "snap-1", spec.SnapshotMetadata{TaskID: "task-1", PreviousTargetPath: env.v1, ManifestSnapshotPath: "manifest.json"})

	runner := &fakeRunner{}
	hc := &fakeHealth{results: []health.Result{{Status: health.StatusHealthy}}}
	deps := env.deps(runner, hc)

	res := Rollback(context.Background(), "snap-1", catalinaRollbackRequest(env), deps)
	if res.ExitCode != spec.ExitSuccess {
		t.Fatalf("exit code = %d, want 0: %+v", res.ExitCode, res)
	}
	if len(runner.stopCalls) != 1 {
		t.Fatalf("stop calls = %d, want 1 (idempotent path must still stop before start)", len(runner.stopCalls))
	}
	if len(runner.startCalls) != 1 {
		t.Fatalf("start calls = %d, want 1", len(runner.startCalls))
	}
	target, err := os.Readlink(env.symlinkPath)
	if err != nil || target != env.v1 {
		t.Fatalf("symlink changed on idempotent rollback: target=%q err=%v", target, err)
	}
	st := readStateFile(t, env.stateDir)
	if st.InProgress != nil {
		t.Fatalf("in_progress left set: %+v", st.InProgress)
	}
}

// TestRollbackIdempotentAlreadyStoppedCompletesCleanly covers the
// complementary idempotent case: the runtime is already stopped (Stop
// against an already-stopped instance still succeeds, matching
// directNginxStop/directApacheStop's own tolerance for that state). The
// fix must not treat "nothing to stop" as a failure.
func TestRollbackIdempotentAlreadyStoppedCompletesCleanly(t *testing.T) {
	env := newTestEnv(t)
	writeSnapshot(t, env, "snap-1", spec.SnapshotMetadata{TaskID: "task-1", PreviousTargetPath: env.v1, ManifestSnapshotPath: "manifest.json"})

	runner := &fakeRunner{} // stopErr nil: already-stopped instance, tolerated.
	hc := &fakeHealth{results: []health.Result{{Status: health.StatusHealthy}}}
	deps := env.deps(runner, hc)

	res := Rollback(context.Background(), "snap-1", catalinaRollbackRequest(env), deps)
	if res.ExitCode != spec.ExitSuccess {
		t.Fatalf("exit code = %d, want 0: %+v", res.ExitCode, res)
	}
	if len(runner.stopCalls) != 1 || len(runner.startCalls) != 1 {
		t.Fatalf("stop/start calls = %d/%d, want 1/1", len(runner.stopCalls), len(runner.startCalls))
	}
	st := readStateFile(t, env.stateDir)
	if st.InProgress != nil {
		t.Fatalf("in_progress left set: %+v", st.InProgress)
	}
}

// TestRollbackIdempotentStopFailurePreservesInProgress covers (c): when the
// pre-rollback Stop genuinely fails (a live process refuses to stop), the
// in_progress marker must be preserved as rolling_back/rollback_failed and
// Start must never be called, per existing auto-rollback fail() semantics.
func TestRollbackIdempotentStopFailurePreservesInProgress(t *testing.T) {
	env := newTestEnv(t)
	writeSnapshot(t, env, "snap-1", spec.SnapshotMetadata{TaskID: "task-1", PreviousTargetPath: env.v1, ManifestSnapshotPath: "manifest.json"})

	runner := &fakeRunner{stopErr: errors.New("stop boom")}
	deps := env.deps(runner, &fakeHealth{})

	res := Rollback(context.Background(), "snap-1", catalinaRollbackRequest(env), deps)
	if res.ExitCode != spec.ExitCriticalFailure {
		t.Fatalf("exit code = %d, want 3: %+v", res.ExitCode, res)
	}
	if len(runner.startCalls) != 0 {
		t.Fatal("start called despite stop failure")
	}
	target, err := os.Readlink(env.symlinkPath)
	if err != nil || target != env.v1 {
		t.Fatalf("symlink should remain unchanged on stop failure: target=%q err=%v", target, err)
	}
	st := readStateFile(t, env.stateDir)
	if st.InProgress == nil || st.InProgress.Phase != phaseRollbackFailed {
		t.Fatalf("in_progress = %+v, want phase %q (preserved, not cleared)", st.InProgress, phaseRollbackFailed)
	}
}

// TestRollbackNormalCatalinaStopSwapStartUnchanged guards the standard
// (non-idempotent) catalina-mode rollback path: stop -> swap -> start ->
// health, unchanged by the idempotent-path fix above.
func TestRollbackNormalCatalinaStopSwapStartUnchanged(t *testing.T) {
	env := newTestEnv(t)
	if err := atomicSymlinkSwap(env.symlinkPath, env.v2); err != nil {
		t.Fatal(err)
	}
	writeSnapshot(t, env, "snap-1", spec.SnapshotMetadata{TaskID: "task-1", PreviousTargetPath: env.v1, ManifestSnapshotPath: "manifest.json"})

	runner := &fakeRunner{}
	hc := &fakeHealth{results: []health.Result{{Status: health.StatusHealthy}}}
	deps := env.deps(runner, hc)

	res := Rollback(context.Background(), "snap-1", catalinaRollbackRequest(env), deps)
	if res.ExitCode != spec.ExitSuccess {
		t.Fatalf("exit code = %d, want 0: %+v", res.ExitCode, res)
	}
	if len(runner.stopCalls) != 1 || len(runner.startCalls) != 1 {
		t.Fatalf("stop/start calls = %d/%d, want 1/1", len(runner.stopCalls), len(runner.startCalls))
	}
	target, err := os.Readlink(env.symlinkPath)
	if err != nil || target != env.v1 {
		t.Fatalf("symlink = %q, err=%v, want %q", target, err, env.v1)
	}
}

func TestBuildArgvCatalinaAndSystemd(t *testing.T) {
	catalinaEnv := RunnerEnv{Mode: spec.RunnerModeCatalina, ServiceName: "tomcat", CatalinaHome: "/opt/tomcat/current", CatalinaBase: "/opt/tomcat/base", JavaHome: "/opt/java/current"}
	bin, argv, environ, err := BuildArgv(catalinaEnv, "start")
	if err != nil {
		t.Fatal(err)
	}
	if bin != filepath.Join(catalinaEnv.CatalinaHome, "bin", "catalina.sh") {
		t.Fatalf("bin = %q", bin)
	}
	if len(argv) != 1 || argv[0] != "start" {
		t.Fatalf("argv = %v", argv)
	}
	if !containsEnv(environ, "CATALINA_HOME="+catalinaEnv.CatalinaHome) || !containsEnv(environ, "JAVA_HOME="+catalinaEnv.JavaHome) {
		t.Fatalf("environ missing fixed vars: %v", environ)
	}

	bin, argv, _, err = BuildArgv(catalinaEnv, "stop")
	if err != nil || bin == "" || argv[0] != "stop" {
		t.Fatalf("catalina stop: bin=%q argv=%v err=%v", bin, argv, err)
	}

	systemdEnv := RunnerEnv{Mode: spec.RunnerModeSystemd, ServiceName: "tomcat"}
	bin, argv, _, err = BuildArgv(systemdEnv, "stop")
	if err != nil || bin != "" {
		t.Fatalf("systemd stop should be a no-op: bin=%q err=%v", bin, err)
	}
	bin, argv, _, err = BuildArgv(systemdEnv, "start")
	if err != nil || bin != "systemctl" || len(argv) != 2 || argv[0] != "restart" || argv[1] != "tomcat" {
		t.Fatalf("systemd start: bin=%q argv=%v err=%v", bin, argv, err)
	}

	for _, bad := range []string{"-rf", ""} {
		if _, _, _, err := BuildArgv(RunnerEnv{Mode: spec.RunnerModeSystemd, ServiceName: bad}, "start"); err == nil {
			t.Fatalf("service name %q should be rejected", bad)
		}
	}
}

func TestBuildArgvNginxDirect(t *testing.T) {
	env := RunnerEnv{Mode: spec.RunnerModeDirect, Target: spec.TargetNginx, ServiceName: "nginx", NginxHome: "/opt/nginx/current", NginxPrefix: "/opt/nginx/etc", NginxConf: "/opt/nginx/etc/nginx.conf"}

	bin, argv, _, err := BuildArgv(env, "stop")
	if err != nil {
		t.Fatalf("stop: %v", err)
	}
	if bin != filepath.Join(env.NginxHome, "sbin", "nginx") {
		t.Fatalf("bin = %q", bin)
	}
	wantStop := []string{"-p", env.NginxPrefix, "-c", env.NginxConf, "-s", "stop"}
	if !equalArgv(argv, wantStop) {
		t.Fatalf("stop argv = %v, want %v", argv, wantStop)
	}

	bin, argv, _, err = BuildArgv(env, "start")
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	if bin != filepath.Join(env.NginxHome, "sbin", "nginx") {
		t.Fatalf("bin = %q", bin)
	}
	wantStart := []string{"-p", env.NginxPrefix, "-c", env.NginxConf}
	if !equalArgv(argv, wantStart) {
		t.Fatalf("start argv = %v, want %v", argv, wantStart)
	}

	// direct mode is nginx-only.
	tomcatEnv := RunnerEnv{Mode: spec.RunnerModeDirect, Target: spec.TargetTomcat, ServiceName: "tomcat"}
	if _, _, _, err := BuildArgv(tomcatEnv, "start"); err == nil {
		t.Fatal("expected error: direct mode on a non-nginx target")
	}
}

func TestBuildArgvNginxSystemd(t *testing.T) {
	env := RunnerEnv{Mode: spec.RunnerModeSystemd, Target: spec.TargetNginx, ServiceName: "nginx", SystemdUnit: "repin-demo-nginx.service"}

	bin, argv, _, err := BuildArgv(env, "stop")
	if err != nil {
		t.Fatalf("stop: %v", err)
	}
	if bin != "systemctl" || !equalArgv(argv, []string{"stop", env.SystemdUnit}) {
		t.Fatalf("stop: bin=%q argv=%v", bin, argv)
	}

	bin, argv, _, err = BuildArgv(env, "start")
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	if bin != "systemctl" || !equalArgv(argv, []string{"start", env.SystemdUnit}) {
		t.Fatalf("start: bin=%q argv=%v, want no \"restart\" (binary swap happens between stop and start)", bin, argv)
	}

	// Invalid unit names (leading '-', not matching the .service pattern)
	// must be rejected before ever reaching systemctl.
	for _, bad := range []string{"-rf", "nginx", ""} {
		if _, _, _, err := BuildArgv(RunnerEnv{Mode: spec.RunnerModeSystemd, Target: spec.TargetNginx, ServiceName: "nginx", SystemdUnit: bad}, "start"); err == nil {
			t.Fatalf("systemd_unit %q should be rejected", bad)
		}
	}
}

func TestBuildArgvApacheDirect(t *testing.T) {
	env := RunnerEnv{Mode: spec.RunnerModeDirect, Target: spec.TargetApache, ServiceName: "apache", ApacheHome: "/opt/apache/current", ApacheServerRoot: "/opt/apache/etc", ApacheConf: "/opt/apache/etc/httpd.conf"}

	bin, argv, _, err := BuildArgv(env, "stop")
	if err != nil {
		t.Fatalf("stop: %v", err)
	}
	if bin != filepath.Join(env.ApacheHome, "bin", "httpd") {
		t.Fatalf("bin = %q", bin)
	}
	wantStop := []string{"-d", env.ApacheServerRoot, "-f", env.ApacheConf, "-k", "stop"}
	if !equalArgv(argv, wantStop) {
		t.Fatalf("stop argv = %v, want %v", argv, wantStop)
	}

	bin, argv, _, err = BuildArgv(env, "start")
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	if bin != filepath.Join(env.ApacheHome, "bin", "httpd") {
		t.Fatalf("bin = %q", bin)
	}
	wantStart := []string{"-d", env.ApacheServerRoot, "-f", env.ApacheConf, "-k", "start"}
	if !equalArgv(argv, wantStart) {
		t.Fatalf("start argv = %v, want %v", argv, wantStart)
	}

	// direct mode is nginx/apache-only.
	tomcatEnv := RunnerEnv{Mode: spec.RunnerModeDirect, Target: spec.TargetTomcat, ServiceName: "tomcat"}
	if _, _, _, err := BuildArgv(tomcatEnv, "start"); err == nil {
		t.Fatal("expected error: direct mode on a non-nginx/apache target")
	}
}

func TestBuildArgvApacheSystemd(t *testing.T) {
	env := RunnerEnv{Mode: spec.RunnerModeSystemd, Target: spec.TargetApache, ServiceName: "apache", SystemdUnit: "repin-demo-apache.service"}

	bin, argv, _, err := BuildArgv(env, "stop")
	if err != nil {
		t.Fatalf("stop: %v", err)
	}
	if bin != "systemctl" || !equalArgv(argv, []string{"stop", env.SystemdUnit}) {
		t.Fatalf("stop: bin=%q argv=%v", bin, argv)
	}

	bin, argv, _, err = BuildArgv(env, "start")
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	if bin != "systemctl" || !equalArgv(argv, []string{"start", env.SystemdUnit}) {
		t.Fatalf("start: bin=%q argv=%v, want no \"restart\" (binary swap happens between stop and start)", bin, argv)
	}

	for _, bad := range []string{"-rf", "httpd", ""} {
		if _, _, _, err := BuildArgv(RunnerEnv{Mode: spec.RunnerModeSystemd, Target: spec.TargetApache, ServiceName: "apache", SystemdUnit: bad}, "start"); err == nil {
			t.Fatalf("systemd_unit %q should be rejected", bad)
		}
	}
}

func equalArgv(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestWaitForPIDExitTimesOut(t *testing.T) {
	proc := exec.Command("sleep", "2")
	if err := proc.Start(); err != nil {
		t.Fatal(err)
	}
	defer proc.Process.Kill()
	defer proc.Wait()

	err := waitForPIDExit(context.Background(), proc.Process.Pid, 200*time.Millisecond, 20*time.Millisecond)
	if err == nil {
		t.Fatal("expected timeout error, got nil")
	}
}

func TestWaitForPIDExitSucceedsAfterExit(t *testing.T) {
	proc := exec.Command("true")
	if err := proc.Start(); err != nil {
		t.Fatal(err)
	}
	if err := proc.Wait(); err != nil {
		t.Fatal(err)
	}
	if err := waitForPIDExit(context.Background(), proc.Process.Pid, time.Second, 10*time.Millisecond); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestDirectNginxStopWaitsForPIDExit(t *testing.T) {
	dir := t.TempDir()
	home := filepath.Join(dir, "home")
	prefix := filepath.Join(dir, "etc")
	logsDir := filepath.Join(prefix, "logs")
	sbin := filepath.Join(home, "sbin")
	for _, d := range []string{sbin, logsDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// Fake nginx binary: a synthetic test fixture (not a production
	// shell-out) that simulates `nginx -s stop` returning 0 immediately
	// while the real master process lingers briefly, exercising exactly
	// the race waitForPIDExit guards against.
	script := "#!/bin/sh\nexit 0\n"
	if err := os.WriteFile(filepath.Join(sbin, "nginx"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	proc := exec.Command("sleep", "1")
	if err := proc.Start(); err != nil {
		t.Fatal(err)
	}
	// Reap promptly on exit in a goroutine (rather than via a deferred
	// Wait at the end of the test) so the process table entry actually
	// disappears when it exits, the same way a real (non-child) nginx
	// master's PID would stop responding to kill(pid, 0) on exit instead
	// of lingering as a zombie until some later Wait call.
	go proc.Wait()
	pid := proc.Process.Pid
	if err := os.WriteFile(filepath.Join(logsDir, "nginx.pid"), []byte(strconv.Itoa(pid)), 0o644); err != nil {
		t.Fatal(err)
	}

	env := RunnerEnv{
		Mode:        spec.RunnerModeDirect,
		Target:      spec.TargetNginx,
		ServiceName: "nginx",
		NginxHome:   home,
		NginxPrefix: prefix,
		NginxConf:   filepath.Join(prefix, "nginx.conf"),
	}

	start := time.Now()
	if err := directNginxStop(context.Background(), env); err != nil {
		t.Fatalf("directNginxStop: %v", err)
	}
	if elapsed := time.Since(start); elapsed < 500*time.Millisecond {
		t.Fatalf("directNginxStop returned before the recorded pid exited (after %s); it must poll, not just trust the `-s stop` exit code", elapsed)
	}
}

func TestDirectApacheStopWaitsForPIDExit(t *testing.T) {
	dir := t.TempDir()
	home := filepath.Join(dir, "home")
	serverRoot := filepath.Join(dir, "etc")
	logsDir := filepath.Join(serverRoot, "logs")
	bin := filepath.Join(home, "bin")
	for _, d := range []string{bin, logsDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// Fake httpd binary: a synthetic test fixture (not a production
	// shell-out) that simulates `httpd -k stop` returning 0 immediately
	// while the real master process lingers briefly, exercising exactly
	// the race waitForPIDExit guards against.
	script := "#!/bin/sh\nexit 0\n"
	if err := os.WriteFile(filepath.Join(bin, "httpd"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	proc := exec.Command("sleep", "1")
	if err := proc.Start(); err != nil {
		t.Fatal(err)
	}
	// Reap promptly on exit in a goroutine (rather than via a deferred
	// Wait at the end of the test) so the process table entry actually
	// disappears when it exits, the same way a real (non-child) httpd
	// master's PID would stop responding to kill(pid, 0) on exit instead
	// of lingering as a zombie until some later Wait call.
	go proc.Wait()
	pid := proc.Process.Pid
	if err := os.WriteFile(filepath.Join(logsDir, "httpd.pid"), []byte(strconv.Itoa(pid)), 0o644); err != nil {
		t.Fatal(err)
	}

	env := RunnerEnv{
		Mode:             spec.RunnerModeDirect,
		Target:           spec.TargetApache,
		ServiceName:      "apache",
		ApacheHome:       home,
		ApacheServerRoot: serverRoot,
		ApacheConf:       filepath.Join(serverRoot, "httpd.conf"),
	}

	start := time.Now()
	if err := directApacheStop(context.Background(), env); err != nil {
		t.Fatalf("directApacheStop: %v", err)
	}
	if elapsed := time.Since(start); elapsed < 500*time.Millisecond {
		t.Fatalf("directApacheStop returned before the recorded pid exited (after %s); it must poll, not just trust the `-k stop` exit code", elapsed)
	}
}

// TestDirectApacheStopToleratesMissingPidfile guards the PR 3 lesson this
// adapter is required to apply: during a rollback's pre-rollback stop, an
// already-crashed httpd (or one that never started, leaving no pidfile)
// must be treated as already stopped, not as a stop failure — otherwise
// auto-rollback would wrongly escalate from exit 2 to exit 3.
func TestDirectApacheStopToleratesMissingPidfile(t *testing.T) {
	dir := t.TempDir()
	home := filepath.Join(dir, "home")
	serverRoot := filepath.Join(dir, "etc")
	bin := filepath.Join(home, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	// A httpd binary that would fail if actually invoked (simulating
	// "httpd: no pid file exists!"), to prove directApacheStop never runs
	// it when there is no live pid to stop.
	script := "#!/bin/sh\necho 'httpd: no pid file exists!' >&2\nexit 1\n"
	if err := os.WriteFile(filepath.Join(bin, "httpd"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	env := RunnerEnv{
		Mode:             spec.RunnerModeDirect,
		Target:           spec.TargetApache,
		ServiceName:      "apache",
		ApacheHome:       home,
		ApacheServerRoot: serverRoot,
		ApacheConf:       filepath.Join(serverRoot, "httpd.conf"),
	}

	if err := directApacheStop(context.Background(), env); err != nil {
		t.Fatalf("directApacheStop with no pidfile must tolerate already-stopped, got: %v", err)
	}
}

func TestApachePIDAliveTreatsEPERMAsAlive(t *testing.T) {
	// PID 1 (init/launchd) exists but this test process cannot signal it:
	// kill(1, 0) returns EPERM, which pidAlive (shared by both the nginx and
	// apache direct-stop paths) must treat as alive, never as exited.
	if !pidAlive(1) {
		t.Fatal("pidAlive(1): want true (EPERM must be treated as still alive), got false")
	}
}

// TestDirectNginxStopToleratesMissingPidfile mirrors
// TestDirectApacheStopToleratesMissingPidfile: during a rollback's
// pre-rollback stop, an already-crashed nginx (or one that never started,
// leaving no pidfile) must be treated as already stopped, not as a stop
// failure — otherwise auto-rollback would wrongly escalate from exit 2 to
// exit 3.
func TestDirectNginxStopToleratesMissingPidfile(t *testing.T) {
	dir := t.TempDir()
	home := filepath.Join(dir, "home")
	prefix := filepath.Join(dir, "etc")
	sbin := filepath.Join(home, "sbin")
	if err := os.MkdirAll(sbin, 0o755); err != nil {
		t.Fatal(err)
	}
	// A nginx binary that would fail if actually invoked (simulating "nginx:
	// [error] open() ... failed"), to prove directNginxStop never runs it
	// when there is no live pid to stop.
	script := "#!/bin/sh\necho 'nginx: [error] open() \"/etc/nginx.pid\" failed' >&2\nexit 1\n"
	if err := os.WriteFile(filepath.Join(sbin, "nginx"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	env := RunnerEnv{
		Mode:        spec.RunnerModeDirect,
		Target:      spec.TargetNginx,
		ServiceName: "nginx",
		NginxHome:   home,
		NginxPrefix: prefix,
		NginxConf:   filepath.Join(prefix, "nginx.conf"),
	}

	if err := directNginxStop(context.Background(), env); err != nil {
		t.Fatalf("directNginxStop with no pidfile must tolerate already-stopped, got: %v", err)
	}
}

// TestNginxPIDAliveTreatsEPERMAsAlive mirrors
// TestApachePIDAliveTreatsEPERMAsAlive, confirming the same shared pidAlive
// helper nginx's direct-stop path relies on.
func TestNginxPIDAliveTreatsEPERMAsAlive(t *testing.T) {
	if !pidAlive(1) {
		t.Fatal("pidAlive(1): want true (EPERM must be treated as still alive), got false")
	}
}

func containsEnv(environ []string, kv string) bool {
	for _, e := range environ {
		if e == kv {
			return true
		}
	}
	return false
}

func TestNoShellInvolved(t *testing.T) {
	env := RunnerEnv{Mode: spec.RunnerModeCatalina, ServiceName: "tomcat; rm -rf /", CatalinaHome: "/opt/tomcat/current"}
	if _, _, _, err := BuildArgv(env, "start"); err == nil {
		t.Fatal("service name with shell metacharacters should be rejected by validateServiceName")
	}
	// Sanity: BuildArgv never returns a single joined command string.
	bin, argv, _, _ := BuildArgv(RunnerEnv{Mode: spec.RunnerModeSystemd, ServiceName: "tomcat"}, "start")
	if strings.Contains(bin, " ") {
		t.Fatalf("bin contains a space, suggests shell string: %q", bin)
	}
	for _, a := range argv {
		if strings.ContainsAny(a, ";|&$`") {
			t.Fatalf("argv element looks shell-escaped rather than a fixed token: %q", a)
		}
	}
}
