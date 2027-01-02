// Command repin-agent is the zero-SSH, pull-based Tomcat/JDK runtime
// upgrader CLI: scan, verify, apply, rollback. No shell strings anywhere;
// exec.Command invocations live entirely in internal/swapper with fixed
// argv slices. This file only parses flags, performs bounded file reads,
// and wires internal/* packages together per docs/architecture.md.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/bwahn/repin/internal/adapter"
	"github.com/bwahn/repin/internal/artifact"
	"github.com/bwahn/repin/internal/inventory"
	"github.com/bwahn/repin/internal/manifest"
	"github.com/bwahn/repin/internal/masker"
	"github.com/bwahn/repin/internal/swapper"
	"github.com/bwahn/repin/pkg/spec"
)

// version is the repin-agent build version, reported by the "version"
// subcommand per docs/architecture.md / Makefile.
const version = "0.1.0"

// maxPubkeyFileBytes bounds the pubkey file read. A base64-encoded raw
// 32-byte Ed25519 public key is well under 100 bytes; this is a generous
// bound against a misconfigured/oversized file.
const maxPubkeyFileBytes = 4096

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: repin-agent <scan|verify|apply|rollback|version> [flags]")
		return 1
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	cmd, rest := args[0], args[1:]
	switch cmd {
	case "version":
		fmt.Fprintln(stdout, version)
		return 0
	case "scan":
		return runScan(rest, stdout, stderr)
	case "verify":
		return runVerify(rest, stdout, stderr)
	case "apply":
		return runApply(ctx, rest, stdout, stderr)
	case "rollback":
		return runRollback(ctx, rest, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown subcommand %q\n", cmd)
		return 1
	}
}

// stringSlice is a flag.Value accumulating repeated --allow-path flags.
type stringSlice []string

func (s *stringSlice) String() string { return strings.Join(*s, ",") }
func (s *stringSlice) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func maskErr(err error) string {
	return masker.MaskLine(err.Error())
}

// readBounded reads at most limit+1 bytes from path, returning an error if
// the file is larger than limit. Used for manifest/pubkey inputs per the
// task's "bounded file reads" requirement.
func readBounded(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("file %q exceeds max size %d bytes", path, limit)
	}
	return data, nil
}

// loadPubkey reads and decodes a repin pubkey file: standard base64 of the
// raw 32-byte Ed25519 public key (the same base64.StdEncoding used for the
// manifest's own "signature" field, per docs/manifest-schema.md).
func loadPubkey(path string) (ed25519.PublicKey, error) {
	raw, err := readBounded(path, maxPubkeyFileBytes)
	if err != nil {
		return nil, err
	}
	encoded := strings.TrimSpace(string(raw))
	pub, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("pubkey is not valid base64: %w", err)
	}
	if len(pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("pubkey must decode to %d bytes, got %d", ed25519.PublicKeySize, len(pub))
	}
	return ed25519.PublicKey(pub), nil
}

func printJSON(w io.Writer, v interface{}) {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

// ---- scan ----

func runScan(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	procRoot := fs.String("proc-root", "/proc", "root to scan for PID directories")
	stateDir := fs.String("state-dir", "/var/lib/repin", "repin state directory (read-only for scan)")
	var allowPaths stringSlice
	fs.Var(&allowPaths, "allow-path", "explicit allowlisted root (repeatable); demo/tests only")
	if err := fs.Parse(args); err != nil {
		return 1
	}

	cfg := inventory.Config{ProcRoot: *procRoot, StateDir: *stateDir}
	if len(allowPaths) > 0 {
		cfg.AllowPaths = allowPaths
	}

	result, err := inventory.NewScanner(cfg).Scan()
	if err != nil {
		fmt.Fprintln(stderr, maskErr(err))
		return 1
	}
	printJSON(stdout, result)
	return 0
}

// ---- verify ----

func runVerify(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	manifestPath := fs.String("manifest", "", "path to the manifest JSON file (required)")
	pubkeyPath := fs.String("pubkey", "", "path to the base64-encoded Ed25519 public key file (required)")
	allowLocal := fs.Bool("allow-local-artifact", false, "permit artifact.local_path in the manifest")
	var allowPaths stringSlice
	fs.Var(&allowPaths, "allow-path", "explicit allowlisted root (repeatable); demo/tests only")
	if err := fs.Parse(args); err != nil {
		return 1
	}
	if *manifestPath == "" || *pubkeyPath == "" {
		fmt.Fprintln(stderr, "verify: --manifest and --pubkey are required")
		return 1
	}

	raw, err := readBounded(*manifestPath, manifest.MaxManifestBytes)
	if err != nil {
		fmt.Fprintln(stderr, maskErr(err))
		return 1
	}
	pub, err := loadPubkey(*pubkeyPath)
	if err != nil {
		fmt.Fprintln(stderr, maskErr(err))
		return 1
	}

	opts := manifest.Options{AllowLocalArtifact: *allowLocal}
	if len(allowPaths) > 0 {
		opts.AllowPaths = allowPaths
	}

	m, err := manifest.Verify(raw, pub, opts)
	if err != nil {
		fmt.Fprintln(stderr, maskErr(err))
		return 1
	}
	printJSON(stdout, m)
	return 0
}

// ---- layout classification (MANAGED/UNMANAGED), mirroring
// docs/architecture.md "Allowed path rules & MANAGED vs UNMANAGED
// classification" against a manifest's declared paths rather than a
// /proc-discovered instance (inventory.Scan is PID-driven and has no
// manifest-driven entry point) ----

func isWithinAllowed(resolved string, allowRoots []string) bool {
	for _, root := range allowRoots {
		if resolved == root || strings.HasPrefix(resolved, root+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

// resolveAllowRoots resolves paths for allowlist containment checks. If
// paths is empty, it falls back to target's adapter-registered defaults
// (internal/adapter.DefaultAllowPaths) — tomcat/nginx/apache each get their
// own; jdk has no registered adapter and keeps the historical hardcoded
// tomcat triple, matching internal/manifest's defaultAllowPathsForTarget.
func resolveAllowRoots(paths []string, target spec.TargetKind) []string {
	if len(paths) == 0 {
		if dp, err := adapter.DefaultAllowPaths(adapter.Target(target)); err == nil {
			paths = dp
		} else {
			paths = []string{"/opt/tomcat", "/opt/java", "/var/lib/tomcat"}
		}
	}
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		if r, err := filepath.EvalSymlinks(filepath.Clean(p)); err == nil {
			out = append(out, r)
		} else {
			out = append(out, filepath.Clean(p))
		}
	}
	return out
}

var requiredBaseLayout = []string{"conf", "webapps", "logs"}

func missingBaseLayout(base string) []string {
	var missing []string
	for _, dir := range requiredBaseLayout {
		fi, err := os.Stat(filepath.Join(base, dir))
		if err != nil || !fi.IsDir() {
			missing = append(missing, dir)
		}
	}
	if fi, err := os.Stat(filepath.Join(base, "bin", "setenv.sh")); err != nil || fi.IsDir() {
		missing = append(missing, "bin/setenv.sh")
	}
	return missing
}

// classifyManaged reports UNMANAGED (with a reason) or MANAGED for the
// target described by a verified manifest, checking live filesystem state
// that verify (a pure allowlist/string check) never touches.
func classifyManaged(p spec.ManifestPayload, allowPaths []string) (spec.LayoutStatus, string) {
	allowRoots := resolveAllowRoots(allowPaths, p.Target)

	fi, err := os.Lstat(p.SymlinkPath)
	if err != nil {
		return spec.LayoutUnmanaged, fmt.Sprintf("symlink_path does not exist: %v", err)
	}
	if fi.Mode()&os.ModeSymlink == 0 {
		return spec.LayoutUnmanaged, "symlink_path is not a symlink"
	}
	resolvedSymlink, err := filepath.EvalSymlinks(p.SymlinkPath)
	if err != nil {
		return spec.LayoutUnmanaged, fmt.Sprintf("symlink_path target cannot be resolved: %v", err)
	}
	if !isWithinAllowed(resolvedSymlink, allowRoots) {
		return spec.LayoutUnmanaged, "symlink_path resolves outside the allowlist"
	}

	if p.Target != spec.TargetTomcat {
		return spec.LayoutManaged, ""
	}

	if strings.TrimRight(p.SymlinkPath, "/") == strings.TrimRight(p.CatalinaBase, "/") {
		return spec.LayoutUnmanaged, "CATALINA_HOME equals CATALINA_BASE"
	}
	baseInfo, err := os.Lstat(p.CatalinaBase)
	if err != nil {
		return spec.LayoutUnmanaged, fmt.Sprintf("catalina_base does not exist: %v", err)
	}
	if baseInfo.Mode()&os.ModeSymlink != 0 {
		return spec.LayoutUnmanaged, "catalina_base is a symlink"
	}
	resolvedBase, err := filepath.EvalSymlinks(p.CatalinaBase)
	if err != nil {
		return spec.LayoutUnmanaged, fmt.Sprintf("catalina_base cannot be resolved: %v", err)
	}
	if !isWithinAllowed(resolvedBase, allowRoots) {
		return spec.LayoutUnmanaged, "catalina_base resolves outside the allowlist"
	}
	if missing := missingBaseLayout(p.CatalinaBase); len(missing) > 0 {
		return spec.LayoutUnmanaged, "missing required CATALINA_BASE layout: " + strings.Join(missing, ", ")
	}
	return spec.LayoutManaged, ""
}

// nginxPreflightTimeout bounds how long nginxPreflight's `nginx -t` run may
// take. swapper.Dependencies.Preflight runs strictly before any state
// mutation but while apply's flock is already held, so this must stay
// short and bounded; context.WithTimeout against ctx already caps the
// effective deadline at whichever is sooner of this value or a tighter
// deadline ctx may already carry (context.WithDeadline never extends a
// parent's deadline), satisfying "cap at 15s if parent ctx has no tighter
// deadline" without extra branching.
const nginxPreflightTimeout = 15 * time.Second

// preflightCmdWaitDelay bounds how long Cmd.Wait may block after the
// preflight process itself has exited or been killed, waiting for its
// Stderr pipe to see EOF. Without it, a preflight binary that is really a
// shell script (as in tests, and on some distros' minimal images) can fork
// a grandchild (e.g. `sleep`) that inherits the write end of that pipe: if
// only the direct child is killed on ctx cancellation, the grandchild keeps
// that pipe open and Cmd.Wait hangs until the grandchild itself exits,
// regardless of ctx's deadline. Paired with runPreflightCmd's process-group
// kill below (which should make this the rare fallback, not the common
// path): see https://pkg.go.dev/os/exec#Cmd.WaitDelay.
const preflightCmdWaitDelay = 500 * time.Millisecond

// runPreflightCmd runs bin/argv, strictly bounded by ctx's deadline: the
// child is placed in its own process group (Setpgid) so that on
// cancellation, SIGKILL is sent to the whole group (-pid), not just the
// direct child, reaching any grandchild process it may have forked; this
// is what actually stops a shell-script preflight binary's own children
// from outliving ctx. preflightCmdWaitDelay is a bounded fallback in case
// that signal doesn't land (e.g. the child already exited, or a
// grandchild escaped the group) so Cmd.Wait can never hang past ctx's
// deadline plus this delay. Returns captured, trimmed stderr alongside
// cmd.Run's error.
func runPreflightCmd(ctx context.Context, bin string, argv []string) (string, error) {
	cmd := exec.CommandContext(ctx, bin, argv...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); err != nil && err != syscall.ESRCH {
			return err
		}
		return nil
	}
	cmd.WaitDelay = preflightCmdWaitDelay
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	err := cmd.Run()
	return strings.TrimRight(stderr.String(), "\n"), err
}

// nginxPreflight is wired as swapper.Dependencies.Preflight. For any
// non-nginx target it is a no-op (nil error), leaving tomcat/jdk apply
// behavior unchanged. For target=nginx it runs the fixed `nginx -t -p
// <prefix> -c <conf>` argv (never "-T", which would dump full config
// contents) against the newly-staged binary, before Stop/Swap are ever
// called, with stderr captured and masked line-by-line before being
// surfaced in the returned error.
func nginxPreflight(ctx context.Context, req swapper.ApplyRequest) error {
	if req.Target != spec.TargetNginx {
		return nil
	}
	argv, err := adapter.NginxPreflightArgs(req.NginxPrefix, req.NginxConf)
	if err != nil {
		return err
	}
	bin := filepath.Join(req.NewVersionDir, "sbin", "nginx")
	if err := adapter.ValidateNginxBinary(bin); err != nil {
		return err
	}

	pctx, cancel := context.WithTimeout(ctx, nginxPreflightTimeout)
	defer cancel()

	stderr, err := runPreflightCmd(pctx, bin, argv)
	if err != nil {
		return fmt.Errorf("nginx -t failed: %v: %s", err, masker.MaskText(stderr))
	}
	return nil
}

// apachePreflightTimeout mirrors nginxPreflightTimeout exactly (same 15s
// cap rationale, same "never extends a parent's tighter deadline" note).
const apachePreflightTimeout = 15 * time.Second

// apachePreflight is wired (alongside nginxPreflight) as
// swapper.Dependencies.Preflight. For any non-apache target it is a no-op
// (nil error), leaving tomcat/jdk/nginx apply behavior unchanged. For
// target=apache it runs the fixed `httpd -d <server_root> -f <conf> -t`
// argv (never "-S" or "-D DUMP_*", which would dump vhost/module/define
// details) against the newly-staged binary, before Stop/Swap are ever
// called, with stderr captured and masked line-by-line before being
// surfaced in the returned error. apachectl is never invoked: it is a
// shell wrapper on many distros, and this package calls the real httpd
// binary directly.
func apachePreflight(ctx context.Context, req swapper.ApplyRequest) error {
	if req.Target != spec.TargetApache {
		return nil
	}
	argv, err := adapter.ApachePreflightArgs(req.ApacheServerRoot, req.ApacheConf)
	if err != nil {
		return err
	}
	bin := filepath.Join(req.NewVersionDir, "bin", "httpd")
	if err := adapter.ValidateApacheBinary(bin); err != nil {
		return err
	}

	pctx, cancel := context.WithTimeout(ctx, apachePreflightTimeout)
	defer cancel()

	stderr, err := runPreflightCmd(pctx, bin, argv)
	if err != nil {
		return fmt.Errorf("httpd -t failed: %v: %s", err, masker.MaskText(stderr))
	}
	return nil
}

// applyPreflight runs every target's own Preflight gate in turn. Each of
// nginxPreflight/apachePreflight is a no-op for every target but its own,
// so composing them here is equivalent to dispatching on req.Target, without
// duplicating that dispatch.
func applyPreflight(ctx context.Context, req swapper.ApplyRequest) error {
	if err := nginxPreflight(ctx, req); err != nil {
		return err
	}
	return apachePreflight(ctx, req)
}

// ---- apply ----

func runApply(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("apply", flag.ContinueOnError)
	fs.SetOutput(stderr)
	manifestPath := fs.String("manifest", "", "path to the manifest JSON file (required)")
	pubkeyPath := fs.String("pubkey", "", "path to the base64-encoded Ed25519 public key file (required)")
	allowLocal := fs.Bool("allow-local-artifact", false, "permit artifact.local_path in the manifest")
	stateDir := fs.String("state-dir", artifact.DefaultStateDir, "repin state directory")
	javaHome := fs.String("java-home", "", "JAVA_HOME to run catalina.sh with (required for target=tomcat, runner_mode=catalina)")
	healthTimeout := fs.Duration("health-timeout", 60*time.Second, "healthcheck timeout if the manifest sets no healthcheck.http.timeout_seconds")
	var allowPaths stringSlice
	fs.Var(&allowPaths, "allow-path", "explicit allowlisted root (repeatable); demo/tests only")
	if err := fs.Parse(args); err != nil {
		return 1
	}
	if *manifestPath == "" || *pubkeyPath == "" {
		fmt.Fprintln(stderr, "apply: --manifest and --pubkey are required")
		return 1
	}
	effectiveAllowPaths := []string(allowPaths)
	if len(effectiveAllowPaths) == 0 {
		effectiveAllowPaths = nil // manifest applies its own prod default; artifact/swapper have none and fail closed
	}

	// TOCTOU-safe: the manifest is read into memory exactly once, and these
	// same bytes back both Verify and every later field read, per
	// docs/architecture.md "TOCTOU note".
	raw, err := readBounded(*manifestPath, manifest.MaxManifestBytes)
	if err != nil {
		fmt.Fprintln(stderr, maskErr(err))
		return 1
	}
	pub, err := loadPubkey(*pubkeyPath)
	if err != nil {
		fmt.Fprintln(stderr, maskErr(err))
		return 1
	}

	mOpts := manifest.Options{AllowLocalArtifact: *allowLocal}
	if effectiveAllowPaths != nil {
		mOpts.AllowPaths = effectiveAllowPaths
	}
	m, err := manifest.Verify(raw, pub, mOpts)
	if err != nil {
		fmt.Fprintln(stderr, maskErr(err))
		return 1
	}

	if status, reason := classifyManaged(m.ManifestPayload, mOpts.AllowPaths); status != spec.LayoutManaged {
		fmt.Fprintln(stderr, maskErr(fmt.Errorf("refusing UNMANAGED target: %s", reason)))
		return 1
	}

	if m.Target == spec.TargetTomcat && m.RunnerMode == spec.RunnerModeCatalina && *javaHome == "" {
		fmt.Fprintln(stderr, "apply: --java-home is required for target=tomcat with runner_mode=catalina")
		return 1
	}

	targetRoot := filepath.Dir(strings.TrimRight(m.SymlinkPath, "/"))
	aOpts := artifact.Options{StateDir: *stateDir, AllowLocalArtifact: *allowLocal}
	if effectiveAllowPaths != nil {
		aOpts.AllowPaths = effectiveAllowPaths
	}
	stageReq := artifact.Request{
		TaskID:     m.TaskID,
		Version:    m.Artifact.Version,
		URL:        m.Artifact.URL,
		LocalPath:  m.Artifact.LocalPath,
		SHA256:     m.Artifact.SHA256,
		TargetRoot: targetRoot,
	}
	stageResult, err := artifact.Stage(stageReq, aOpts)
	if err != nil {
		fmt.Fprintln(stderr, maskErr(err))
		return 1
	}

	logPath := ""
	if m.Healthcheck.LogPattern != nil {
		logPath = m.Healthcheck.LogPattern.Path
	}
	timeout := *healthTimeout
	if m.Healthcheck.HTTP != nil && m.Healthcheck.HTTP.TimeoutSeconds > 0 {
		timeout = time.Duration(m.Healthcheck.HTTP.TimeoutSeconds) * time.Second
	}

	applyReq := swapper.ApplyRequest{
		TaskID:           m.TaskID,
		Target:           m.Target,
		SymlinkPath:      m.SymlinkPath,
		CatalinaBase:     m.CatalinaBase,
		JavaHome:         *javaHome,
		ServiceName:      m.ServiceName,
		RunnerMode:       m.RunnerMode,
		NginxPrefix:      m.NginxPrefix,
		NginxConf:        m.NginxConf,
		ApacheServerRoot: m.ApacheServerRoot,
		ApacheConf:       m.ApacheConf,
		SystemdUnit:      m.SystemdUnit,
		NewVersionDir:    stageResult.VersionDir,
		ManifestRaw:      raw,
		Healthcheck:      m.Healthcheck,
		FatalLogPatterns: m.FatalLogPatterns,
		HealthTimeout:    timeout,
		LogPath:          logPath,
	}
	deps := swapper.Dependencies{StateDir: *stateDir, Preflight: applyPreflight}
	if effectiveAllowPaths != nil {
		deps.AllowPaths = effectiveAllowPaths
	}

	result := swapper.Apply(ctx, applyReq, deps)
	printJSON(stdout, result)
	return result.ExitCode
}

// ---- rollback ----

func runRollback(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("rollback", flag.ContinueOnError)
	fs.SetOutput(stderr)
	stateDir := fs.String("state-dir", artifact.DefaultStateDir, "repin state directory")
	snapshotID := fs.String("snapshot-id", "", "snapshot id to roll back to (default: active snapshot in state.json)")
	javaHome := fs.String("java-home", "", "JAVA_HOME to run catalina.sh with (required for target=tomcat, runner_mode=catalina)")
	healthTimeout := fs.Duration("health-timeout", 60*time.Second, "healthcheck timeout if the manifest sets no healthcheck.http.timeout_seconds")
	var allowPaths stringSlice
	fs.Var(&allowPaths, "allow-path", "explicit allowlisted root (repeatable); demo/tests only")
	if err := fs.Parse(args); err != nil {
		return 1
	}

	resolvedSnapshotID := *snapshotID
	if resolvedSnapshotID == "" {
		st, err := readStateFile(filepath.Join(*stateDir, "state.json"))
		if err != nil {
			fmt.Fprintln(stderr, maskErr(err))
			return 1
		}
		resolvedSnapshotID = st.ActiveSnapshotID
	}
	if resolvedSnapshotID == "" {
		fmt.Fprintln(stderr, "rollback: no snapshot id available (pass --snapshot-id or set state.json active_snapshot_id)")
		return 1
	}

	manifestSnapshotPath := filepath.Join(*stateDir, "snapshots", resolvedSnapshotID, "manifest.json")
	raw, err := os.ReadFile(manifestSnapshotPath)
	if err != nil {
		fmt.Fprintln(stderr, maskErr(fmt.Errorf("unknown snapshot %q: %w", resolvedSnapshotID, err)))
		return 1
	}
	var m spec.Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		fmt.Fprintln(stderr, maskErr(fmt.Errorf("reading snapshot %q manifest: %w", resolvedSnapshotID, err)))
		return 1
	}

	if m.Target == spec.TargetTomcat && m.RunnerMode == spec.RunnerModeCatalina && *javaHome == "" {
		fmt.Fprintln(stderr, "rollback: --java-home is required for target=tomcat with runner_mode=catalina")
		return 1
	}

	logPath := ""
	if m.Healthcheck.LogPattern != nil {
		logPath = m.Healthcheck.LogPattern.Path
	}
	timeout := *healthTimeout
	if m.Healthcheck.HTTP != nil && m.Healthcheck.HTTP.TimeoutSeconds > 0 {
		timeout = time.Duration(m.Healthcheck.HTTP.TimeoutSeconds) * time.Second
	}

	req := swapper.RollbackRequest{
		TaskID:           m.TaskID,
		Target:           m.Target,
		SymlinkPath:      m.SymlinkPath,
		CatalinaBase:     m.CatalinaBase,
		JavaHome:         *javaHome,
		ServiceName:      m.ServiceName,
		RunnerMode:       m.RunnerMode,
		NginxPrefix:      m.NginxPrefix,
		NginxConf:        m.NginxConf,
		ApacheServerRoot: m.ApacheServerRoot,
		ApacheConf:       m.ApacheConf,
		SystemdUnit:      m.SystemdUnit,
		Healthcheck:      m.Healthcheck,
		FatalLogPatterns: m.FatalLogPatterns,
		HealthTimeout:    timeout,
		LogPath:          logPath,
	}
	deps := swapper.Dependencies{StateDir: *stateDir}
	if len(allowPaths) > 0 {
		deps.AllowPaths = allowPaths
	}

	result := swapper.Rollback(ctx, resolvedSnapshotID, req, deps)
	printJSON(stdout, result)
	return result.ExitCode
}

func readStateFile(path string) (spec.StateFile, error) {
	var st spec.StateFile
	raw, err := readBounded(path, manifest.MaxManifestBytes)
	if err != nil {
		return st, err
	}
	if err := json.Unmarshal(raw, &st); err != nil {
		return st, fmt.Errorf("parsing state.json: %w", err)
	}
	return st, nil
}
