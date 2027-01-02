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
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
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
	"github.com/bwahn/repin/internal/platform"
	"github.com/bwahn/repin/internal/swapper"
	"github.com/bwahn/repin/pkg/spec"
)

// version is the repin-agent build version, reported by the "version"
// subcommand per docs/architecture.md / Makefile.
const version = "0.1.0"

// agentVersion is the CLIResult.AgentVersion reported in --json output,
// overridden at build time via -ldflags "-X main.agentVersion=...".
var agentVersion = "dev"

// maskedErrorMessage bounds and masks a free-text error message for the
// CLIError.Message field, per the v0.3.0 PR1 task's "512 bytes for
// reason/error messages" truncation bound.
const maskedErrorMessageMaxBytes = 512

// maskedReasonMaxBytes bounds healthcheck/auto-rollback reason text the
// same way.
const maskedReasonMaxBytes = 512

// maskedStderrMaxBytes bounds preflight stderr_redacted text.
const maskedStderrMaxBytes = 4096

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

// cliStatus maps an exit code (and, for the exit-0 case, the underlying
// spec.ExecutionResult.Status, where one exists) to a CLIResult.Status
// value.
func cliStatus(exitCode int, underlyingStatus string) string {
	switch exitCode {
	case spec.ExitSuccess:
		if underlyingStatus == "rolled_back" {
			return spec.CLIStatusRolledBack
		}
		return spec.CLIStatusOK
	case spec.ExitValidationOrRefused:
		return spec.CLIStatusRefused
	case spec.ExitRolledBack:
		return spec.CLIStatusRolledBack
	case spec.ExitCriticalFailure:
		return spec.CLIStatusCritical
	default:
		return spec.CLIStatusError
	}
}

// emitJSONError writes a --json envelope for a failed command that never
// produced a typed result (scan/verify, or an early apply/rollback
// refusal): Error is populated, Result is omitted.
func emitJSONError(stdout io.Writer, command string, started time.Time, exitCode int, stage string, err error) int {
	finished := time.Now().UTC()
	env := spec.CLIResult{
		SchemaVersion: spec.CLISchemaVersion,
		Kind:          spec.CLIKindResult,
		Command:       command,
		AgentVersion:  agentVersion,
		StartedAt:     started.UTC().Format(time.RFC3339),
		FinishedAt:    finished.Format(time.RFC3339),
		DurationMs:    finished.Sub(started).Milliseconds(),
		ExitCode:      exitCode,
		Status:        cliStatus(exitCode, ""),
		Error: &spec.CLIError{
			Code:    cliStatus(exitCode, ""),
			Stage:   stage,
			Message: masker.MaskAndTruncate(err.Error(), maskedErrorMessageMaxBytes),
		},
	}
	printJSON(stdout, env)
	return exitCode
}

// emitJSONResult writes a --json envelope carrying a typed result
// (scan/verify success, or apply/rollback regardless of outcome). errStage
// and errMsg, when errMsg is non-empty, populate Error alongside Result.
func emitJSONResult(stdout io.Writer, command string, started time.Time, exitCode int, underlyingStatus string, result interface{}, errStage, errMsg string) int {
	finished := time.Now().UTC()
	status := cliStatus(exitCode, underlyingStatus)
	env := spec.CLIResult{
		SchemaVersion: spec.CLISchemaVersion,
		Kind:          spec.CLIKindResult,
		Command:       command,
		AgentVersion:  agentVersion,
		StartedAt:     started.UTC().Format(time.RFC3339),
		FinishedAt:    finished.Format(time.RFC3339),
		DurationMs:    finished.Sub(started).Milliseconds(),
		ExitCode:      exitCode,
		Status:        status,
		Result:        result,
	}
	if errMsg != "" {
		env.Error = &spec.CLIError{
			Code:    status,
			Stage:   errStage,
			Message: masker.MaskAndTruncate(errMsg, maskedErrorMessageMaxBytes),
		}
	}
	printJSON(stdout, env)
	return exitCode
}

// keyFingerprint returns the first 16 lowercase hex characters of the
// SHA-256 of the decoded raw 32-byte Ed25519 public key, per the v0.3.0 PR1
// CLI JSON schema's verify.key_fingerprint field. The raw key itself is
// never included in any --json output.
func keyFingerprint(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:])[:16]
}

// ---- scan ----

func runScan(args []string, stdout, stderr io.Writer) int {
	started := time.Now()
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	procRoot := fs.String("proc-root", "/proc", "root to scan for PID directories")
	stateDir := fs.String("state-dir", "/var/lib/repin", "repin state directory (read-only for scan)")
	jsonOut := fs.Bool("json", false, "emit a single JSON result document to stdout")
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
		if *jsonOut {
			return emitJSONError(stdout, "scan", started, 1, spec.StageInternal, err)
		}
		fmt.Fprintln(stderr, maskErr(err))
		return 1
	}
	if *jsonOut {
		instances := result.Inventory.Instances
		if instances == nil {
			instances = []spec.InstanceInfo{}
		}
		return emitJSONResult(stdout, "scan", started, 0, "", spec.CLIScanResult{Instances: instances}, "", "")
	}
	printJSON(stdout, result)
	return 0
}

// ---- verify ----

func runVerify(args []string, stdout, stderr io.Writer) int {
	started := time.Now()
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	manifestPath := fs.String("manifest", "", "path to the manifest JSON file (required)")
	pubkeyPath := fs.String("pubkey", "", "path to the base64-encoded Ed25519 public key file (required)")
	allowLocal := fs.Bool("allow-local-artifact", false, "permit artifact.local_path in the manifest")
	jsonOut := fs.Bool("json", false, "emit a single JSON result document to stdout")
	var allowPaths stringSlice
	fs.Var(&allowPaths, "allow-path", "explicit allowlisted root (repeatable); demo/tests only")
	if err := fs.Parse(args); err != nil {
		return 1
	}
	fail := func(stage string, err error) int {
		if *jsonOut {
			return emitJSONError(stdout, "verify", started, 1, stage, err)
		}
		fmt.Fprintln(stderr, maskErr(err))
		return 1
	}
	if *manifestPath == "" || *pubkeyPath == "" {
		return fail(spec.StageFlagParse, errors.New("verify: --manifest and --pubkey are required"))
	}

	raw, err := readBounded(*manifestPath, manifest.MaxManifestBytes)
	if err != nil {
		return fail(spec.StageManifestRead, err)
	}
	pub, err := loadPubkey(*pubkeyPath)
	if err != nil {
		return fail(spec.StageManifestRead, err)
	}

	opts := manifest.Options{AllowLocalArtifact: *allowLocal}
	if len(allowPaths) > 0 {
		opts.AllowPaths = allowPaths
	}

	m, err := manifest.Verify(raw, pub, opts)
	if err != nil {
		return fail(spec.StageVerify, err)
	}

	hostProfile := platform.Detect()
	if err := platform.CheckCompatibility(m.Platform, hostProfile); err != nil {
		return fail(spec.StageVerify, err)
	}

	if !*jsonOut {
		printJSON(stdout, m)
		return 0
	}

	sourceType := "https"
	if m.Artifact.LocalPath != "" {
		sourceType = "local"
	}
	compatible := m.Platform != nil
	result := spec.CLIVerifyResult{
		ManifestID:         m.TaskID,
		Target:             string(m.Target),
		RunnerMode:         string(m.RunnerMode),
		Version:            m.Artifact.Version,
		ExpiresAt:          m.ExpiresAt,
		SignatureValid:     true,
		SHA256Verified:     true,
		KeyFingerprint:     keyFingerprint(pub),
		ArtifactSourceType: sourceType,
		ArtifactOrigin:     m.ArtifactOrigin,
		PlatformRequired:   m.Platform,
	}
	if m.Platform != nil {
		result.PlatformCompatible = &compatible
	}
	return emitJSONResult(stdout, "verify", started, 0, "", result, "", "")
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

// preflightOutcome is the structured detail of a single nginx/apache
// preflight run, used to populate spec.CLIPreflightResult for --json output.
// Duration/ExitCode/Stderr are meaningful only when Executed is true.
type preflightOutcome struct {
	Executed bool
	OK       bool
	ExitCode int
	Duration time.Duration
	Stderr   string
}

// exitCodeFromErr extracts a process exit code from a preflight run's
// error, matching exec.Command's own convention (0 on success; -1 when no
// exit code is available, e.g. the process never started or ctx killed it
// before exit).
func exitCodeFromErr(err error) int {
	if err == nil {
		return 0
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	return -1
}

// nginxPreflight is wired as swapper.Dependencies.Preflight. For any
// non-nginx target it is a no-op (nil error), leaving tomcat/jdk apply
// behavior unchanged. For target=nginx it runs the fixed `nginx -t -p
// <prefix> -c <conf>` argv (never "-T", which would dump full config
// contents) against the newly-staged binary, before Stop/Swap are ever
// called, with stderr captured and masked line-by-line before being
// surfaced in the returned error.
func nginxPreflight(ctx context.Context, req swapper.ApplyRequest) error {
	_, err := nginxPreflightDetailed(ctx, req)
	return err
}

// nginxPreflightDetailed is nginxPreflight's implementation, additionally
// returning the structured preflightOutcome consumed by runApply's --json
// output.
func nginxPreflightDetailed(ctx context.Context, req swapper.ApplyRequest) (preflightOutcome, error) {
	if req.Target != spec.TargetNginx {
		return preflightOutcome{}, nil
	}
	argv, err := adapter.NginxPreflightArgs(req.NginxPrefix, req.NginxConf)
	if err != nil {
		return preflightOutcome{}, err
	}
	bin := filepath.Join(req.NewVersionDir, "sbin", "nginx")
	if err := adapter.ValidateNginxBinary(bin); err != nil {
		return preflightOutcome{}, err
	}

	pctx, cancel := context.WithTimeout(ctx, nginxPreflightTimeout)
	defer cancel()

	start := time.Now()
	stderr, err := runPreflightCmd(pctx, bin, argv)
	masked := masker.MaskAndTruncate(stderr, maskedStderrMaxBytes)
	outcome := preflightOutcome{Executed: true, OK: err == nil, ExitCode: exitCodeFromErr(err), Duration: time.Since(start), Stderr: masked}
	if err != nil {
		return outcome, fmt.Errorf("nginx -t failed: %v: %s", err, masked)
	}
	return outcome, nil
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
	_, err := apachePreflightDetailed(ctx, req)
	return err
}

// apachePreflightDetailed is apachePreflight's implementation, additionally
// returning the structured preflightOutcome consumed by runApply's --json
// output.
func apachePreflightDetailed(ctx context.Context, req swapper.ApplyRequest) (preflightOutcome, error) {
	if req.Target != spec.TargetApache {
		return preflightOutcome{}, nil
	}
	argv, err := adapter.ApachePreflightArgs(req.ApacheServerRoot, req.ApacheConf)
	if err != nil {
		return preflightOutcome{}, err
	}
	bin := filepath.Join(req.NewVersionDir, "bin", "httpd")
	if err := adapter.ValidateApacheBinary(bin); err != nil {
		return preflightOutcome{}, err
	}

	pctx, cancel := context.WithTimeout(ctx, apachePreflightTimeout)
	defer cancel()

	start := time.Now()
	stderr, err := runPreflightCmd(pctx, bin, argv)
	masked := masker.MaskAndTruncate(stderr, maskedStderrMaxBytes)
	outcome := preflightOutcome{Executed: true, OK: err == nil, ExitCode: exitCodeFromErr(err), Duration: time.Since(start), Stderr: masked}
	if err != nil {
		return outcome, fmt.Errorf("httpd -t failed: %v: %s", err, masked)
	}
	return outcome, nil
}

// applyPreflight runs every target's own Preflight gate in turn, recording
// whichever one actually executed (at most one of nginx/apache ever does,
// since both are no-ops outside their own req.Target) into *out for
// runApply's --json output. Each of nginxPreflightDetailed/
// apachePreflightDetailed is a no-op for every target but its own, so
// composing them here is equivalent to dispatching on req.Target, without
// duplicating that dispatch.
func applyPreflight(ctx context.Context, req swapper.ApplyRequest, out *preflightOutcome) error {
	if o, err := nginxPreflightDetailed(ctx, req); o.Executed || err != nil {
		*out = o
		if err != nil {
			return err
		}
	}
	if o, err := apachePreflightDetailed(ctx, req); o.Executed || err != nil {
		*out = o
		if err != nil {
			return err
		}
	}
	return nil
}

// ---- apply ----

func runApply(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	started := time.Now()
	fs := flag.NewFlagSet("apply", flag.ContinueOnError)
	fs.SetOutput(stderr)
	manifestPath := fs.String("manifest", "", "path to the manifest JSON file (required)")
	pubkeyPath := fs.String("pubkey", "", "path to the base64-encoded Ed25519 public key file (required)")
	allowLocal := fs.Bool("allow-local-artifact", false, "permit artifact.local_path in the manifest")
	stateDir := fs.String("state-dir", artifact.DefaultStateDir, "repin state directory")
	javaHome := fs.String("java-home", "", "JAVA_HOME to run catalina.sh with (required for target=tomcat, runner_mode=catalina)")
	healthTimeout := fs.Duration("health-timeout", 60*time.Second, "healthcheck timeout if the manifest sets no healthcheck.http.timeout_seconds")
	jsonOut := fs.Bool("json", false, "emit a single JSON result document to stdout")
	var allowPaths stringSlice
	fs.Var(&allowPaths, "allow-path", "explicit allowlisted root (repeatable); demo/tests only")
	if err := fs.Parse(args); err != nil {
		return 1
	}
	fail := func(stage string, err error) int {
		if *jsonOut {
			return emitJSONError(stdout, "apply", started, 1, stage, err)
		}
		fmt.Fprintln(stderr, maskErr(err))
		return 1
	}
	if *manifestPath == "" || *pubkeyPath == "" {
		return fail(spec.StageFlagParse, errors.New("apply: --manifest and --pubkey are required"))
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
		return fail(spec.StageManifestRead, err)
	}
	pub, err := loadPubkey(*pubkeyPath)
	if err != nil {
		return fail(spec.StageManifestRead, err)
	}

	mOpts := manifest.Options{AllowLocalArtifact: *allowLocal}
	if effectiveAllowPaths != nil {
		mOpts.AllowPaths = effectiveAllowPaths
	}
	m, err := manifest.Verify(raw, pub, mOpts)
	if err != nil {
		return fail(spec.StageVerify, err)
	}

	if status, reason := classifyManaged(m.ManifestPayload, mOpts.AllowPaths); status != spec.LayoutManaged {
		return fail(spec.StageClassify, fmt.Errorf("refusing UNMANAGED target: %s", reason))
	}

	if err := platform.CheckCompatibility(m.Platform, platform.Detect()); err != nil {
		return fail(spec.StageVerify, err)
	}

	if m.Target == spec.TargetTomcat && m.RunnerMode == spec.RunnerModeCatalina && *javaHome == "" {
		return fail(spec.StageFlagParse, errors.New("apply: --java-home is required for target=tomcat with runner_mode=catalina"))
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
		return fail(spec.StageStage, err)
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
	var pfOutcome preflightOutcome
	deps := swapper.Dependencies{
		StateDir: *stateDir,
		Preflight: func(ctx context.Context, req swapper.ApplyRequest) error {
			return applyPreflight(ctx, req, &pfOutcome)
		},
	}
	if effectiveAllowPaths != nil {
		deps.AllowPaths = effectiveAllowPaths
	}

	result := swapper.Apply(ctx, applyReq, deps)
	if !*jsonOut {
		printJSON(stdout, result)
		return result.ExitCode
	}

	cliResult := buildCLIApplyResult(m, result, pfOutcome)
	errStage, errMsg := "", ""
	if result.ExitCode != spec.ExitSuccess {
		errStage, errMsg = applyErrorStage(result), result.Message
	}
	return emitJSONResult(stdout, "apply", started, result.ExitCode, result.Status, cliResult, errStage, errMsg)
}

// applyErrorStage maps a non-success spec.ExecutionResult.Status (as set by
// internal/swapper) to the closest matching CLIError.Stage value.
func applyErrorStage(result spec.ExecutionResult) string {
	switch result.Status {
	case "refused":
		switch result.Phase {
		case "preflight":
			return spec.StagePreflight
		case "lock":
			return spec.StageLock
		default:
			return spec.StageInternal
		}
	case "stop_failed", "rolling_back", "rollback_failed":
		return spec.StageStop
	case "swap_failed":
		return spec.StageSwap
	case "rolled_back":
		return spec.StageRollback
	default:
		return spec.StageInternal
	}
}

// buildCLIApplyResult maps a verified manifest, the swapper.Apply
// spec.ExecutionResult it produced, and the preflight outcome captured
// alongside it into spec.CLIApplyResult, per the v0.3.0 PR1 CLI JSON
// schema. The healthcheck/auto_rollback fields are inferred from
// result.Status and result.Message's fixed, existing internal/swapper
// prefixes ("start failed: ...", "healthcheck failed: ...", "rollback
// healthcheck failed: ..."), rather than requiring new swapper fields, to
// keep this PR's diff to internal/swapper minimal.
func buildCLIApplyResult(m *spec.Manifest, result spec.ExecutionResult, pf preflightOutcome) spec.CLIApplyResult {
	out := spec.CLIApplyResult{
		ManifestID:      m.TaskID,
		Target:          string(m.Target),
		RunnerMode:      string(m.RunnerMode),
		Noop:            result.Status == "noop",
		SnapshotID:      result.SnapshotID,
		PreviousTarget:  result.PreviousTarget,
		DesiredTarget:   result.DesiredTarget,
		InProgressState: result.Status == "stop_failed" || result.Status == "swap_failed" || result.Status == "rollback_failed",
		Preflight: spec.CLIPreflightResult{
			Executed:       pf.Executed,
			OK:             pf.OK,
			ExitCode:       pf.ExitCode,
			DurationMs:     pf.Duration.Milliseconds(),
			StderrRedacted: pf.Stderr,
		},
	}

	originalHealthExecuted := result.Status == "healthy" || result.Status == "state_write_failed" ||
		((result.Status == "rolled_back" || result.Status == "rollback_failed") && strings.HasPrefix(result.Message, "healthcheck failed"))
	originalHealthOK := result.Status == "healthy" || result.Status == "state_write_failed"
	out.Healthcheck = spec.CLIHealthcheckResult{
		Executed:       originalHealthExecuted,
		OK:             originalHealthOK,
		ReasonRedacted: masker.MaskAndTruncate(result.Message, maskedReasonMaxBytes),
	}

	triggered := result.Status == "rolled_back" || result.Status == "rollback_failed"
	rollbackOK := result.Status == "rolled_back"
	rollbackHealthOK := rollbackOK || (result.Status == "rollback_failed" && result.MaskedLogTail != "")
	out.AutoRollback = spec.CLIAutoRollbackResult{
		Triggered:     triggered,
		OK:            rollbackOK,
		HealthcheckOK: triggered && rollbackHealthOK,
	}
	return out
}

// ---- rollback ----

func runRollback(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	started := time.Now()
	fs := flag.NewFlagSet("rollback", flag.ContinueOnError)
	fs.SetOutput(stderr)
	stateDir := fs.String("state-dir", artifact.DefaultStateDir, "repin state directory")
	snapshotID := fs.String("snapshot-id", "", "snapshot id to roll back to (default: active snapshot in state.json)")
	javaHome := fs.String("java-home", "", "JAVA_HOME to run catalina.sh with (required for target=tomcat, runner_mode=catalina)")
	healthTimeout := fs.Duration("health-timeout", 60*time.Second, "healthcheck timeout if the manifest sets no healthcheck.http.timeout_seconds")
	jsonOut := fs.Bool("json", false, "emit a single JSON result document to stdout")
	var allowPaths stringSlice
	fs.Var(&allowPaths, "allow-path", "explicit allowlisted root (repeatable); demo/tests only")
	if err := fs.Parse(args); err != nil {
		return 1
	}
	fail := func(stage string, err error) int {
		if *jsonOut {
			return emitJSONError(stdout, "rollback", started, 1, stage, err)
		}
		fmt.Fprintln(stderr, maskErr(err))
		return 1
	}

	resolvedSnapshotID := *snapshotID
	if resolvedSnapshotID == "" {
		st, err := readStateFile(filepath.Join(*stateDir, "state.json"))
		if err != nil {
			return fail(spec.StageManifestRead, err)
		}
		resolvedSnapshotID = st.ActiveSnapshotID
	}
	if resolvedSnapshotID == "" {
		return fail(spec.StageManifestRead, errors.New("rollback: no snapshot id available (pass --snapshot-id or set state.json active_snapshot_id)"))
	}

	manifestSnapshotPath := filepath.Join(*stateDir, "snapshots", resolvedSnapshotID, "manifest.json")
	raw, err := os.ReadFile(manifestSnapshotPath)
	if err != nil {
		return fail(spec.StageManifestRead, fmt.Errorf("unknown snapshot %q: %w", resolvedSnapshotID, err))
	}
	var m spec.Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return fail(spec.StageManifestRead, fmt.Errorf("reading snapshot %q manifest: %w", resolvedSnapshotID, err))
	}

	if m.Target == spec.TargetTomcat && m.RunnerMode == spec.RunnerModeCatalina && *javaHome == "" {
		return fail(spec.StageFlagParse, errors.New("rollback: --java-home is required for target=tomcat with runner_mode=catalina"))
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
	if !*jsonOut {
		printJSON(stdout, result)
		return result.ExitCode
	}

	cliResult := spec.CLIRollbackResult{
		SnapshotID:      result.SnapshotID,
		Target:          string(m.Target),
		RunnerMode:      string(m.RunnerMode),
		PreviousTarget:  result.PreviousTarget,
		RestoredTarget:  result.DesiredTarget,
		Idempotent:      result.Idempotent,
		InProgressState: result.Status == "rollback_failed",
		Healthcheck: spec.CLIHealthcheckResult{
			Executed:       result.Status == "rolled_back" || result.Status == "rollback_failed",
			OK:             result.Status == "rolled_back",
			ReasonRedacted: masker.MaskAndTruncate(result.Message, maskedReasonMaxBytes),
		},
	}
	errStage, errMsg := "", ""
	if result.ExitCode != spec.ExitSuccess {
		errStage, errMsg = spec.StageRollback, result.Message
	}
	return emitJSONResult(stdout, "rollback", started, result.ExitCode, result.Status, cliResult, errStage, errMsg)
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
