package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bwahn/repin/internal/manifest"
	"github.com/bwahn/repin/internal/swapper"
	"github.com/bwahn/repin/pkg/spec"
)

// signedManifest builds, canonicalizes, and signs a manifest payload for
// test fixtures, mirroring exactly what deploy/demo/sign.go does for the
// Docker demo lab, and returns the manifest JSON bytes plus the base64
// pubkey bytes expected by --pubkey.
func signedManifest(t *testing.T, payload spec.ManifestPayload) (manifestJSON, pubkeyB64 []byte) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generating keypair: %v", err)
	}
	canonical, err := manifest.CanonicalBytes(payload)
	if err != nil {
		t.Fatalf("canonicalizing payload: %v", err)
	}
	sig := ed25519.Sign(priv, canonical)
	m := spec.Manifest{ManifestPayload: payload, Signature: base64.StdEncoding.EncodeToString(sig)}
	out, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("marshaling manifest: %v", err)
	}
	return out, []byte(base64.StdEncoding.EncodeToString(pub))
}

func writeFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatalf("writing %s: %v", path, err)
	}
}

func basePayload(dir string) spec.ManifestPayload {
	return spec.ManifestPayload{
		TaskID:      "task-001",
		Target:      spec.TargetJDK,
		SymlinkPath: filepath.Join(dir, "java", "current"),
		ServiceName: "repin-demo",
		RunnerMode:  spec.RunnerModeSystemd,
		Artifact: spec.ArtifactSpec{
			Version: "21.0.1",
			URL:     "https://example.test/artifacts/jdk-21.0.1.tar.gz",
			SHA256:  "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		},
		Healthcheck: spec.HealthcheckSpec{
			HTTP: &spec.HTTPHealthcheck{URL: "http://127.0.0.1:19999/health", ExpectedStatus: 200, TimeoutSeconds: 5},
		},
		ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
	}
}

func TestScanProducesValidJSON(t *testing.T) {
	procRoot := t.TempDir()
	var stdout, stderr bytes.Buffer
	code := run([]string{"scan", "--proc-root", procRoot, "--state-dir", t.TempDir()}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("scan exit code = %d, stderr = %s", code, stderr.String())
	}
	var out map[string]interface{}
	if err := json.Unmarshal(stdout.Bytes(), &out); err != nil {
		t.Fatalf("scan output is not valid JSON: %v\noutput: %s", err, stdout.String())
	}
}

func TestVerifyAcceptsValidAndRejectsTamperedOrDisabledLocal(t *testing.T) {
	dir := t.TempDir()

	t.Run("valid", func(t *testing.T) {
		manifestJSON, pubB64 := signedManifest(t, basePayload(dir))
		mPath := filepath.Join(dir, "valid.json")
		pPath := filepath.Join(dir, "valid.pub")
		writeFile(t, mPath, manifestJSON)
		writeFile(t, pPath, pubB64)

		var stdout, stderr bytes.Buffer
		code := run([]string{"verify", "--manifest", mPath, "--pubkey", pPath, "--allow-path", dir}, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("verify exit code = %d, stderr = %s", code, stderr.String())
		}
	})

	t.Run("tampered", func(t *testing.T) {
		manifestJSON, pubB64 := signedManifest(t, basePayload(dir))
		var m map[string]interface{}
		if err := json.Unmarshal(manifestJSON, &m); err != nil {
			t.Fatal(err)
		}
		m["task_id"] = "task-tampered"
		tampered, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		mPath := filepath.Join(dir, "tampered.json")
		pPath := filepath.Join(dir, "tampered.pub")
		writeFile(t, mPath, tampered)
		writeFile(t, pPath, pubB64)

		var stdout, stderr bytes.Buffer
		code := run([]string{"verify", "--manifest", mPath, "--pubkey", pPath, "--allow-path", dir}, &stdout, &stderr)
		if code != 1 {
			t.Fatalf("tampered verify exit code = %d, want 1", code)
		}
	})

	t.Run("local_path disabled by default", func(t *testing.T) {
		payload := basePayload(dir)
		payload.Artifact = spec.ArtifactSpec{Version: "21.0.1", LocalPath: "/var/lib/repin/incoming/jdk.tar.gz", SHA256: payload.Artifact.SHA256}
		manifestJSON, pubB64 := signedManifest(t, payload)
		mPath := filepath.Join(dir, "local.json")
		pPath := filepath.Join(dir, "local.pub")
		writeFile(t, mPath, manifestJSON)
		writeFile(t, pPath, pubB64)

		var stdout, stderr bytes.Buffer
		code := run([]string{"verify", "--manifest", mPath, "--pubkey", pPath, "--allow-path", dir}, &stdout, &stderr)
		if code != 1 {
			t.Fatalf("local_path-without-flag verify exit code = %d, want 1", code)
		}
	})
}

func TestApplyRefusesUnmanagedTargetSymlinkUntouched(t *testing.T) {
	dir := t.TempDir()
	payload := basePayload(dir)
	payload.Target = spec.TargetTomcat
	payload.SymlinkPath = filepath.Join(dir, "tomcat", "current")
	payload.CatalinaBase = filepath.Join(dir, "tomcat", "base")

	// CATALINA_HOME is an ordinary directory, not a symlink: UNMANAGED.
	if err := os.MkdirAll(payload.SymlinkPath, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(payload.CatalinaBase, 0o755); err != nil {
		t.Fatal(err)
	}

	manifestJSON, pubB64 := signedManifest(t, payload)
	mPath := filepath.Join(dir, "manifest.json")
	pPath := filepath.Join(dir, "key.pub")
	writeFile(t, mPath, manifestJSON)
	writeFile(t, pPath, pubB64)

	var stdout, stderr bytes.Buffer
	code := runApply(context.Background(), []string{
		"--manifest", mPath,
		"--pubkey", pPath,
		"--state-dir", filepath.Join(dir, "state"),
		"--allow-path", dir,
	}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("apply on UNMANAGED target exit code = %d, want 1; stderr = %s", code, stderr.String())
	}
	fi, err := os.Lstat(payload.SymlinkPath)
	if err != nil {
		t.Fatalf("symlink_path missing after refused apply: %v", err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		t.Fatalf("symlink_path mutated into a symlink by a refused apply")
	}
}

func TestApplyNoopWhenAlreadyAtVersion(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	payload := basePayload(dir)
	payload.SymlinkPath = filepath.Join(dir, "java", "current")

	versionDir := filepath.Join(dir, "java", "versions", payload.Artifact.Version)
	if err := os.MkdirAll(versionDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(payload.SymlinkPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(versionDir, payload.SymlinkPath); err != nil {
		t.Fatal(err)
	}

	stateDir := filepath.Join(dir, "state")
	if err := os.MkdirAll(stateDir, 0o755); err != nil {
		t.Fatal(err)
	}

	manifestJSON, pubB64 := signedManifest(t, payload)
	mPath := filepath.Join(dir, "manifest.json")
	pPath := filepath.Join(dir, "key.pub")
	writeFile(t, mPath, manifestJSON)
	writeFile(t, pPath, pubB64)

	var stdout, stderr bytes.Buffer
	code := runApply(context.Background(), []string{
		"--manifest", mPath,
		"--pubkey", pPath,
		"--state-dir", stateDir,
		"--allow-path", dir,
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("noop apply exit code = %d, want 0; stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
}

func TestJSONVerifyRefusesIncompatiblePlatform(t *testing.T) {
	dir := t.TempDir()
	payload := basePayload(dir)
	payload.Platform = &spec.PlatformSpec{OS: "plan9"} // never matches the real host OS
	manifestJSON, pubB64 := signedManifest(t, payload)
	mPath := filepath.Join(dir, "manifest.json")
	pPath := filepath.Join(dir, "key.pub")
	writeFile(t, mPath, manifestJSON)
	writeFile(t, pPath, pubB64)

	var stdout, stderr bytes.Buffer
	code := run([]string{"verify", "--manifest", mPath, "--pubkey", pPath, "--allow-path", dir, "--json"}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("incompatible platform verify exit code = %d, want 1; stderr=%s", code, stderr.String())
	}
	var env spec.CLIResult
	if err := json.Unmarshal(stdout.Bytes(), &env); err != nil {
		t.Fatalf("output is not valid JSON: %v\n%s", err, stdout.String())
	}
	if env.Status != spec.CLIStatusRefused {
		t.Fatalf("status = %q, want %q", env.Status, spec.CLIStatusRefused)
	}
	if env.Error == nil || env.Error.Stage != spec.StageVerify {
		t.Fatalf("error.stage = %+v, want %q", env.Error, spec.StageVerify)
	}
}

func TestJSONApplyRefusesIncompatiblePlatformBeforeStaging(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	payload := basePayload(dir)
	payload.Platform = &spec.PlatformSpec{OS: "plan9"}

	// classifyManaged requires symlink_path to already be a symlink
	// resolving inside the allowlist (MANAGED); point it at an unrelated
	// pre-existing version directory so classification passes and the
	// platform check is the thing that refuses this apply.
	existingVersionDir := filepath.Join(dir, "java", "versions", "20.0.0")
	if err := os.MkdirAll(existingVersionDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(payload.SymlinkPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(existingVersionDir, payload.SymlinkPath); err != nil {
		t.Fatal(err)
	}

	manifestJSON, pubB64 := signedManifest(t, payload)
	mPath := filepath.Join(dir, "manifest.json")
	pPath := filepath.Join(dir, "key.pub")
	writeFile(t, mPath, manifestJSON)
	writeFile(t, pPath, pubB64)

	stateDir := filepath.Join(dir, "state")
	var stdout, stderr bytes.Buffer
	code := runApply(context.Background(), []string{
		"--manifest", mPath,
		"--pubkey", pPath,
		"--state-dir", stateDir,
		"--allow-path", dir,
		"--json",
	}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("incompatible platform apply exit code = %d, want 1; stderr=%s", code, stderr.String())
	}
	var env spec.CLIResult
	if err := json.Unmarshal(stdout.Bytes(), &env); err != nil {
		t.Fatalf("output is not valid JSON: %v\n%s", err, stdout.String())
	}
	if env.Status != spec.CLIStatusRefused || env.Error == nil || env.Error.Stage != spec.StageVerify {
		t.Fatalf("env = %+v, want refused/verify", env)
	}
	if _, err := os.Lstat(filepath.Join(dir, "java", "versions", payload.Artifact.Version)); err == nil {
		t.Fatalf("artifact was staged despite platform incompatibility")
	}
	if target, err := os.Readlink(payload.SymlinkPath); err != nil || target != existingVersionDir {
		t.Fatalf("symlink_path target changed despite platform incompatibility: target=%q err=%v", target, err)
	}
}

func TestRollbackUnknownSnapshotFails(t *testing.T) {
	dir := t.TempDir()
	var stdout, stderr bytes.Buffer
	code := runRollback(context.Background(), []string{
		"--state-dir", dir,
		"--snapshot-id", "does-not-exist",
	}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("rollback of unknown snapshot exit code = %d, want 1; stderr = %s", code, stderr.String())
	}
}

// fakeNginxScript builds a synthetic (non-production) fake nginx binary at
// dir/sbin/nginx for tests: when exitCode is 0 it succeeds silently; when
// non-zero, it writes stderrText to stderr (simulating `nginx -t`'s
// validation failure output, including credential-shaped lines that must
// come back masked) before exiting exitCode.
func fakeNginxScript(t *testing.T, dir string, exitCode int, stderrText string) {
	t.Helper()
	sbin := filepath.Join(dir, "sbin")
	if err := os.MkdirAll(sbin, 0o755); err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\n"
	if stderrText != "" {
		script += "cat <<'EOF' >&2\n" + stderrText + "\nEOF\n"
	}
	script += "exit " + string(rune('0'+exitCode)) + "\n"
	if err := os.WriteFile(filepath.Join(sbin, "nginx"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
}

// applyRequestFromFields builds the minimal swapper.ApplyRequest fields
// nginxPreflight reads: Target (to gate the no-op case), NewVersionDir
// (where the staged nginx binary is found, at <dir>/sbin/nginx), and
// NginxPrefix/NginxConf (the fixed `-p`/`-c` argv values).
func applyRequestFromFields(target spec.TargetKind, newVersionDir, nginxPrefix, nginxConf string) swapper.ApplyRequest {
	return swapper.ApplyRequest{
		Target:        target,
		NewVersionDir: newVersionDir,
		NginxPrefix:   nginxPrefix,
		NginxConf:     nginxConf,
	}
}

func TestNginxPreflightNoOpForNonNginxTarget(t *testing.T) {
	if err := nginxPreflight(context.Background(), applyRequestFromFields(spec.TargetTomcat, "", "", "")); err != nil {
		t.Fatalf("nginxPreflight on a non-nginx target must be a no-op: %v", err)
	}
}

func TestNginxPreflightSuccess(t *testing.T) {
	dir := t.TempDir()
	fakeNginxScript(t, dir, 0, "")
	req := applyRequestFromFields(spec.TargetNginx, dir, filepath.Join(dir, "etc"), filepath.Join(dir, "etc", "nginx.conf"))
	if err := nginxPreflight(context.Background(), req); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestNginxPreflightFailureMasksMultilineStderr(t *testing.T) {
	dir := t.TempDir()
	stderrText := "nginx: [emerg] unknown directive\nproxy_set_header Authorization \"Bearer sekrit-token-value\";"
	fakeNginxScript(t, dir, 1, stderrText)
	req := applyRequestFromFields(spec.TargetNginx, dir, filepath.Join(dir, "etc"), filepath.Join(dir, "etc", "nginx.conf"))

	err := nginxPreflight(context.Background(), req)
	if err == nil {
		t.Fatal("expected error for failing nginx -t, got nil")
	}
	if strings.Contains(err.Error(), "sekrit-token-value") {
		t.Fatalf("preflight error leaked an unmasked secret: %v", err)
	}
	if !strings.Contains(err.Error(), "[REDACTED]") {
		t.Fatalf("expected masked stderr in error, got: %v", err)
	}
}

func TestNginxPreflightRespectsTighterParentDeadline(t *testing.T) {
	dir := t.TempDir()
	// A fake nginx that sleeps longer than the parent's deadline, so a
	// tighter parent deadline (not the 15s cap) must be what aborts it.
	sbin := filepath.Join(dir, "sbin")
	if err := os.MkdirAll(sbin, 0o755); err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\nsleep 5\nexit 0\n"
	if err := os.WriteFile(filepath.Join(sbin, "nginx"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	req := applyRequestFromFields(spec.TargetNginx, dir, filepath.Join(dir, "etc"), filepath.Join(dir, "etc", "nginx.conf"))

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	start := time.Now()
	err := nginxPreflight(ctx, req)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected error from the tighter parent deadline, got nil")
	}
	if elapsed > 2*time.Second {
		t.Fatalf("nginxPreflight took %s, want bounded by the parent's 100ms deadline, not the 15s cap", elapsed)
	}
}

// fakeApacheScript builds a synthetic (non-production) fake httpd binary at
// dir/bin/httpd for tests, mirroring fakeNginxScript: when exitCode is 0 it
// succeeds silently; when non-zero, it writes stderrText to stderr
// (simulating `httpd -t`'s validation failure output, including
// credential-shaped lines that must come back masked) before exiting
// exitCode.
func fakeApacheScript(t *testing.T, dir string, exitCode int, stderrText string) {
	t.Helper()
	bin := filepath.Join(dir, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\n"
	if stderrText != "" {
		script += "cat <<'EOF' >&2\n" + stderrText + "\nEOF\n"
	}
	script += "exit " + string(rune('0'+exitCode)) + "\n"
	if err := os.WriteFile(filepath.Join(bin, "httpd"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
}

// applyRequestFromApacheFields builds the minimal swapper.ApplyRequest
// fields apachePreflight reads: Target (to gate the no-op case),
// NewVersionDir (where the staged httpd binary is found, at
// <dir>/bin/httpd), and ApacheServerRoot/ApacheConf (the fixed `-d`/`-f`
// argv values).
func applyRequestFromApacheFields(target spec.TargetKind, newVersionDir, serverRoot, conf string) swapper.ApplyRequest {
	return swapper.ApplyRequest{
		Target:           target,
		NewVersionDir:    newVersionDir,
		ApacheServerRoot: serverRoot,
		ApacheConf:       conf,
	}
}

func TestApachePreflightNoOpForNonApacheTarget(t *testing.T) {
	if err := apachePreflight(context.Background(), applyRequestFromApacheFields(spec.TargetTomcat, "", "", "")); err != nil {
		t.Fatalf("apachePreflight on a non-apache target must be a no-op: %v", err)
	}
}

func TestApachePreflightSuccess(t *testing.T) {
	dir := t.TempDir()
	fakeApacheScript(t, dir, 0, "")
	req := applyRequestFromApacheFields(spec.TargetApache, dir, filepath.Join(dir, "etc"), filepath.Join(dir, "etc", "httpd.conf"))
	if err := apachePreflight(context.Background(), req); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestApachePreflightFailureMasksMultilineStderr(t *testing.T) {
	dir := t.TempDir()
	stderrText := "AH00526: Syntax error\nRequestHeader set Authorization \"Bearer sekrit-token-value\""
	fakeApacheScript(t, dir, 1, stderrText)
	req := applyRequestFromApacheFields(spec.TargetApache, dir, filepath.Join(dir, "etc"), filepath.Join(dir, "etc", "httpd.conf"))

	err := apachePreflight(context.Background(), req)
	if err == nil {
		t.Fatal("expected error for failing httpd -t, got nil")
	}
	if strings.Contains(err.Error(), "sekrit-token-value") {
		t.Fatalf("preflight error leaked an unmasked secret: %v", err)
	}
	if !strings.Contains(err.Error(), "[REDACTED]") {
		t.Fatalf("expected masked stderr in error, got: %v", err)
	}
}

func TestApachePreflightRespectsTighterParentDeadline(t *testing.T) {
	dir := t.TempDir()
	// A fake httpd that sleeps longer than the parent's deadline, so a
	// tighter parent deadline (not the 15s cap) must be what aborts it.
	bin := filepath.Join(dir, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\nsleep 5\nexit 0\n"
	if err := os.WriteFile(filepath.Join(bin, "httpd"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	req := applyRequestFromApacheFields(spec.TargetApache, dir, filepath.Join(dir, "etc"), filepath.Join(dir, "etc", "httpd.conf"))

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	start := time.Now()
	err := apachePreflight(ctx, req)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected error from the tighter parent deadline, got nil")
	}
	if elapsed > 2*time.Second {
		t.Fatalf("apachePreflight took %s, want bounded by the parent's 100ms deadline, not the 15s cap", elapsed)
	}
}

func TestApacheNoApachectlUsed(t *testing.T) {
	// apachectl is a shell wrapper on many distros; apachePreflight must
	// call the real httpd binary directly, never apachectl.
	dir := t.TempDir()
	fakeApacheScript(t, dir, 0, "")
	req := applyRequestFromApacheFields(spec.TargetApache, dir, filepath.Join(dir, "etc"), filepath.Join(dir, "etc", "httpd.conf"))
	if err := apachePreflight(context.Background(), req); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "bin", "apachectl")); err == nil {
		t.Fatal("apachectl must never be staged/invoked by apachePreflight")
	}
}

// ---- --json contract tests ----

// decodeSingleJSONDoc asserts stdout contains exactly one valid JSON
// document (a single value, followed only by the encoder's own trailing
// newline and nothing else), and decodes it into a spec.CLIResult.
func decodeSingleJSONDoc(t *testing.T, stdout []byte) spec.CLIResult {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(stdout))
	var env spec.CLIResult
	if err := dec.Decode(&env); err != nil {
		t.Fatalf("stdout is not a valid CLIResult JSON document: %v\noutput: %s", err, stdout)
	}
	if err := dec.Decode(new(struct{})); err != io.EOF {
		t.Fatalf("stdout has stray content after the single JSON document (err=%v): %s", err, stdout)
	}
	return env
}

func TestJSONScanProducesSingleEnvelope(t *testing.T) {
	procRoot := t.TempDir()
	var stdout, stderr bytes.Buffer
	code := run([]string{"scan", "--proc-root", procRoot, "--state-dir", t.TempDir(), "--json"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("scan --json exit code = %d, stderr = %s", code, stderr.String())
	}
	env := decodeSingleJSONDoc(t, stdout.Bytes())
	if env.Command != "scan" || env.ExitCode != 0 || env.Status != "ok" {
		t.Fatalf("unexpected envelope: %+v", env)
	}
	resultJSON, err := json.Marshal(env.Result)
	if err != nil {
		t.Fatal(err)
	}
	var scanResult spec.CLIScanResult
	if err := json.Unmarshal(resultJSON, &scanResult); err != nil {
		t.Fatalf("decoding scan result: %v", err)
	}
	if scanResult.Instances == nil {
		t.Fatal("scan.instances must be a non-nil (possibly empty) slice")
	}

	// Assert the raw encoding is "[]", never "null", for an empty scan.
	if !bytes.Contains(resultJSON, []byte(`"instances":[]`)) {
		t.Fatalf("expected instances to encode as [], got: %s", resultJSON)
	}
}

func TestJSONVerifySucceedsWithoutRawKeyOrSignature(t *testing.T) {
	dir := t.TempDir()
	manifestJSON, pubB64 := signedManifest(t, basePayload(dir))
	mPath := filepath.Join(dir, "valid.json")
	pPath := filepath.Join(dir, "valid.pub")
	writeFile(t, mPath, manifestJSON)
	writeFile(t, pPath, pubB64)

	var stdout, stderr bytes.Buffer
	code := run([]string{"verify", "--manifest", mPath, "--pubkey", pPath, "--allow-path", dir, "--json"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("verify --json exit code = %d, stderr = %s", code, stderr.String())
	}
	env := decodeSingleJSONDoc(t, stdout.Bytes())
	if env.Command != "verify" || env.Status != "ok" {
		t.Fatalf("unexpected envelope: %+v", env)
	}

	resultJSON, err := json.Marshal(env.Result)
	if err != nil {
		t.Fatal(err)
	}
	var vr spec.CLIVerifyResult
	if err := json.Unmarshal(resultJSON, &vr); err != nil {
		t.Fatalf("decoding verify result: %v", err)
	}
	if !vr.SignatureValid || vr.KeyFingerprint == "" {
		t.Fatalf("unexpected verify result: %+v", vr)
	}
	if len(vr.KeyFingerprint) != 16 {
		t.Fatalf("key_fingerprint length = %d, want 16", len(vr.KeyFingerprint))
	}

	pub, _ := base64.StdEncoding.DecodeString(string(pubB64))
	if bytes.Contains(resultJSON, pub) || bytes.Contains(stdout.Bytes(), []byte(base64.StdEncoding.EncodeToString(pub))) {
		t.Fatal("verify --json output leaked the raw public key")
	}
	var m map[string]interface{}
	if err := json.Unmarshal(manifestJSON, &m); err != nil {
		t.Fatal(err)
	}
	if sig, ok := m["signature"].(string); ok && bytes.Contains(stdout.Bytes(), []byte(sig)) {
		t.Fatal("verify --json output leaked the raw signature")
	}
}

func TestJSONVerifyFailureEmitsErrorEnvelope(t *testing.T) {
	dir := t.TempDir()
	manifestJSON, pubB64 := signedManifest(t, basePayload(dir))
	var m map[string]interface{}
	if err := json.Unmarshal(manifestJSON, &m); err != nil {
		t.Fatal(err)
	}
	m["task_id"] = "task-tampered"
	tampered, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	mPath := filepath.Join(dir, "tampered.json")
	pPath := filepath.Join(dir, "tampered.pub")
	writeFile(t, mPath, tampered)
	writeFile(t, pPath, pubB64)

	var stdout, stderr bytes.Buffer
	code := run([]string{"verify", "--manifest", mPath, "--pubkey", pPath, "--allow-path", dir, "--json"}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("tampered verify --json exit code = %d, want 1; stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
	if stderr.Len() != 0 {
		t.Fatalf("verify --json must not write to stderr on a handled failure, got: %s", stderr.String())
	}
	env := decodeSingleJSONDoc(t, stdout.Bytes())
	if env.ExitCode != 1 || env.Status != "refused" || env.Error == nil {
		t.Fatalf("unexpected envelope for tampered verify: %+v", env)
	}
}

func TestJSONApplyNoop(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	payload := basePayload(dir)
	payload.SymlinkPath = filepath.Join(dir, "java", "current")

	versionDir := filepath.Join(dir, "java", "versions", payload.Artifact.Version)
	if err := os.MkdirAll(versionDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(payload.SymlinkPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(versionDir, payload.SymlinkPath); err != nil {
		t.Fatal(err)
	}
	stateDir := filepath.Join(dir, "state")
	if err := os.MkdirAll(stateDir, 0o755); err != nil {
		t.Fatal(err)
	}

	manifestJSON, pubB64 := signedManifest(t, payload)
	mPath := filepath.Join(dir, "manifest.json")
	pPath := filepath.Join(dir, "key.pub")
	writeFile(t, mPath, manifestJSON)
	writeFile(t, pPath, pubB64)

	var stdout, stderr bytes.Buffer
	code := runApply(context.Background(), []string{
		"--manifest", mPath,
		"--pubkey", pPath,
		"--state-dir", stateDir,
		"--allow-path", dir,
		"--json",
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("noop apply --json exit code = %d, want 0; stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
	env := decodeSingleJSONDoc(t, stdout.Bytes())
	if env.ExitCode != 0 || env.Status != "ok" {
		t.Fatalf("unexpected envelope: %+v", env)
	}
	resultJSON, err := json.Marshal(env.Result)
	if err != nil {
		t.Fatal(err)
	}
	var ar spec.CLIApplyResult
	if err := json.Unmarshal(resultJSON, &ar); err != nil {
		t.Fatalf("decoding apply result: %v", err)
	}
	if !ar.Noop {
		t.Fatalf("expected noop=true, got %+v", ar)
	}
}

func TestJSONApplyPreflightFailure(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	nginxRoot := filepath.Join(dir, "nginx")
	symlinkPath := filepath.Join(nginxRoot, "current")
	if err := os.MkdirAll(filepath.Dir(symlinkPath), 0o755); err != nil {
		t.Fatal(err)
	}
	oldVersionDir := filepath.Join(nginxRoot, "versions", "1.24.0")
	if err := os.MkdirAll(filepath.Join(oldVersionDir, "sbin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(oldVersionDir, symlinkPath); err != nil {
		t.Fatal(err)
	}

	newVersion := "1.26.0"
	newVersionDir := filepath.Join(nginxRoot, "versions", newVersion)
	fakeNginxScript(t, newVersionDir, 1, "nginx: [emerg] unknown directive")

	nginxEtc := filepath.Join(dir, "etc")
	if err := os.MkdirAll(nginxEtc, 0o755); err != nil {
		t.Fatal(err)
	}

	payload := spec.ManifestPayload{
		TaskID:      "task-nginx-preflight",
		Target:      spec.TargetNginx,
		SymlinkPath: symlinkPath,
		ServiceName: "nginx-demo",
		RunnerMode:  spec.RunnerModeDirect,
		NginxPrefix: nginxEtc,
		NginxConf:   filepath.Join(nginxEtc, "nginx.conf"),
		Artifact: spec.ArtifactSpec{
			Version: newVersion,
			URL:     "https://example.test/artifacts/nginx-" + newVersion + ".tar.gz",
			SHA256:  strings.Repeat("c", 64),
		},
		Healthcheck: spec.HealthcheckSpec{
			HTTP: &spec.HTTPHealthcheck{URL: "http://127.0.0.1:18080/health", ExpectedStatus: 200, TimeoutSeconds: 5},
		},
		ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
	}

	manifestJSON, pubB64 := signedManifest(t, payload)
	mPath := filepath.Join(dir, "manifest.json")
	pPath := filepath.Join(dir, "key.pub")
	writeFile(t, mPath, manifestJSON)
	writeFile(t, pPath, pubB64)

	stateDir := filepath.Join(dir, "state")
	if err := os.MkdirAll(stateDir, 0o755); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	code := runApply(context.Background(), []string{
		"--manifest", mPath,
		"--pubkey", pPath,
		"--state-dir", stateDir,
		"--allow-path", dir,
		"--json",
	}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("preflight-failing apply --json exit code = %d, want 1; stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
	env := decodeSingleJSONDoc(t, stdout.Bytes())
	if env.Status != "refused" {
		t.Fatalf("unexpected status: %+v", env)
	}
	resultJSON, err := json.Marshal(env.Result)
	if err != nil {
		t.Fatal(err)
	}
	var ar spec.CLIApplyResult
	if err := json.Unmarshal(resultJSON, &ar); err != nil {
		t.Fatalf("decoding apply result: %v", err)
	}
	if !ar.Preflight.Executed || ar.Preflight.OK {
		t.Fatalf("expected an executed, failing preflight, got %+v", ar.Preflight)
	}
	if strings.Contains(stdout.String(), "unknown directive") == false {
		t.Fatalf("expected preflight stderr detail to surface in output: %s", stdout.String())
	}
}

func TestJSONRollbackUnknownSnapshotFails(t *testing.T) {
	dir := t.TempDir()
	var stdout, stderr bytes.Buffer
	code := runRollback(context.Background(), []string{
		"--state-dir", dir,
		"--snapshot-id", "does-not-exist",
		"--json",
	}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("rollback --json of unknown snapshot exit code = %d, want 1; stderr = %s", code, stderr.String())
	}
	if stderr.Len() != 0 {
		t.Fatalf("rollback --json must not write to stderr on a handled failure, got: %s", stderr.String())
	}
	env := decodeSingleJSONDoc(t, stdout.Bytes())
	if env.Command != "rollback" || env.ExitCode != 1 || env.Status != "refused" || env.Error == nil {
		t.Fatalf("unexpected envelope: %+v", env)
	}
}

func TestNonJSONOutputUnchanged(t *testing.T) {
	procRoot := t.TempDir()
	var stdout, stderr bytes.Buffer
	code := run([]string{"scan", "--proc-root", procRoot, "--state-dir", t.TempDir()}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("scan exit code = %d, stderr = %s", code, stderr.String())
	}
	var out map[string]interface{}
	if err := json.Unmarshal(stdout.Bytes(), &out); err != nil {
		t.Fatalf("scan output is not valid JSON: %v\noutput: %s", err, stdout.String())
	}
	if _, ok := out["schema_version"]; ok {
		t.Fatalf("non-JSON-flag scan output must not use the --json envelope shape: %s", stdout.String())
	}
	if _, ok := out["Inventory"]; !ok {
		t.Fatalf("non-JSON-flag scan output must keep its original shape (inventory.ScanResult): %s", stdout.String())
	}
}

// fakeNginxDualBehaviorScript writes a fake nginx binary at dir/sbin/nginx
// that succeeds for a preflight check ("-t" as argv[1]) but behaves
// according to otherExit/otherStderr for every other invocation (stop via
// directNginxStop is skipped entirely when no pidfile exists, so in
// practice this only ever fires for "start").
func fakeNginxDualBehaviorScript(t *testing.T, dir string, otherExit int, otherStderr string) {
	t.Helper()
	sbin := filepath.Join(dir, "sbin")
	if err := os.MkdirAll(sbin, 0o755); err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\n" +
		"if [ \"$1\" = \"-t\" ]; then\n  exit 0\nfi\n"
	if otherStderr != "" {
		script += "echo '" + otherStderr + "' >&2\n"
	}
	script += "exit " + string(rune('0'+otherExit)) + "\n"
	if err := os.WriteFile(filepath.Join(sbin, "nginx"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
}

// nginxApplySetup builds a common nginx "direct" runner_mode fixture: a
// symlink at <dir>/nginx/current pointing at an existing old version
// directory, a not-yet-existing new version directory (the caller must
// populate <dir>/nginx/versions/<newVersion>/sbin/nginx itself, e.g. via
// fakeNginxDualBehaviorScript), and a log-pattern-only healthcheck file
// (which, with no HTTP healthcheck configured, is healthy as soon as it's
// observed to exist — letting a successful restart pass its healthcheck
// without a real listening nginx).
func nginxApplySetup(t *testing.T, oldExit int) (dir, mPath, pPath, stateDir string) {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	nginxRoot := filepath.Join(dir, "nginx")
	symlinkPath := filepath.Join(nginxRoot, "current")
	if err := os.MkdirAll(filepath.Dir(symlinkPath), 0o755); err != nil {
		t.Fatal(err)
	}
	oldVersionDir := filepath.Join(nginxRoot, "versions", "1.24.0")
	fakeNginxDualBehaviorScript(t, oldVersionDir, oldExit, "old version start failed")
	if err := os.Symlink(oldVersionDir, symlinkPath); err != nil {
		t.Fatal(err)
	}

	nginxEtc := filepath.Join(dir, "etc")
	logDir := filepath.Join(dir, "logs")
	if err := os.MkdirAll(nginxEtc, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(logDir, 0o755); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(logDir, "access.log")
	writeFile(t, logPath, []byte{})

	newVersion := "1.26.0"
	fakeNginxDualBehaviorScript(t, filepath.Join(nginxRoot, "versions", newVersion), 1, "new version start failed")

	payload := spec.ManifestPayload{
		TaskID:      "task-nginx-rollback",
		Target:      spec.TargetNginx,
		SymlinkPath: symlinkPath,
		ServiceName: "nginx-demo",
		RunnerMode:  spec.RunnerModeDirect,
		NginxPrefix: nginxEtc,
		NginxConf:   filepath.Join(nginxEtc, "nginx.conf"),
		Artifact: spec.ArtifactSpec{
			Version: newVersion,
			URL:     "https://example.test/artifacts/nginx-" + newVersion + ".tar.gz",
			SHA256:  strings.Repeat("d", 64),
		},
		Healthcheck: spec.HealthcheckSpec{
			LogPattern: &spec.LogPatternHealthcheck{Path: logPath},
		},
		ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
	}

	manifestJSON, pubB64 := signedManifest(t, payload)
	mPath = filepath.Join(dir, "manifest.json")
	pPath = filepath.Join(dir, "key.pub")
	writeFile(t, mPath, manifestJSON)
	writeFile(t, pPath, pubB64)

	stateDir = filepath.Join(dir, "state")
	if err := os.MkdirAll(stateDir, 0o755); err != nil {
		t.Fatal(err)
	}
	return dir, mPath, pPath, stateDir
}

func TestJSONApplyAutoRollbackSuccessExit2(t *testing.T) {
	dir, mPath, pPath, stateDir := nginxApplySetup(t, 0) // old version's start succeeds, so rollback recovers

	var stdout, stderr bytes.Buffer
	code := runApply(context.Background(), []string{
		"--manifest", mPath,
		"--pubkey", pPath,
		"--state-dir", stateDir,
		"--allow-path", dir,
		"--json",
	}, &stdout, &stderr)
	if code != 2 {
		t.Fatalf("exit code = %d, want 2; stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
	env := decodeSingleJSONDoc(t, stdout.Bytes())
	if env.Status != "rolled_back" {
		t.Fatalf("unexpected status: %+v", env)
	}
	resultJSON, err := json.Marshal(env.Result)
	if err != nil {
		t.Fatal(err)
	}
	var ar spec.CLIApplyResult
	if err := json.Unmarshal(resultJSON, &ar); err != nil {
		t.Fatalf("decoding apply result: %v", err)
	}
	if !ar.AutoRollback.Triggered || !ar.AutoRollback.OK {
		t.Fatalf("expected a triggered, successful auto-rollback, got %+v", ar.AutoRollback)
	}
}

func TestJSONApplyAutoRollbackFailureExit3(t *testing.T) {
	dir, mPath, pPath, stateDir := nginxApplySetup(t, 1) // old version's start also fails: rollback cannot recover

	var stdout, stderr bytes.Buffer
	code := runApply(context.Background(), []string{
		"--manifest", mPath,
		"--pubkey", pPath,
		"--state-dir", stateDir,
		"--allow-path", dir,
		"--json",
	}, &stdout, &stderr)
	if code != 3 {
		t.Fatalf("exit code = %d, want 3; stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
	env := decodeSingleJSONDoc(t, stdout.Bytes())
	if env.Status != "critical" || env.Error == nil {
		t.Fatalf("unexpected envelope: %+v", env)
	}
	resultJSON, err := json.Marshal(env.Result)
	if err != nil {
		t.Fatal(err)
	}
	var ar spec.CLIApplyResult
	if err := json.Unmarshal(resultJSON, &ar); err != nil {
		t.Fatalf("decoding apply result: %v", err)
	}
	if !ar.AutoRollback.Triggered || ar.AutoRollback.OK {
		t.Fatalf("expected a triggered, failing auto-rollback, got %+v", ar.AutoRollback)
	}
	if !ar.InProgressState {
		t.Fatalf("expected in_progress_state=true after a rollback_failed apply, got %+v", ar)
	}
}
