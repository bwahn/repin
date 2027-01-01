package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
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
