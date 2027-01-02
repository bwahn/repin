package manifest

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bwahn/repin/pkg/spec"
)

// signManifest is test-only: production code (manifest.go) never signs,
// only verifies. It signs over CanonicalBytes, exactly as a verifier would
// re-derive it, and marshals the result through encoding/json (a separate
// path from CanonicalBytes) to also exercise "signer serializes however it
// likes, verifier still agrees" key-order independence implicitly.
func signManifest(t *testing.T, priv ed25519.PrivateKey, payload spec.ManifestPayload) []byte {
	t.Helper()
	canonical, err := CanonicalBytes(payload)
	if err != nil {
		t.Fatalf("CanonicalBytes: %v", err)
	}
	sig := ed25519.Sign(priv, canonical)
	m := spec.Manifest{
		ManifestPayload: payload,
		Signature:       base64.StdEncoding.EncodeToString(sig),
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	return raw
}

// testRoots resolves an AllowPaths-ready tomcat/java root pair under a
// fresh t.TempDir(). On macOS, t.TempDir() lives under /var, itself a
// symlink to /private/var; AllowPaths is passed through exactly as given
// (resolveAllowRoots resolves it internally the same way path fields are
// resolved), so this is not special-cased here.
func testRoots(t *testing.T) (tomcatRoot, javaRoot string) {
	t.Helper()
	tmp := t.TempDir()
	tomcatRoot = filepath.Join(tmp, "opt", "tomcat")
	javaRoot = filepath.Join(tmp, "opt", "java")
	if err := os.MkdirAll(tomcatRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(javaRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	return tomcatRoot, javaRoot
}

func fixedNow() time.Time {
	return time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
}

func validExpiry() string {
	return fixedNow().Add(time.Hour).Format(time.RFC3339)
}

func baseOptions(allowPaths []string) Options {
	return Options{
		AllowPaths: allowPaths,
		Now:        fixedNow,
	}
}

func validTomcatPayload(t *testing.T, tomcatRoot string) spec.ManifestPayload {
	t.Helper()
	symlinkPath := filepath.Join(tomcatRoot, "current")
	catalinaBase := filepath.Join(tomcatRoot, "base")
	if err := os.MkdirAll(symlinkPath, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(catalinaBase, 0o755); err != nil {
		t.Fatal(err)
	}
	return spec.ManifestPayload{
		TaskID:       "task-001",
		Target:       spec.TargetTomcat,
		SymlinkPath:  symlinkPath,
		CatalinaBase: catalinaBase,
		ServiceName:  "tomcat",
		RunnerMode:   spec.RunnerModeSystemd,
		Artifact: spec.ArtifactSpec{
			Version: "10.1.30",
			URL:     "https://example.test/artifacts/tomcat-10.1.30.tar.gz?token=abc&v=1",
			SHA256:  strings.Repeat("a", 64),
		},
		Healthcheck: spec.HealthcheckSpec{
			HTTP: &spec.HTTPHealthcheck{
				URL:            "http://127.0.0.1:8080/health",
				ExpectedStatus: 200,
				TimeoutSeconds: 30,
			},
			LogPattern: &spec.LogPatternHealthcheck{
				Path: filepath.Join(catalinaBase, "logs", "catalina.out"),
			},
		},
		FatalLogPatterns: []string{"BOOM"},
		ExpiresAt:        validExpiry(),
	}
}

func validJDKPayload(t *testing.T, javaRoot string) spec.ManifestPayload {
	t.Helper()
	symlinkPath := filepath.Join(javaRoot, "current")
	if err := os.MkdirAll(symlinkPath, 0o755); err != nil {
		t.Fatal(err)
	}
	return spec.ManifestPayload{
		TaskID:      "task-jdk-001",
		Target:      spec.TargetJDK,
		SymlinkPath: symlinkPath,
		ServiceName: "java@1",
		RunnerMode:  spec.RunnerModeSystemd,
		Artifact: spec.ArtifactSpec{
			Version: "21.0.1",
			URL:     "https://example.test/artifacts/jdk-21.0.1.tar.gz",
			SHA256:  strings.Repeat("b", 64),
		},
		Healthcheck: spec.HealthcheckSpec{
			LogPattern: &spec.LogPatternHealthcheck{
				Path: filepath.Join(javaRoot, "versions", "21.0.1", "install.log"),
			},
		},
		FatalLogPatterns: []string{"OutOfMemoryError"},
		ExpiresAt:        validExpiry(),
	}
}

func TestVerify_ValidTomcat(t *testing.T) {
	tomcatRoot, javaRoot := testRoots(t)
	pub, priv, _ := ed25519.GenerateKey(nil)
	payload := validTomcatPayload(t, tomcatRoot)

	raw := signManifest(t, priv, payload)
	m, err := Verify(raw, pub, baseOptions([]string{tomcatRoot, javaRoot}))
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if m.TaskID != payload.TaskID {
		t.Errorf("task_id = %q, want %q", m.TaskID, payload.TaskID)
	}

	canonical, err := CanonicalBytes(payload)
	if err != nil {
		t.Fatalf("CanonicalBytes: %v", err)
	}
	if !bytes.Contains(canonical, []byte("&v=1")) {
		t.Errorf("canonical bytes escaped '&': %s", canonical)
	}
	if bytes.Contains(canonical, []byte(`\u0026`)) {
		t.Errorf("canonical bytes HTML-escaped '&': %s", canonical)
	}
}

func TestVerify_ValidJDK(t *testing.T) {
	_, javaRoot := testRoots(t)
	pub, priv, _ := ed25519.GenerateKey(nil)
	payload := validJDKPayload(t, javaRoot)

	raw := signManifest(t, priv, payload)
	m, err := Verify(raw, pub, baseOptions([]string{javaRoot}))
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if m.CatalinaBase != "" {
		t.Errorf("catalina_base = %q, want empty for jdk target", m.CatalinaBase)
	}
}

func TestVerify_LocalArtifact(t *testing.T) {
	tmp := t.TempDir()
	_, javaRoot := testRoots(t)
	pub, priv, _ := ed25519.GenerateKey(nil)

	payload := validJDKPayload(t, javaRoot)
	payload.Artifact = spec.ArtifactSpec{
		Version:   "21.0.1",
		LocalPath: filepath.Join(tmp, "incoming", "jdk-21.0.1.tar.gz"),
		SHA256:    strings.Repeat("c", 64),
	}
	raw := signManifest(t, priv, payload)

	t.Run("rejected without AllowLocalArtifact", func(t *testing.T) {
		opts := baseOptions([]string{javaRoot})
		if _, err := Verify(raw, pub, opts); err == nil {
			t.Fatal("expected error, got nil")
		}
	})

	t.Run("accepted with AllowLocalArtifact", func(t *testing.T) {
		opts := baseOptions([]string{javaRoot})
		opts.AllowLocalArtifact = true
		if _, err := Verify(raw, pub, opts); err != nil {
			t.Fatalf("Verify: %v", err)
		}
	})
}

func TestVerify_TamperedPayload(t *testing.T) {
	tomcatRoot, javaRoot := testRoots(t)
	pub, priv, _ := ed25519.GenerateKey(nil)
	payload := validTomcatPayload(t, tomcatRoot)
	raw := signManifest(t, priv, payload)

	tampered := bytes.Replace(raw, []byte("10.1.30"), []byte("10.1.31"), 1)
	if bytes.Equal(tampered, raw) {
		t.Fatal("tamper did not change raw bytes")
	}

	_, err := Verify(tampered, pub, baseOptions([]string{tomcatRoot, javaRoot}))
	if err == nil {
		t.Fatal("expected signature verification to fail")
	}
}

func TestVerify_WrongPublicKey(t *testing.T) {
	tomcatRoot, javaRoot := testRoots(t)
	_, priv, _ := ed25519.GenerateKey(nil)
	otherPub, _, _ := ed25519.GenerateKey(nil)
	payload := validTomcatPayload(t, tomcatRoot)
	raw := signManifest(t, priv, payload)

	_, err := Verify(raw, otherPub, baseOptions([]string{tomcatRoot, javaRoot}))
	if err == nil {
		t.Fatal("expected error for wrong public key")
	}
}

func TestVerify_WrongPublicKeyLength(t *testing.T) {
	tomcatRoot, javaRoot := testRoots(t)
	_, priv, _ := ed25519.GenerateKey(nil)
	payload := validTomcatPayload(t, tomcatRoot)
	raw := signManifest(t, priv, payload)

	shortPub := ed25519.PublicKey([]byte{1, 2, 3})
	_, err := Verify(raw, shortPub, baseOptions([]string{tomcatRoot, javaRoot}))
	if err == nil {
		t.Fatal("expected error for wrong-length public key, got nil (must not panic either)")
	}
}

func TestVerify_MalformedSignature(t *testing.T) {
	tomcatRoot, javaRoot := testRoots(t)
	pub, priv, _ := ed25519.GenerateKey(nil)
	payload := validTomcatPayload(t, tomcatRoot)

	tests := []struct {
		name string
		sig  string
	}{
		{"not base64", "!!!not-base64!!!"},
		{"whitespace inside base64", "AAAA\nBBBB" + strings.Repeat("A", 80)},
		{"wrong length after decode", base64.StdEncoding.EncodeToString([]byte("too-short"))},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			raw := signManifest(t, priv, payload)
			var m map[string]json.RawMessage
			if err := json.Unmarshal(raw, &m); err != nil {
				t.Fatal(err)
			}
			sigJSON, _ := json.Marshal(tc.sig)
			m["signature"] = sigJSON
			tampered, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := Verify(tampered, pub, baseOptions([]string{tomcatRoot, javaRoot})); err == nil {
				t.Fatal("expected error, got nil")
			}
		})
	}
}

func TestVerify_KeyOrderAndWhitespaceVariation(t *testing.T) {
	_, javaRoot := testRoots(t)
	pub, priv, _ := ed25519.GenerateKey(nil)
	payload := validJDKPayload(t, javaRoot)
	raw := signManifest(t, priv, payload)

	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}

	order := []string{"signature", "expires_at", "fatal_log_patterns", "healthcheck", "artifact", "runner_mode", "service_name", "symlink_path", "target", "task_id"}
	var b strings.Builder
	b.WriteString("{\n")
	first := true
	for _, k := range order {
		v, ok := fields[k]
		if !ok {
			continue
		}
		if !first {
			b.WriteString(",\n")
		}
		first = false
		fmt.Fprintf(&b, "   %q   :    %s", k, string(v))
	}
	b.WriteString("\n}\n")
	reordered := []byte(b.String())

	if _, err := Verify(reordered, pub, baseOptions([]string{javaRoot})); err != nil {
		t.Fatalf("Verify with reordered/whitespace JSON: %v", err)
	}
}

func TestVerify_Expiry(t *testing.T) {
	tomcatRoot, javaRoot := testRoots(t)
	pub, priv, _ := ed25519.GenerateKey(nil)

	tests := []struct {
		name      string
		expiresAt string
		wantErr   bool
	}{
		{"future, valid", fixedNow().Add(time.Hour).Format(time.RFC3339), false},
		{"exactly now, expired", fixedNow().Format(time.RFC3339), true},
		{"past, expired", fixedNow().Add(-time.Hour).Format(time.RFC3339), true},
		{"non-UTC offset rejected", fixedNow().Add(time.Hour).In(time.FixedZone("JST", 9*3600)).Format(time.RFC3339), true},
		{"invalid timestamp", "not-a-timestamp", true},
		{"empty", "", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			payload := validTomcatPayload(t, tomcatRoot)
			payload.ExpiresAt = tc.expiresAt
			raw := signManifest(t, priv, payload)
			_, err := Verify(raw, pub, baseOptions([]string{tomcatRoot, javaRoot}))
			if tc.wantErr && err == nil {
				t.Fatal("expected error, got nil")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestVerify_UnknownField(t *testing.T) {
	tomcatRoot, javaRoot := testRoots(t)
	pub, priv, _ := ed25519.GenerateKey(nil)
	payload := validTomcatPayload(t, tomcatRoot)
	raw := signManifest(t, priv, payload)

	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	m["extra_field"] = json.RawMessage(`"x"`)
	tampered, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := Verify(tampered, pub, baseOptions([]string{tomcatRoot, javaRoot})); err == nil {
		t.Fatal("expected error for unknown field, got nil")
	}
}

func TestVerify_NonExactCaseField(t *testing.T) {
	tomcatRoot, javaRoot := testRoots(t)
	pub, priv, _ := ed25519.GenerateKey(nil)
	payload := validTomcatPayload(t, tomcatRoot)
	raw := signManifest(t, priv, payload)

	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	m["Task_ID"] = m["task_id"]
	delete(m, "task_id")
	tampered, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := Verify(tampered, pub, baseOptions([]string{tomcatRoot, javaRoot})); err == nil {
		t.Fatal("expected error for non-exact-case field, got nil")
	}
}

func TestVerify_TrailingGarbage(t *testing.T) {
	tomcatRoot, javaRoot := testRoots(t)
	pub, priv, _ := ed25519.GenerateKey(nil)
	payload := validTomcatPayload(t, tomcatRoot)
	raw := signManifest(t, priv, payload)

	tampered := append(append([]byte{}, raw...), []byte(`{}`)...)
	if _, err := Verify(tampered, pub, baseOptions([]string{tomcatRoot, javaRoot})); err == nil {
		t.Fatal("expected error for trailing garbage, got nil")
	}
}

func TestVerify_DuplicateKey(t *testing.T) {
	tomcatRoot, javaRoot := testRoots(t)
	pub, priv, _ := ed25519.GenerateKey(nil)
	payload := validTomcatPayload(t, tomcatRoot)
	raw := signManifest(t, priv, payload)

	// Insert a duplicate "task_id" key by raw string surgery: map-based
	// round-tripping cannot produce a duplicate key.
	marker := `"task_id":`
	idx := bytes.Index(raw, []byte(marker))
	if idx < 0 {
		t.Fatal(`"task_id": not found in raw manifest`)
	}
	dup := []byte(`"task_id":"duplicate-value",`)
	tampered := append(append([]byte{}, raw[:idx]...), append(dup, raw[idx:]...)...)

	if _, err := Verify(tampered, pub, baseOptions([]string{tomcatRoot, javaRoot})); err == nil {
		t.Fatal("expected error for duplicate JSON key, got nil")
	}
}

func TestVerify_OversizedManifest(t *testing.T) {
	tomcatRoot, javaRoot := testRoots(t)
	pub, _, _ := ed25519.GenerateKey(nil)

	oversized := bytes.Repeat([]byte("a"), MaxManifestBytes+1)
	if _, err := Verify(oversized, pub, baseOptions([]string{tomcatRoot, javaRoot})); err == nil {
		t.Fatal("expected error for oversized manifest, got nil")
	}
}

func TestVerify_PathValidation(t *testing.T) {
	tomcatRoot, javaRoot := testRoots(t)
	pub, priv, _ := ed25519.GenerateKey(nil)

	sign := func(p spec.ManifestPayload) []byte { return signManifest(t, priv, p) }
	opts := baseOptions([]string{tomcatRoot, javaRoot})

	t.Run("symlink_path traversal", func(t *testing.T) {
		p := validTomcatPayload(t, tomcatRoot)
		// Built by string concatenation, not filepath.Join, because Join
		// would lexically collapse the ".." before it ever reaches
		// hasDotDotSegment.
		p.SymlinkPath = tomcatRoot + "/current/../../etc/passwd"
		if _, err := Verify(sign(p), pub, opts); err == nil {
			t.Fatal("expected error, got nil")
		}
	})

	t.Run("prefix collision, not contained", func(t *testing.T) {
		p := validTomcatPayload(t, tomcatRoot)
		evilRoot := tomcatRoot + "-evil"
		if err := os.MkdirAll(filepath.Join(evilRoot, "current"), 0o755); err != nil {
			t.Fatal(err)
		}
		p.SymlinkPath = filepath.Join(evilRoot, "current")
		if _, err := Verify(sign(p), pub, opts); err == nil {
			t.Fatal("expected error, got nil")
		}
	})

	t.Run("symlink_path equals catalina_base", func(t *testing.T) {
		p := validTomcatPayload(t, tomcatRoot)
		p.CatalinaBase = p.SymlinkPath
		if _, err := Verify(sign(p), pub, opts); err == nil {
			t.Fatal("expected error, got nil")
		}
	})

	t.Run("symlink escapes allowlist", func(t *testing.T) {
		p := validTomcatPayload(t, tomcatRoot)
		outside := filepath.Join(filepath.Dir(tomcatRoot), "outside")
		if err := os.MkdirAll(outside, 0o755); err != nil {
			t.Fatal(err)
		}
		escaping := filepath.Join(tomcatRoot, "escaping-link")
		if err := os.Symlink(outside, escaping); err != nil {
			t.Fatal(err)
		}
		p.SymlinkPath = escaping
		if _, err := Verify(sign(p), pub, opts); err == nil {
			t.Fatal("expected error, got nil")
		}
	})

	t.Run("log_pattern.path does not exist yet inside allowlisted dir", func(t *testing.T) {
		p := validTomcatPayload(t, tomcatRoot)
		p.Healthcheck.LogPattern.Path = filepath.Join(p.CatalinaBase, "logs", "not-yet-created", "catalina.out")
		if _, err := Verify(sign(p), pub, opts); err != nil {
			t.Fatalf("unexpected error for not-yet-existing, allowlisted log path: %v", err)
		}
	})

	t.Run("log_pattern.path escapes to a non-allowlisted parent", func(t *testing.T) {
		p := validTomcatPayload(t, tomcatRoot)
		p.Healthcheck.LogPattern.Path = filepath.Join(filepath.Dir(tomcatRoot), "elsewhere", "not-yet-created", "catalina.out")
		if _, err := Verify(sign(p), pub, opts); err == nil {
			t.Fatal("expected error, got nil")
		}
	})
}

func TestVerify_FieldValidation(t *testing.T) {
	tomcatRoot, javaRoot := testRoots(t)
	pub, priv, _ := ed25519.GenerateKey(nil)
	sign := func(p spec.ManifestPayload) []byte { return signManifest(t, priv, p) }
	opts := baseOptions([]string{tomcatRoot, javaRoot})

	versions := []string{".", "..", "1.0/../2.0", "a/b", ""}
	for _, v := range versions {
		t.Run("artifact.version "+v, func(t *testing.T) {
			p := validTomcatPayload(t, tomcatRoot)
			p.Artifact.Version = v
			if _, err := Verify(sign(p), pub, opts); err == nil {
				t.Fatalf("expected error for version %q, got nil", v)
			}
		})
	}

	shas := []string{strings.Repeat("A", 64), strings.Repeat("a", 63), strings.Repeat("a", 65), ""}
	for _, sha := range shas {
		t.Run(fmt.Sprintf("artifact.sha256 %q", sha), func(t *testing.T) {
			p := validTomcatPayload(t, tomcatRoot)
			p.Artifact.SHA256 = sha
			if _, err := Verify(sign(p), pub, opts); err == nil {
				t.Fatalf("expected error for sha256 %q, got nil", sha)
			}
		})
	}

	t.Run("artifact.url and local_path both set", func(t *testing.T) {
		p := validTomcatPayload(t, tomcatRoot)
		p.Artifact.LocalPath = "/var/lib/repin/incoming/x.tar.gz"
		if _, err := Verify(sign(p), pub, opts); err == nil {
			t.Fatal("expected error, got nil")
		}
	})

	t.Run("artifact neither url nor local_path", func(t *testing.T) {
		p := validTomcatPayload(t, tomcatRoot)
		p.Artifact.URL = ""
		if _, err := Verify(sign(p), pub, opts); err == nil {
			t.Fatal("expected error, got nil")
		}
	})

	t.Run("artifact.url http rejected", func(t *testing.T) {
		p := validTomcatPayload(t, tomcatRoot)
		p.Artifact.URL = "http://example.test/artifacts/tomcat.tar.gz"
		if _, err := Verify(sign(p), pub, opts); err == nil {
			t.Fatal("expected error, got nil")
		}
	})

	serviceNames := []string{"-tomcat", "tomcat;rm -rf /", "tomcat service", ""}
	for _, sn := range serviceNames {
		t.Run(fmt.Sprintf("service_name %q", sn), func(t *testing.T) {
			p := validTomcatPayload(t, tomcatRoot)
			p.ServiceName = sn
			if _, err := Verify(sign(p), pub, opts); err == nil {
				t.Fatalf("expected error for service_name %q, got nil", sn)
			}
		})
	}

	t.Run("invalid runner_mode", func(t *testing.T) {
		p := validTomcatPayload(t, tomcatRoot)
		p.RunnerMode = spec.RunnerMode("shell")
		if _, err := Verify(sign(p), pub, opts); err == nil {
			t.Fatal("expected error, got nil")
		}
	})

	t.Run("invalid target", func(t *testing.T) {
		p := validTomcatPayload(t, tomcatRoot)
		p.Target = spec.TargetKind("windows")
		if _, err := Verify(sign(p), pub, opts); err == nil {
			t.Fatal("expected error, got nil")
		}
	})
}

func TestVerify_HealthcheckSSRF(t *testing.T) {
	tomcatRoot, javaRoot := testRoots(t)
	pub, priv, _ := ed25519.GenerateKey(nil)
	sign := func(p spec.ManifestPayload) []byte { return signManifest(t, priv, p) }
	opts := baseOptions([]string{tomcatRoot, javaRoot})

	tests := []struct {
		name    string
		url     string
		wantErr bool
	}{
		{"public host rejected", "http://evil.com/health", true},
		{"loopback-prefixed public host rejected", "http://127.0.0.1.evil.com/health", true},
		{"userinfo trap rejected", "http://localhost@evil.com/health", true},
		{"ipv6 loopback allowed", "http://[::1]:8080/health", false},
		{"ipv4 loopback allowed", "http://127.0.0.1:8081/health", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := validTomcatPayload(t, tomcatRoot)
			p.Healthcheck.HTTP.URL = tc.url
			_, err := Verify(sign(p), pub, opts)
			if tc.wantErr && err == nil {
				t.Fatal("expected error, got nil")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestVerify_FatalLogPatterns(t *testing.T) {
	tomcatRoot, javaRoot := testRoots(t)
	pub, priv, _ := ed25519.GenerateKey(nil)
	sign := func(p spec.ManifestPayload) []byte { return signManifest(t, priv, p) }

	t.Run("exceeds max count", func(t *testing.T) {
		p := validTomcatPayload(t, tomcatRoot)
		p.FatalLogPatterns = []string{"a", "b", "c"}
		opts := baseOptions([]string{tomcatRoot, javaRoot})
		opts.MaxFatalPatterns = 2
		if _, err := Verify(sign(p), pub, opts); err == nil {
			t.Fatal("expected error, got nil")
		}
	})

	t.Run("exceeds max length", func(t *testing.T) {
		p := validTomcatPayload(t, tomcatRoot)
		p.FatalLogPatterns = []string{"toolongentry"}
		opts := baseOptions([]string{tomcatRoot, javaRoot})
		opts.MaxFatalPatternLen = 5
		if _, err := Verify(sign(p), pub, opts); err == nil {
			t.Fatal("expected error, got nil")
		}
	})

	t.Run("empty entry", func(t *testing.T) {
		p := validTomcatPayload(t, tomcatRoot)
		p.FatalLogPatterns = []string{""}
		opts := baseOptions([]string{tomcatRoot, javaRoot})
		if _, err := Verify(sign(p), pub, opts); err == nil {
			t.Fatal("expected error, got nil")
		}
	})

	t.Run("control char / newline", func(t *testing.T) {
		p := validTomcatPayload(t, tomcatRoot)
		p.FatalLogPatterns = []string{"bad\nentry"}
		opts := baseOptions([]string{tomcatRoot, javaRoot})
		if _, err := Verify(sign(p), pub, opts); err == nil {
			t.Fatal("expected error, got nil")
		}
	})
}

// nginxRoot resolves an AllowPaths-ready nginx root under a fresh
// t.TempDir(), mirroring testRoots for tomcat/jdk.
func nginxRoot(t *testing.T) string {
	t.Helper()
	tmp := t.TempDir()
	root := filepath.Join(tmp, "opt", "nginx")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	return root
}

func validNginxPayload(t *testing.T, root string, mode spec.RunnerMode) spec.ManifestPayload {
	t.Helper()
	symlinkPath := filepath.Join(root, "current")
	prefix := filepath.Join(root, "etc")
	if err := os.MkdirAll(symlinkPath, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(prefix, 0o755); err != nil {
		t.Fatal(err)
	}
	p := spec.ManifestPayload{
		TaskID:      "task-nginx-001",
		Target:      spec.TargetNginx,
		SymlinkPath: symlinkPath,
		ServiceName: "nginx",
		RunnerMode:  mode,
		NginxPrefix: prefix,
		NginxConf:   filepath.Join(prefix, "nginx.conf"),
		Artifact: spec.ArtifactSpec{
			Version: "1.25.3",
			URL:     "https://example.test/artifacts/nginx-1.25.3.tar.gz",
			SHA256:  strings.Repeat("c", 64),
		},
		Healthcheck: spec.HealthcheckSpec{
			HTTP: &spec.HTTPHealthcheck{
				URL:            "http://127.0.0.1:8083/health",
				ExpectedStatus: 200,
				TimeoutSeconds: 30,
			},
		},
		FatalLogPatterns: []string{"emerg"},
		ExpiresAt:        validExpiry(),
	}
	if mode == spec.RunnerModeSystemd {
		p.SystemdUnit = "repin-demo-nginx.service"
	}
	return p
}

func TestVerify_ValidNginxDirect(t *testing.T) {
	root := nginxRoot(t)
	pub, priv, _ := ed25519.GenerateKey(nil)
	p := validNginxPayload(t, root, spec.RunnerModeDirect)
	raw := signManifest(t, priv, p)

	m, err := Verify(raw, pub, baseOptions([]string{root}))
	if err != nil {
		t.Fatalf("Verify: unexpected error: %v", err)
	}
	if m.Target != spec.TargetNginx || m.RunnerMode != spec.RunnerModeDirect {
		t.Fatalf("unexpected manifest: %+v", m)
	}
}

func TestVerify_ValidNginxSystemd(t *testing.T) {
	root := nginxRoot(t)
	pub, priv, _ := ed25519.GenerateKey(nil)
	p := validNginxPayload(t, root, spec.RunnerModeSystemd)
	raw := signManifest(t, priv, p)

	m, err := Verify(raw, pub, baseOptions([]string{root}))
	if err != nil {
		t.Fatalf("Verify: unexpected error: %v", err)
	}
	if m.SystemdUnit != "repin-demo-nginx.service" {
		t.Fatalf("SystemdUnit = %q", m.SystemdUnit)
	}
}

func TestVerify_NginxDefaultAllowPaths(t *testing.T) {
	// With AllowPaths left nil, validatePayload must consult the nginx
	// adapter's own defaults (/opt/nginx, /var/lib/nginx, /var/log/nginx)
	// for a nginx-target payload, not tomcat's — checked directly against
	// the unexported helper since /opt is not writable in this sandbox.
	got := defaultAllowPathsForTarget(spec.TargetNginx)
	want := []string{"/opt/nginx", "/var/lib/nginx", "/var/log/nginx"}
	if len(got) != len(want) {
		t.Fatalf("defaultAllowPathsForTarget(nginx) = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("defaultAllowPathsForTarget(nginx) = %v, want %v", got, want)
		}
	}
}

func TestVerify_NginxCrossTargetRunnerModeRejected(t *testing.T) {
	tomcatRoot, _ := testRoots(t)
	pub, priv, _ := ed25519.GenerateKey(nil)

	t.Run("tomcat + direct", func(t *testing.T) {
		p := validTomcatPayload(t, tomcatRoot)
		p.RunnerMode = spec.RunnerModeDirect
		raw := signManifest(t, priv, p)
		if _, err := Verify(raw, pub, baseOptions([]string{tomcatRoot})); err == nil {
			t.Fatal("expected error, got nil")
		}
	})

	root := nginxRoot(t)
	t.Run("nginx + catalina", func(t *testing.T) {
		p := validNginxPayload(t, root, spec.RunnerModeDirect)
		p.RunnerMode = spec.RunnerModeCatalina
		raw := signManifest(t, priv, p)
		if _, err := Verify(raw, pub, baseOptions([]string{root})); err == nil {
			t.Fatal("expected error, got nil")
		}
	})
}

func TestVerify_NginxFieldValidation(t *testing.T) {
	root := nginxRoot(t)
	pub, priv, _ := ed25519.GenerateKey(nil)
	sign := func(p spec.ManifestPayload) []byte { return signManifest(t, priv, p) }
	opts := baseOptions([]string{root})

	t.Run("missing nginx_prefix", func(t *testing.T) {
		p := validNginxPayload(t, root, spec.RunnerModeDirect)
		p.NginxPrefix = ""
		if _, err := Verify(sign(p), pub, opts); err == nil {
			t.Fatal("expected error, got nil")
		}
	})

	t.Run("missing nginx_conf", func(t *testing.T) {
		p := validNginxPayload(t, root, spec.RunnerModeDirect)
		p.NginxConf = ""
		if _, err := Verify(sign(p), pub, opts); err == nil {
			t.Fatal("expected error, got nil")
		}
	})

	t.Run("leading dash nginx_prefix", func(t *testing.T) {
		p := validNginxPayload(t, root, spec.RunnerModeDirect)
		p.NginxPrefix = "-rf"
		if _, err := Verify(sign(p), pub, opts); err == nil {
			t.Fatal("expected error, got nil")
		}
	})

	t.Run("nginx_prefix outside allowlist", func(t *testing.T) {
		p := validNginxPayload(t, root, spec.RunnerModeDirect)
		p.NginxPrefix = "/etc/evil"
		if _, err := Verify(sign(p), pub, opts); err == nil {
			t.Fatal("expected error, got nil")
		}
	})

	t.Run("systemd requires systemd_unit", func(t *testing.T) {
		p := validNginxPayload(t, root, spec.RunnerModeSystemd)
		p.SystemdUnit = ""
		if _, err := Verify(sign(p), pub, opts); err == nil {
			t.Fatal("expected error, got nil")
		}
	})

	t.Run("direct forbids systemd_unit", func(t *testing.T) {
		p := validNginxPayload(t, root, spec.RunnerModeDirect)
		p.SystemdUnit = "nginx.service"
		if _, err := Verify(sign(p), pub, opts); err == nil {
			t.Fatal("expected error, got nil")
		}
	})

	t.Run("catalina_base forbidden for nginx", func(t *testing.T) {
		p := validNginxPayload(t, root, spec.RunnerModeDirect)
		p.CatalinaBase = root
		if _, err := Verify(sign(p), pub, opts); err == nil {
			t.Fatal("expected error, got nil")
		}
	})

	t.Run("nginx fields forbidden for tomcat", func(t *testing.T) {
		tomcatRoot, _ := testRoots(t)
		p := validTomcatPayload(t, tomcatRoot)
		p.NginxPrefix = "/opt/nginx/etc"
		raw := signManifest(t, priv, p)
		if _, err := Verify(raw, pub, baseOptions([]string{tomcatRoot})); err == nil {
			t.Fatal("expected error, got nil")
		}
	})

	t.Run("unknown field rejected for nginx manifest too", func(t *testing.T) {
		p := validNginxPayload(t, root, spec.RunnerModeDirect)
		raw := sign(p)
		var generic map[string]interface{}
		if err := json.Unmarshal(raw, &generic); err != nil {
			t.Fatal(err)
		}
		generic["unexpected_field"] = "x"
		tampered, err := json.Marshal(generic)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Verify(tampered, pub, opts); err == nil {
			t.Fatal("expected error for unknown field, got nil")
		}
	})
}

// apacheRoot resolves an AllowPaths-ready apache root under a fresh
// t.TempDir(), mirroring nginxRoot.
func apacheRoot(t *testing.T) string {
	t.Helper()
	tmp := t.TempDir()
	root := filepath.Join(tmp, "opt", "apache")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	return root
}

func validApachePayload(t *testing.T, root string, mode spec.RunnerMode) spec.ManifestPayload {
	t.Helper()
	symlinkPath := filepath.Join(root, "current")
	serverRoot := filepath.Join(root, "etc")
	if err := os.MkdirAll(symlinkPath, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(serverRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	p := spec.ManifestPayload{
		TaskID:           "task-apache-001",
		Target:           spec.TargetApache,
		SymlinkPath:      symlinkPath,
		ServiceName:      "apache",
		RunnerMode:       mode,
		ApacheServerRoot: serverRoot,
		ApacheConf:       filepath.Join(serverRoot, "httpd.conf"),
		Artifact: spec.ArtifactSpec{
			Version: "2.4.58",
			URL:     "https://example.test/artifacts/httpd-2.4.58.tar.gz",
			SHA256:  strings.Repeat("d", 64),
		},
		Healthcheck: spec.HealthcheckSpec{
			HTTP: &spec.HTTPHealthcheck{
				URL:            "http://127.0.0.1:8085/health",
				ExpectedStatus: 200,
				TimeoutSeconds: 30,
			},
		},
		FatalLogPatterns: []string{"emerg"},
		ExpiresAt:        validExpiry(),
	}
	if mode == spec.RunnerModeSystemd {
		p.SystemdUnit = "repin-demo-apache.service"
	}
	return p
}

func TestVerify_ValidApacheDirect(t *testing.T) {
	root := apacheRoot(t)
	pub, priv, _ := ed25519.GenerateKey(nil)
	p := validApachePayload(t, root, spec.RunnerModeDirect)
	raw := signManifest(t, priv, p)

	m, err := Verify(raw, pub, baseOptions([]string{root}))
	if err != nil {
		t.Fatalf("Verify: unexpected error: %v", err)
	}
	if m.Target != spec.TargetApache || m.RunnerMode != spec.RunnerModeDirect {
		t.Fatalf("unexpected manifest: %+v", m)
	}
}

func TestVerify_ValidApacheSystemd(t *testing.T) {
	root := apacheRoot(t)
	pub, priv, _ := ed25519.GenerateKey(nil)
	p := validApachePayload(t, root, spec.RunnerModeSystemd)
	raw := signManifest(t, priv, p)

	m, err := Verify(raw, pub, baseOptions([]string{root}))
	if err != nil {
		t.Fatalf("Verify: unexpected error: %v", err)
	}
	if m.SystemdUnit != "repin-demo-apache.service" {
		t.Fatalf("SystemdUnit = %q", m.SystemdUnit)
	}
}

func TestVerify_ApacheDefaultAllowPaths(t *testing.T) {
	got := defaultAllowPathsForTarget(spec.TargetApache)
	want := []string{"/opt/apache", "/var/lib/apache", "/var/log/apache"}
	if len(got) != len(want) {
		t.Fatalf("defaultAllowPathsForTarget(apache) = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("defaultAllowPathsForTarget(apache) = %v, want %v", got, want)
		}
	}
}

func TestVerify_ApacheCrossTargetRunnerModeRejected(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	root := apacheRoot(t)

	t.Run("apache + catalina", func(t *testing.T) {
		p := validApachePayload(t, root, spec.RunnerModeDirect)
		p.RunnerMode = spec.RunnerModeCatalina
		raw := signManifest(t, priv, p)
		if _, err := Verify(raw, pub, baseOptions([]string{root})); err == nil {
			t.Fatal("expected error, got nil")
		}
	})

	tomcatRoot, _ := testRoots(t)
	t.Run("tomcat + direct", func(t *testing.T) {
		p := validTomcatPayload(t, tomcatRoot)
		p.RunnerMode = spec.RunnerModeDirect
		raw := signManifest(t, priv, p)
		if _, err := Verify(raw, pub, baseOptions([]string{tomcatRoot})); err == nil {
			t.Fatal("expected error, got nil")
		}
	})
}

func TestVerify_ApacheFieldValidation(t *testing.T) {
	root := apacheRoot(t)
	pub, priv, _ := ed25519.GenerateKey(nil)
	sign := func(p spec.ManifestPayload) []byte { return signManifest(t, priv, p) }
	opts := baseOptions([]string{root})

	t.Run("missing apache_server_root", func(t *testing.T) {
		p := validApachePayload(t, root, spec.RunnerModeDirect)
		p.ApacheServerRoot = ""
		if _, err := Verify(sign(p), pub, opts); err == nil {
			t.Fatal("expected error, got nil")
		}
	})

	t.Run("missing apache_conf", func(t *testing.T) {
		p := validApachePayload(t, root, spec.RunnerModeDirect)
		p.ApacheConf = ""
		if _, err := Verify(sign(p), pub, opts); err == nil {
			t.Fatal("expected error, got nil")
		}
	})

	t.Run("leading dash apache_server_root", func(t *testing.T) {
		p := validApachePayload(t, root, spec.RunnerModeDirect)
		p.ApacheServerRoot = "-rf"
		if _, err := Verify(sign(p), pub, opts); err == nil {
			t.Fatal("expected error, got nil")
		}
	})

	t.Run("apache_server_root outside allowlist", func(t *testing.T) {
		p := validApachePayload(t, root, spec.RunnerModeDirect)
		p.ApacheServerRoot = "/etc/evil"
		if _, err := Verify(sign(p), pub, opts); err == nil {
			t.Fatal("expected error, got nil")
		}
	})

	t.Run("systemd requires systemd_unit", func(t *testing.T) {
		p := validApachePayload(t, root, spec.RunnerModeSystemd)
		p.SystemdUnit = ""
		if _, err := Verify(sign(p), pub, opts); err == nil {
			t.Fatal("expected error, got nil")
		}
	})

	t.Run("direct forbids systemd_unit", func(t *testing.T) {
		p := validApachePayload(t, root, spec.RunnerModeDirect)
		p.SystemdUnit = "httpd.service"
		if _, err := Verify(sign(p), pub, opts); err == nil {
			t.Fatal("expected error, got nil")
		}
	})

	t.Run("catalina_base forbidden for apache", func(t *testing.T) {
		p := validApachePayload(t, root, spec.RunnerModeDirect)
		p.CatalinaBase = root
		if _, err := Verify(sign(p), pub, opts); err == nil {
			t.Fatal("expected error, got nil")
		}
	})

	t.Run("nginx fields forbidden for apache", func(t *testing.T) {
		p := validApachePayload(t, root, spec.RunnerModeDirect)
		p.NginxPrefix = "/opt/nginx/etc"
		if _, err := Verify(sign(p), pub, opts); err == nil {
			t.Fatal("expected error, got nil")
		}
	})

	t.Run("apache fields forbidden for nginx", func(t *testing.T) {
		nRoot := nginxRoot(t)
		p := validNginxPayload(t, nRoot, spec.RunnerModeDirect)
		p.ApacheServerRoot = "/opt/apache/etc"
		raw := signManifest(t, priv, p)
		if _, err := Verify(raw, pub, baseOptions([]string{nRoot})); err == nil {
			t.Fatal("expected error, got nil")
		}
	})

	t.Run("apache fields forbidden for tomcat", func(t *testing.T) {
		tomcatRoot, _ := testRoots(t)
		p := validTomcatPayload(t, tomcatRoot)
		p.ApacheServerRoot = "/opt/apache/etc"
		raw := signManifest(t, priv, p)
		if _, err := Verify(raw, pub, baseOptions([]string{tomcatRoot})); err == nil {
			t.Fatal("expected error, got nil")
		}
	})

	t.Run("unknown field rejected for apache manifest too", func(t *testing.T) {
		p := validApachePayload(t, root, spec.RunnerModeDirect)
		raw := sign(p)
		var generic map[string]interface{}
		if err := json.Unmarshal(raw, &generic); err != nil {
			t.Fatal(err)
		}
		generic["unexpected_field"] = "x"
		tampered, err := json.Marshal(generic)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Verify(tampered, pub, opts); err == nil {
			t.Fatal("expected error for unknown field, got nil")
		}
	})
}

func TestCheckJSONStructure_NestedDuplicateKey(t *testing.T) {
	raw := []byte(`{"task_id":"a","artifact":{"version":"1","version":"2"},"signature":"x"}`)
	if err := checkJSONStructure(raw); err == nil {
		t.Fatal("expected error for nested duplicate key, got nil")
	}
}

func TestCheckJSONStructure_ArrayElementDuplicateKey(t *testing.T) {
	raw := []byte(`{"task_id":"a","fatal_log_patterns":[{"a":1,"a":2}],"signature":"x"}`)
	if err := checkJSONStructure(raw); err == nil {
		t.Fatal("expected error for duplicate key inside an array element, got nil")
	}
}

func TestCheckJSONStructure_UnicodeEscapedDuplicateKey(t *testing.T) {
	// "\u0061" decodes to "a", so this is a duplicate "task_id"/"task_id"
	// pair hidden behind a unicode escape in the key name's value... here
	// the duplicate is the top-level key itself, written once literally and
	// once via a unicode escape of the same characters.
	raw := []byte(`{"t\u0061sk_id":"a","task_id":"b","signature":"x"}`)
	if err := checkJSONStructure(raw); err == nil {
		t.Fatal("expected error for unicode-escaped duplicate key, got nil")
	}
}

func TestCheckJSONStructure_TrailingGarbageAfterObject(t *testing.T) {
	raw := []byte(`{"task_id":"a","signature":"x"}{}`)
	// checkJSONStructure itself only walks tokens and does not reject
	// trailing data (that is Verify's separate io.EOF check via a second
	// dec.Decode); assert it does not error here, then assert Verify (the
	// full pipeline) does, exercising both layers explicitly.
	if err := checkJSONStructure(raw); err != nil {
		t.Fatalf("checkJSONStructure unexpectedly rejected trailing garbage on its own: %v", err)
	}

	tomcatRoot, javaRoot := testRoots(t)
	pub, _, _ := ed25519.GenerateKey(nil)
	if _, err := Verify(raw, pub, baseOptions([]string{tomcatRoot, javaRoot})); err == nil {
		t.Fatal("expected Verify to reject trailing garbage after the JSON object, got nil")
	}
}

func TestCheckJSONStructure_ExcessiveDepthRejected(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"task_id":"a","signature":"x","artifact":`)
	for i := 0; i < maxJSONDepth+2; i++ {
		b.WriteString(`{"x":`)
	}
	b.WriteString(`1`)
	for i := 0; i < maxJSONDepth+2; i++ {
		b.WriteString(`}`)
	}
	b.WriteString(`}`)

	if err := checkJSONStructure([]byte(b.String())); err == nil {
		t.Fatal("expected error for excessive JSON nesting depth, got nil")
	}
}

func TestCheckJSONStructure_WithinDepthLimitAccepted(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"task_id":"a","signature":"x","artifact":`)
	depth := maxJSONDepth - 2
	for i := 0; i < depth; i++ {
		b.WriteString(`{"x":`)
	}
	b.WriteString(`1`)
	for i := 0; i < depth; i++ {
		b.WriteString(`}`)
	}
	b.WriteString(`}`)

	if err := checkJSONStructure([]byte(b.String())); err != nil {
		t.Fatalf("unexpected error within the depth limit: %v", err)
	}
}

func TestVerify_PlatformOmittedPasses(t *testing.T) {
	tomcatRoot, javaRoot := testRoots(t)
	pub, priv, _ := ed25519.GenerateKey(nil)
	payload := validTomcatPayload(t, tomcatRoot)

	raw := signManifest(t, priv, payload)
	if _, err := Verify(raw, pub, baseOptions([]string{tomcatRoot, javaRoot})); err != nil {
		t.Fatalf("Verify with omitted platform/artifact_origin: %v", err)
	}
}

func TestVerify_ArtifactOriginValid(t *testing.T) {
	tomcatRoot, javaRoot := testRoots(t)
	pub, priv, _ := ed25519.GenerateKey(nil)

	for _, origin := range []string{"binary", "source_build"} {
		payload := validTomcatPayload(t, tomcatRoot)
		payload.ArtifactOrigin = origin
		raw := signManifest(t, priv, payload)
		if _, err := Verify(raw, pub, baseOptions([]string{tomcatRoot, javaRoot})); err != nil {
			t.Fatalf("Verify with artifact_origin=%q: %v", origin, err)
		}
	}
}

func TestVerify_ArtifactOriginInvalid(t *testing.T) {
	tomcatRoot, javaRoot := testRoots(t)
	pub, priv, _ := ed25519.GenerateKey(nil)
	payload := validTomcatPayload(t, tomcatRoot)
	payload.ArtifactOrigin = "bogus"
	raw := signManifest(t, priv, payload)
	if _, err := Verify(raw, pub, baseOptions([]string{tomcatRoot, javaRoot})); err == nil {
		t.Fatalf("expected error for invalid artifact_origin")
	}
}

func TestVerify_PlatformValid(t *testing.T) {
	tomcatRoot, javaRoot := testRoots(t)
	pub, priv, _ := ed25519.GenerateKey(nil)
	payload := validTomcatPayload(t, tomcatRoot)
	payload.Platform = &spec.PlatformSpec{
		OS:          "linux",
		Arch:        "amd64",
		Distro:      "rocky",
		DistroMajor: "9",
		Libc:        "glibc",
		LibcMin:     "2.34",
	}
	raw := signManifest(t, priv, payload)
	if _, err := Verify(raw, pub, baseOptions([]string{tomcatRoot, javaRoot})); err != nil {
		t.Fatalf("Verify with valid platform: %v", err)
	}
}

func TestVerify_PlatformInvalidFields(t *testing.T) {
	tomcatRoot, javaRoot := testRoots(t)
	pub, priv, _ := ed25519.GenerateKey(nil)

	cases := []spec.PlatformSpec{
		{OS: "Linux!"},
		{Arch: "AMD64"},
		{Distro: "Rocky Linux"},
		{DistroMajor: "nine"},
		{Libc: "bionic"},
		{Libc: "glibc", LibcMin: "not-a-version"},
		{LibcMin: "2.34"}, // libc_min without libc
	}
	for i, pf := range cases {
		payload := validTomcatPayload(t, tomcatRoot)
		platform := pf
		payload.Platform = &platform
		raw := signManifest(t, priv, payload)
		if _, err := Verify(raw, pub, baseOptions([]string{tomcatRoot, javaRoot})); err == nil {
			t.Fatalf("case %d: expected error for platform %+v", i, pf)
		}
	}
}
