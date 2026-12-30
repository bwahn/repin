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
