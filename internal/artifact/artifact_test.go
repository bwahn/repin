package artifact

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

type tarEntrySpec struct {
	name     string
	body     string
	typeflag byte
	linkname string
	mode     int64
}

func buildTarGz(t *testing.T, entries []tarEntrySpec) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		hdr := &tar.Header{
			Name:     e.name,
			Typeflag: e.typeflag,
			Linkname: e.linkname,
			Size:     int64(len(e.body)),
			Mode:     e.mode,
		}
		if hdr.Mode == 0 {
			if e.typeflag == tar.TypeDir {
				hdr.Mode = 0o755
			} else {
				hdr.Mode = 0o644
			}
		}
		if hdr.Typeflag == 0 {
			hdr.Typeflag = tar.TypeReg
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("write header %s: %v", e.name, err)
		}
		if len(e.body) > 0 {
			if _, err := tw.Write([]byte(e.body)); err != nil {
				t.Fatalf("write body %s: %v", e.name, err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("close tar writer: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("close gzip writer: %v", err)
	}
	return buf.Bytes()
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func defaultOpts(t *testing.T, allowRoot string) Options {
	t.Helper()
	return Options{
		StateDir:   filepath.Join(allowRoot, "state"),
		AllowPaths: []string{allowRoot},
	}
}

func singleRootArchive(t *testing.T) []byte {
	t.Helper()
	return buildTarGz(t, []tarEntrySpec{
		{name: "apache-tomcat-10.1.63/", typeflag: tar.TypeDir},
		{name: "apache-tomcat-10.1.63/bin/", typeflag: tar.TypeDir},
		{name: "apache-tomcat-10.1.63/bin/catalina.sh", body: "#!/bin/sh\necho start\n"},
		{name: "apache-tomcat-10.1.63/lib/", typeflag: tar.TypeDir},
		{name: "apache-tomcat-10.1.63/lib/servlet-api.jar", body: "jarbytes"},
	})
}

func TestStageHappyPathHTTPSWithRootStrip(t *testing.T) {
	root := t.TempDir()
	archive := singleRootArchive(t)
	sum := sha256Hex(archive)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(archive)
	}))
	defer srv.Close()

	opts := defaultOpts(t, root)
	opts.Transport = srv.Client().Transport

	req := Request{
		TaskID:     "t1",
		Version:    "10.1.63",
		URL:        srv.URL,
		SHA256:     sum,
		TargetRoot: filepath.Join(root, "tomcat"),
	}

	res, err := Stage(req, opts)
	if err != nil {
		t.Fatalf("Stage: %v", err)
	}
	if res.AlreadyExisted {
		t.Fatalf("expected fresh promotion, got AlreadyExisted")
	}
	if _, err := os.Stat(filepath.Join(res.VersionDir, "bin", "catalina.sh")); err != nil {
		t.Fatalf("expected stripped single-root layout: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "state", "staging", "t1")); !os.IsNotExist(err) {
		t.Fatalf("expected staging dir cleaned up, err=%v", err)
	}
}

func TestStageLocalPathGatedOnFlag(t *testing.T) {
	root := t.TempDir()
	archive := singleRootArchive(t)
	sum := sha256Hex(archive)
	localPath := filepath.Join(root, "incoming.tar.gz")
	if err := os.WriteFile(localPath, archive, 0o644); err != nil {
		t.Fatal(err)
	}

	req := Request{
		TaskID:     "t2",
		Version:    "10.1.63",
		LocalPath:  localPath,
		SHA256:     sum,
		TargetRoot: filepath.Join(root, "tomcat"),
	}

	opts := defaultOpts(t, root)
	if _, err := Stage(req, opts); err == nil {
		t.Fatalf("expected local_path rejected without AllowLocalArtifact")
	}

	opts.AllowLocalArtifact = true
	res, err := Stage(req, opts)
	if err != nil {
		t.Fatalf("Stage with AllowLocalArtifact: %v", err)
	}
	if _, err := os.Stat(filepath.Join(res.VersionDir, "bin", "catalina.sh")); err != nil {
		t.Fatalf("expected extracted file: %v", err)
	}
}

func TestStageRejectsHTTPURL(t *testing.T) {
	root := t.TempDir()
	req := Request{
		TaskID:     "t3",
		Version:    "1.0.0",
		URL:        "http://example.test/artifact.tar.gz",
		SHA256:     "deadbeef",
		TargetRoot: filepath.Join(root, "tomcat"),
	}
	if _, err := Stage(req, defaultOpts(t, root)); err == nil {
		t.Fatalf("expected http:// url rejected")
	}
}

func TestStageRejectsHTTPSToHTTPDowngrade(t *testing.T) {
	root := t.TempDir()

	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("should not be fetched"))
	}))
	defer httpSrv.Close()

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, httpSrv.URL, http.StatusFound)
	}))
	defer srv.Close()

	opts := defaultOpts(t, root)
	opts.Transport = srv.Client().Transport

	req := Request{
		TaskID:     "t4",
		Version:    "1.0.0",
		URL:        srv.URL,
		SHA256:     "deadbeef",
		TargetRoot: filepath.Join(root, "tomcat"),
	}
	if _, err := Stage(req, opts); err == nil {
		t.Fatalf("expected https->http downgrade rejected")
	}
}

func TestStageStripsAuthorizationOnCrossOriginRedirect(t *testing.T) {
	root := t.TempDir()
	archive := singleRootArchive(t)
	sum := sha256Hex(archive)

	var sawAuth bool
	final := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			sawAuth = true
		}
		w.Write(archive)
	}))
	defer final.Close()

	redirector := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, final.URL, http.StatusFound)
	}))
	defer redirector.Close()

	transport := redirector.Client().Transport.(*http.Transport).Clone()
	transport.TLSClientConfig = final.Client().Transport.(*http.Transport).TLSClientConfig

	opts := defaultOpts(t, root)
	opts.Transport = transport

	req := Request{
		TaskID:     "t5",
		Version:    "1.0.0",
		URL:        redirector.URL,
		SHA256:     sum,
		TargetRoot: filepath.Join(root, "tomcat"),
	}

	if _, err := Stage(req, opts); err != nil {
		t.Fatalf("Stage: %v", err)
	}
	if sawAuth {
		t.Fatalf("expected Authorization header stripped on cross-origin redirect")
	}
}

func TestStageRejectsTooManyRedirects(t *testing.T) {
	root := t.TempDir()
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, srv.URL+"/next", http.StatusFound)
	}))
	defer srv.Close()

	opts := defaultOpts(t, root)
	opts.Transport = srv.Client().Transport

	req := Request{
		TaskID:     "t6",
		Version:    "1.0.0",
		URL:        srv.URL,
		SHA256:     "deadbeef",
		TargetRoot: filepath.Join(root, "tomcat"),
	}
	if _, err := Stage(req, opts); err == nil {
		t.Fatalf("expected too-many-redirects rejected")
	}
}

func TestStageSHA256MismatchDeletesScratchFile(t *testing.T) {
	root := t.TempDir()
	archive := singleRootArchive(t)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(archive)
	}))
	defer srv.Close()

	opts := defaultOpts(t, root)
	opts.Transport = srv.Client().Transport

	req := Request{
		TaskID:     "t7",
		Version:    "1.0.0",
		URL:        srv.URL,
		SHA256:     "0000000000000000000000000000000000000000000000000000000000000",
		TargetRoot: filepath.Join(root, "tomcat"),
	}
	if _, err := Stage(req, opts); err == nil {
		t.Fatalf("expected sha256 mismatch rejected")
	}
	if _, err := os.Stat(filepath.Join(root, "state", "staging", "t7")); !os.IsNotExist(err) {
		t.Fatalf("expected staging dir cleaned up after mismatch, err=%v", err)
	}
}

func TestStageRejectsLowDiskSpace(t *testing.T) {
	root := t.TempDir()
	archive := singleRootArchive(t)
	sum := sha256Hex(archive)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(archive)
	}))
	defer srv.Close()

	opts := defaultOpts(t, root)
	opts.Transport = srv.Client().Transport
	opts.FreeBytesFn = func(path string) (uint64, error) {
		return 1, nil
	}

	req := Request{
		TaskID:     "t8",
		Version:    "1.0.0",
		URL:        srv.URL,
		SHA256:     sum,
		TargetRoot: filepath.Join(root, "tomcat"),
	}
	if _, err := Stage(req, opts); err == nil {
		t.Fatalf("expected low disk space rejected")
	}
}

func TestStageRejectsTarSlipRelative(t *testing.T) {
	root := t.TempDir()
	archive := buildTarGz(t, []tarEntrySpec{
		{name: "../evil", body: "pwned"},
	})
	sum := sha256Hex(archive)
	localPath := filepath.Join(root, "evil.tar.gz")
	os.WriteFile(localPath, archive, 0o644)

	opts := defaultOpts(t, root)
	opts.AllowLocalArtifact = true
	req := Request{
		TaskID:     "t9",
		Version:    "1.0.0",
		LocalPath:  localPath,
		SHA256:     sum,
		TargetRoot: filepath.Join(root, "tomcat"),
	}
	if _, err := Stage(req, opts); err == nil {
		t.Fatalf("expected tar-slip relative path rejected")
	}
}

func TestStageRejectsTarSlipAbsolute(t *testing.T) {
	root := t.TempDir()
	archive := buildTarGz(t, []tarEntrySpec{
		{name: "/etc/evil", body: "pwned"},
	})
	sum := sha256Hex(archive)
	localPath := filepath.Join(root, "evil.tar.gz")
	os.WriteFile(localPath, archive, 0o644)

	opts := defaultOpts(t, root)
	opts.AllowLocalArtifact = true
	req := Request{
		TaskID:     "t10",
		Version:    "1.0.0",
		LocalPath:  localPath,
		SHA256:     sum,
		TargetRoot: filepath.Join(root, "tomcat"),
	}
	if _, err := Stage(req, opts); err == nil {
		t.Fatalf("expected tar-slip absolute path rejected")
	}
}

func TestStageRejectsEscapingSymlink(t *testing.T) {
	root := t.TempDir()
	archive := buildTarGz(t, []tarEntrySpec{
		{name: "evil-link", typeflag: tar.TypeSymlink, linkname: "../../../etc/passwd"},
	})
	sum := sha256Hex(archive)
	localPath := filepath.Join(root, "evil.tar.gz")
	os.WriteFile(localPath, archive, 0o644)

	opts := defaultOpts(t, root)
	opts.AllowLocalArtifact = true
	req := Request{
		TaskID:     "t11",
		Version:    "1.0.0",
		LocalPath:  localPath,
		SHA256:     sum,
		TargetRoot: filepath.Join(root, "tomcat"),
	}
	if _, err := Stage(req, opts); err == nil {
		t.Fatalf("expected escaping symlink rejected")
	}
}

func TestStageRejectsEscapingHardlink(t *testing.T) {
	root := t.TempDir()
	archive := buildTarGz(t, []tarEntrySpec{
		{name: "evil-hardlink", typeflag: tar.TypeLink, linkname: "../../../etc/passwd"},
	})
	sum := sha256Hex(archive)
	localPath := filepath.Join(root, "evil.tar.gz")
	os.WriteFile(localPath, archive, 0o644)

	opts := defaultOpts(t, root)
	opts.AllowLocalArtifact = true
	req := Request{
		TaskID:     "t12",
		Version:    "1.0.0",
		LocalPath:  localPath,
		SHA256:     sum,
		TargetRoot: filepath.Join(root, "tomcat"),
	}
	if _, err := Stage(req, opts); err == nil {
		t.Fatalf("expected escaping hardlink rejected")
	}
}

func TestStageRejectsFIFO(t *testing.T) {
	root := t.TempDir()
	archive := buildTarGz(t, []tarEntrySpec{
		{name: "fifo-entry", typeflag: tar.TypeFifo},
	})
	sum := sha256Hex(archive)
	localPath := filepath.Join(root, "fifo.tar.gz")
	os.WriteFile(localPath, archive, 0o644)

	opts := defaultOpts(t, root)
	opts.AllowLocalArtifact = true
	req := Request{
		TaskID:     "t13",
		Version:    "1.0.0",
		LocalPath:  localPath,
		SHA256:     sum,
		TargetRoot: filepath.Join(root, "tomcat"),
	}
	if _, err := Stage(req, opts); err == nil {
		t.Fatalf("expected FIFO entry rejected")
	}
}

func TestStageRejectsFileCountLimit(t *testing.T) {
	root := t.TempDir()
	var entries []tarEntrySpec
	for i := 0; i < 5; i++ {
		entries = append(entries, tarEntrySpec{name: "f" + string(rune('a'+i)), body: "x"})
	}
	archive := buildTarGz(t, entries)
	sum := sha256Hex(archive)
	localPath := filepath.Join(root, "many.tar.gz")
	os.WriteFile(localPath, archive, 0o644)

	opts := defaultOpts(t, root)
	opts.AllowLocalArtifact = true
	opts.MaxFileCount = 2
	req := Request{
		TaskID:     "t14",
		Version:    "1.0.0",
		LocalPath:  localPath,
		SHA256:     sum,
		TargetRoot: filepath.Join(root, "tomcat"),
	}
	if _, err := Stage(req, opts); err == nil {
		t.Fatalf("expected file count limit exceeded rejected")
	}
}

func TestStageRejectsFileByteLimit(t *testing.T) {
	root := t.TempDir()
	archive := buildTarGz(t, []tarEntrySpec{
		{name: "big-file", body: "0123456789"},
	})
	sum := sha256Hex(archive)
	localPath := filepath.Join(root, "big.tar.gz")
	os.WriteFile(localPath, archive, 0o644)

	opts := defaultOpts(t, root)
	opts.AllowLocalArtifact = true
	opts.MaxFileBytes = 4
	req := Request{
		TaskID:     "t15",
		Version:    "1.0.0",
		LocalPath:  localPath,
		SHA256:     sum,
		TargetRoot: filepath.Join(root, "tomcat"),
	}
	if _, err := Stage(req, opts); err == nil {
		t.Fatalf("expected single file byte limit exceeded rejected")
	}
}

func TestStagePreservesExistingImmutableVersionDir(t *testing.T) {
	root := t.TempDir()
	targetRoot := filepath.Join(root, "tomcat")
	versionDir := filepath.Join(targetRoot, "versions", "1.0.0")
	if err := os.MkdirAll(versionDir, 0o755); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(versionDir, "sentinel.txt")
	if err := os.WriteFile(sentinel, []byte("keep-me"), 0o644); err != nil {
		t.Fatal(err)
	}

	archive := singleRootArchive(t)
	sum := sha256Hex(archive)
	localPath := filepath.Join(root, "new.tar.gz")
	os.WriteFile(localPath, archive, 0o644)

	opts := defaultOpts(t, root)
	opts.AllowLocalArtifact = true
	req := Request{
		TaskID:     "t16",
		Version:    "1.0.0",
		LocalPath:  localPath,
		SHA256:     sum,
		TargetRoot: targetRoot,
	}

	res, err := Stage(req, opts)
	if err != nil {
		t.Fatalf("Stage: %v", err)
	}
	if !res.AlreadyExisted {
		t.Fatalf("expected AlreadyExisted=true for pre-existing version dir")
	}
	data, err := os.ReadFile(sentinel)
	if err != nil || string(data) != "keep-me" {
		t.Fatalf("expected existing version dir preserved untouched, got data=%q err=%v", data, err)
	}
}
