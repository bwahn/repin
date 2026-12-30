package health

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bwahn/repin/pkg/spec"
)

func testOpts() Options {
	return Options{PollInterval: 5 * time.Millisecond, RequiredSuccesses: 2}
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestCheck_HealthyHTTPAndCleanLog(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	logPath := filepath.Join(t.TempDir(), "catalina.out")
	writeFile(t, logPath, "startup ok\n")
	offset, err := CaptureOffset(logPath)
	if err != nil {
		t.Fatal(err)
	}

	hc := spec.HealthcheckSpec{
		HTTP:       &spec.HTTPHealthcheck{URL: srv.URL, ExpectedStatus: http.StatusOK},
		LogPattern: &spec.LogPatternHealthcheck{Path: logPath},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	res := Check(ctx, hc, spec.DefaultFatalLogPatterns, offset, testOpts())
	if res.Status != StatusHealthy {
		t.Fatalf("got status %v, want HEALTHY", res.Status)
	}
}

func TestCheck_PreRestartFatalLineIgnored(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "catalina.out")
	writeFile(t, logPath, "UnsupportedClassVersionError before restart\n")
	offset, err := CaptureOffset(logPath)
	if err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString("clean line after restart\n")
	f.Close()

	hc := spec.HealthcheckSpec{
		HTTP:       &spec.HTTPHealthcheck{URL: srv.URL, ExpectedStatus: http.StatusOK},
		LogPattern: &spec.LogPatternHealthcheck{Path: logPath},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	res := Check(ctx, hc, spec.DefaultFatalLogPatterns, offset, testOpts())
	if res.Status != StatusHealthy {
		t.Fatalf("got status %v, want HEALTHY (pre-restart fatal line must be ignored)", res.Status)
	}
}

func TestCheck_NewFatalLineFailsDespiteHealthyHTTP(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "catalina.out")
	writeFile(t, logPath, "startup ok\n")
	offset, err := CaptureOffset(logPath)
	if err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString("NoSuchMethodError boom\n")
	f.Close()

	hc := spec.HealthcheckSpec{
		HTTP:       &spec.HTTPHealthcheck{URL: srv.URL, ExpectedStatus: http.StatusOK},
		LogPattern: &spec.LogPatternHealthcheck{Path: logPath},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	res := Check(ctx, hc, spec.DefaultFatalLogPatterns, offset, testOpts())
	if res.Status != StatusFatal {
		t.Fatalf("got status %v, want FATAL", res.Status)
	}
	if res.MatchedPattern != "NoSuchMethodError" {
		t.Errorf("got matched pattern %q", res.MatchedPattern)
	}
}

func TestCheck_MissingLogFileWaitsThenSucceeds(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "catalina.out")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	go func() {
		time.Sleep(20 * time.Millisecond)
		writeFile(t, logPath, "late startup ok\n")
	}()

	hc := spec.HealthcheckSpec{
		HTTP:       &spec.HTTPHealthcheck{URL: srv.URL, ExpectedStatus: http.StatusOK},
		LogPattern: &spec.LogPatternHealthcheck{Path: logPath},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	res := Check(ctx, hc, spec.DefaultFatalLogPatterns, 0, testOpts())
	if res.Status != StatusHealthy {
		t.Fatalf("got status %v, want HEALTHY", res.Status)
	}
}

func TestCheck_LogTruncationResetsOffsetAndCatchesFatal(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "catalina.out")
	writeFile(t, logPath, strings.Repeat("x", 500)+"\n")
	offset, err := CaptureOffset(logPath)
	if err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	writeFile(t, logPath, "ClassNotFoundException after truncation\n")

	hc := spec.HealthcheckSpec{
		HTTP:       &spec.HTTPHealthcheck{URL: srv.URL, ExpectedStatus: http.StatusOK},
		LogPattern: &spec.LogPatternHealthcheck{Path: logPath},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	res := Check(ctx, hc, spec.DefaultFatalLogPatterns, offset, testOpts())
	if res.Status != StatusFatal {
		t.Fatalf("got status %v, want FATAL", res.Status)
	}
	if res.MatchedPattern != "ClassNotFoundException" {
		t.Errorf("got matched pattern %q", res.MatchedPattern)
	}
}

func TestCheck_WrongStatusAndTimeoutFails(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	hc := spec.HealthcheckSpec{
		HTTP: &spec.HTTPHealthcheck{URL: srv.URL, ExpectedStatus: http.StatusOK},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	res := Check(ctx, hc, spec.DefaultFatalLogPatterns, 0, testOpts())
	if res.Status != StatusTimeout {
		t.Fatalf("got status %v, want TIMEOUT", res.Status)
	}
}

func TestCheck_NonLoopbackRedirectRejected(t *testing.T) {
	redirectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://example.com/", http.StatusFound)
	}))
	defer redirectSrv.Close()

	hc := spec.HealthcheckSpec{
		HTTP: &spec.HTTPHealthcheck{URL: redirectSrv.URL, ExpectedStatus: http.StatusOK},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	res := Check(ctx, hc, spec.DefaultFatalLogPatterns, 0, testOpts())
	if res.Status != StatusTimeout {
		t.Fatalf("got status %v, want TIMEOUT (redirect to non-loopback must be rejected)", res.Status)
	}
}

func TestCheck_SecretInFatalLogLineMasked(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "catalina.out")
	writeFile(t, logPath, "clean\n")
	offset, err := CaptureOffset(logPath)
	if err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString("NoSuchMethodError password=hunter2secretvalue\n")
	f.Close()

	hc := spec.HealthcheckSpec{
		HTTP:       &spec.HTTPHealthcheck{URL: srv.URL, ExpectedStatus: http.StatusOK},
		LogPattern: &spec.LogPatternHealthcheck{Path: logPath},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	res := Check(ctx, hc, spec.DefaultFatalLogPatterns, offset, testOpts())
	if res.Status != StatusFatal {
		t.Fatalf("got status %v, want FATAL", res.Status)
	}
	if strings.Contains(res.MaskedLogTail, "hunter2secretvalue") {
		t.Errorf("secret leaked in masked log tail: %q", res.MaskedLogTail)
	}
	if !strings.Contains(res.MaskedLogTail, "[REDACTED]") {
		t.Errorf("expected [REDACTED] in masked log tail: %q", res.MaskedLogTail)
	}
}
