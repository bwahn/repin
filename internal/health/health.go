// Package health implements post-swap healthchecking: an HTTP probe, a
// fatal-log-pattern scan over catalina.out starting from a pre-restart
// offset, and automatic-rollback decisioning, per docs/architecture.md
// "healthcheck / rollback". Stdlib only.
package health

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/bwahn/repin/internal/masker"
	"github.com/bwahn/repin/pkg/spec"
)

// Status is the outcome of a Check call.
type Status string

const (
	StatusHealthy Status = "HEALTHY"
	StatusFatal   Status = "FATAL"
	StatusTimeout Status = "TIMEOUT"
)

// Result is the outcome of a Check call.
type Result struct {
	Status        Status
	MatchedPattern string
	MaskedLogTail string
}

// Options configures Check with injectable, testable defaults.
type Options struct {
	// HTTPClient is used for the HTTP probe. Defaults to a client with
	// CheckRedirect blocking non-loopback redirects.
	HTTPClient *http.Client
	// PollInterval is the delay between polling attempts. Defaults to 1s.
	PollInterval time.Duration
	// RequiredSuccesses is the number of consecutive expected-status HTTP
	// responses required before the HTTP probe is considered healthy.
	// Defaults to 2.
	RequiredSuccesses int
	// MaxTailBytes bounds how much of the log is read per poll and kept in
	// the returned masked log tail. Defaults to 64KiB.
	MaxTailBytes int64
}

const (
	defaultPollInterval      = time.Second
	defaultRequiredSuccesses = 2
	defaultMaxTailBytes      = 64 * 1024
)

func (o Options) withDefaults() Options {
	if o.HTTPClient == nil {
		o.HTTPClient = &http.Client{
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if !isLoopbackHost(req.URL.Hostname()) {
					return http.ErrUseLastResponse
				}
				return nil
			},
		}
	}
	if o.PollInterval <= 0 {
		o.PollInterval = defaultPollInterval
	}
	if o.RequiredSuccesses <= 0 {
		o.RequiredSuccesses = defaultRequiredSuccesses
	}
	if o.MaxTailBytes <= 0 {
		o.MaxTailBytes = defaultMaxTailBytes
	}
	return o
}

// CaptureOffset returns the current end-of-file byte offset of logPath, to
// be called immediately before restart per docs/architecture.md "swap" step
// 6. A missing file returns offset 0 with no error.
func CaptureOffset(logPath string) (int64, error) {
	info, err := os.Stat(logPath)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	return info.Size(), nil
}

// Check polls the configured HTTP and/or log-pattern healthchecks until
// either the instance is confirmed healthy, a fatal log pattern is found, or
// ctx is done (TIMEOUT). A fatal pattern match always takes priority over a
// concurrent healthy HTTP signal, per docs/architecture.md "Edge cases".
func Check(ctx context.Context, hc spec.HealthcheckSpec, fatalPatterns []string, offset int64, opts Options) Result {
	opts = opts.withDefaults()

	httpSuccesses := 0
	logOffset := offset
	// logReady becomes true once the log file has been observed to exist at
	// least once. When a log pattern check is configured, a never-yet-seen
	// file is "not-yet-healthy" per docs/architecture.md "Log scan", so
	// overall health cannot be declared until the file has appeared.
	logReady := hc.LogPattern == nil

	for {
		if hc.LogPattern != nil {
			matched, pattern, newOffset, tail, exists, err := scanLog(hc.LogPattern.Path, logOffset, fatalPatterns, opts.MaxTailBytes)
			logOffset = newOffset
			if exists {
				logReady = true
			}
			if err == nil && matched {
				return Result{Status: StatusFatal, MatchedPattern: pattern, MaskedLogTail: masker.MaskText(tail)}
			}
		}

		httpHealthyThisRound := false
		if hc.HTTP != nil {
			if probeHTTP(ctx, opts.HTTPClient, hc.HTTP) {
				httpSuccesses++
				if httpSuccesses >= opts.RequiredSuccesses {
					httpHealthyThisRound = true
				}
			} else {
				httpSuccesses = 0
			}
		} else {
			httpHealthyThisRound = true
		}

		if httpHealthyThisRound && logReady {
			// Re-check newly appended log bytes right before declaring
			// healthy so a fatal pattern always wins over a concurrent 200.
			if hc.LogPattern != nil {
				matched, pattern, newOffset, tail, _, err := scanLog(hc.LogPattern.Path, logOffset, fatalPatterns, opts.MaxTailBytes)
				logOffset = newOffset
				if err == nil && matched {
					return Result{Status: StatusFatal, MatchedPattern: pattern, MaskedLogTail: masker.MaskText(tail)}
				}
			}
			return Result{Status: StatusHealthy}
		}

		select {
		case <-ctx.Done():
			return Result{Status: StatusTimeout}
		case <-time.After(opts.PollInterval):
		}
	}
}

// probeHTTP performs a single HTTP probe attempt, returning true only if the
// request succeeds with the expected status code.
func probeHTTP(ctx context.Context, client *http.Client, hc *spec.HTTPHealthcheck) bool {
	u, err := url.Parse(hc.URL)
	if err != nil {
		return false
	}
	if !isLoopbackHost(u.Hostname()) || u.User != nil {
		return false
	}

	reqCtx := ctx
	if hc.TimeoutSeconds > 0 {
		var cancel context.CancelFunc
		reqCtx, cancel = context.WithTimeout(ctx, time.Duration(hc.TimeoutSeconds)*time.Second)
		defer cancel()
	}

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, hc.URL, nil)
	if err != nil {
		return false
	}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)

	return resp.StatusCode == hc.ExpectedStatus
}

// isLoopbackHost reports whether host (a hostname or IP, no port) refers to
// loopback.
func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ips, err := net.LookupHost(host)
	if err != nil {
		ip := net.ParseIP(host)
		return ip != nil && ip.IsLoopback()
	}
	for _, s := range ips {
		if ip := net.ParseIP(s); ip == nil || !ip.IsLoopback() {
			return false
		}
	}
	return len(ips) > 0
}

// scanLog reads logPath starting at offset in bounded chunks, looking for
// any fatalPatterns as literal substrings. It returns whether a fatal
// pattern was found, the pattern itself, the new offset to resume from next
// time, the raw (unmasked) tail of bytes read this call, and whether the
// file currently exists.
//
// A missing file is not an error: offset is unchanged, matched and exists
// are false, so the caller keeps polling until the overall timeout. A file
// whose size is smaller than offset (rotation/truncation) resets scanning
// to the start of the new file.
func scanLog(path string, offset int64, fatalPatterns []string, maxTailBytes int64) (matched bool, pattern string, newOffset int64, tail string, exists bool, err error) {
	if masker.IsSensitiveFile(path) {
		return false, "", offset, "", false, nil
	}

	info, statErr := os.Stat(path)
	if statErr != nil {
		if os.IsNotExist(statErr) {
			return false, "", offset, "", false, nil
		}
		return false, "", offset, "", false, statErr
	}

	readFrom := offset
	if info.Size() < offset {
		readFrom = 0
	}
	if info.Size() <= readFrom {
		return false, "", readFrom, "", true, nil
	}

	f, openErr := os.Open(path)
	if openErr != nil {
		return false, "", readFrom, "", true, openErr
	}
	defer f.Close()

	if _, err := f.Seek(readFrom, io.SeekStart); err != nil {
		return false, "", readFrom, "", true, err
	}

	toRead := info.Size() - readFrom
	limited := io.LimitReader(f, toRead)

	var sb strings.Builder
	buf := make([]byte, 32*1024)
	var totalRead int64
	for {
		n, readErr := limited.Read(buf)
		if n > 0 {
			totalRead += int64(n)
			chunk := buf[:n]
			if int64(sb.Len())+int64(len(chunk)) > maxTailBytes {
				// Keep only the most recent maxTailBytes worth of tail.
				overflow := int64(sb.Len()) + int64(len(chunk)) - maxTailBytes
				existing := sb.String()
				sb.Reset()
				if overflow < int64(len(existing)) {
					sb.WriteString(existing[overflow:])
				}
				sb.Write(chunk)
			} else {
				sb.Write(chunk)
			}
			if !matched {
				// A pattern could straddle a chunk boundary; also check the
				// accumulated tail so far.
				for _, p := range fatalPatterns {
					if p != "" && strings.Contains(sb.String(), p) {
						matched, pattern = true, p
						break
					}
				}
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return matched, pattern, readFrom + totalRead, sb.String(), true, readErr
		}
	}

	return matched, pattern, readFrom + totalRead, sb.String(), true, nil
}
