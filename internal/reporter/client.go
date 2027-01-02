package reporter

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/bwahn/repin/internal/backoff"
	"github.com/bwahn/repin/pkg/telemetry"
)

// Sentinel errors returned (via errors.Is) by SendHeartbeat/SendSnapshot so
// callers can distinguish permanent, unauthorized, and transient-but-
// exhausted failures.
var (
	// ErrUnauthorized wraps a 401/403 response: the credential is missing,
	// invalid, or its tenant is not allowlisted. Never retried.
	ErrUnauthorized = errors.New("reporter: unauthorized")
	// ErrPermanent wraps a 400/413 response, or a payload encoding error:
	// the request itself is invalid and retrying will not help.
	ErrPermanent = errors.New("reporter: permanent failure")
	// ErrTransient wraps a transport error, 429, or 5xx response that
	// persisted through every retry attempt.
	ErrTransient = errors.New("reporter: transient failure")
)

const maxDiagnosticBytes = 256

const (
	dialTimeout           = 10 * time.Second
	tlsHandshakeTimeout   = 10 * time.Second
	responseHeaderTimeout = 15 * time.Second
	idleConnTimeout       = 90 * time.Second

	retryBaseDelay = 500 * time.Millisecond
	retryCapDelay  = 30 * time.Second
	maxRetryAfter  = 60 * time.Second
)

// Client sends pkg/telemetry documents to a repin-platform ingest endpoint.
// A Client is safe for concurrent use by multiple goroutines.
type Client struct {
	baseURL    string
	token      string
	authMode   AuthMode
	userAgent  string
	maxRetries int
	maxRespLen int64
	httpClient *http.Client
}

// NewClient validates cfg and constructs a Client. It does not perform any
// network I/O; misconfiguration (bad URL, unreadable token/cert files) is
// reported here, fail-fast, distinct from the fail-soft errors SendHeartbeat
// and SendSnapshot return for transient network conditions.
func NewClient(cfg Config) (*Client, error) {
	r, err := cfg.Validate()
	if err != nil {
		return nil, err
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	maxRetries := cfg.MaxRetries
	if maxRetries <= 0 {
		maxRetries = DefaultMaxRetries
	}
	maxRespLen := cfg.MaxResponseBytes
	if maxRespLen <= 0 {
		maxRespLen = DefaultMaxResponseBytes
	}
	userAgent := cfg.UserAgent
	if userAgent == "" {
		userAgent = DefaultUserAgent
	}

	transport := &http.Transport{
		DialContext: (&net.Dialer{
			Timeout: dialTimeout,
		}).DialContext,
		TLSHandshakeTimeout:   tlsHandshakeTimeout,
		ResponseHeaderTimeout: responseHeaderTimeout,
		IdleConnTimeout:       idleConnTimeout,
	}
	if r.tlsConfig != nil {
		transport.TLSClientConfig = r.tlsConfig
	} else {
		transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	if cfg.MaxIdleConnsPerHost > 0 {
		transport.MaxIdleConnsPerHost = cfg.MaxIdleConnsPerHost
		transport.MaxIdleConns = cfg.MaxIdleConnsPerHost
	}

	return &Client{
		baseURL:    r.baseURL,
		token:      r.token,
		authMode:   cfg.AuthMode,
		userAgent:  userAgent,
		maxRetries: maxRetries,
		maxRespLen: maxRespLen,
		httpClient: &http.Client{
			Transport: transport,
			Timeout:   timeout,
		},
	}, nil
}

// SendResult is the outcome of a successful (HTTP 202) ingest call.
type SendResult struct {
	StatusCode   int
	Deduplicated bool
	Attempts     int
	Message      string
}

type ingestResponse struct {
	Accepted      bool   `json:"accepted"`
	Deduplicated  bool   `json:"deduplicated"`
	DigestSHA256  string `json:"digest_sha256"`
	EventsCreated int    `json:"events_created"`
	HostID        string `json:"host_id"`
}

// SendHeartbeat POSTs hb to /api/v1/ingest/heartbeat. Callers should call
// hb.Sanitize() before this to mask/bound free-text fields.
func (c *Client) SendHeartbeat(ctx context.Context, hb *telemetry.Heartbeat) (*SendResult, error) {
	body, err := json.Marshal(hb)
	if err != nil {
		return nil, fmt.Errorf("%w: encoding heartbeat: %v", ErrPermanent, err)
	}
	return c.send(ctx, "/api/v1/ingest/heartbeat", body)
}

// SendSnapshot POSTs snap to /api/v1/ingest/snapshot. Callers should call
// snap.Sanitize() before this to mask/bound free-text fields. If
// snap.DigestSHA256 is already set, it is verified against
// telemetry.ComputeDigestSHA256 rather than silently overwritten; a mismatch
// is a permanent (caller) error.
func (c *Client) SendSnapshot(ctx context.Context, snap *telemetry.FleetSnapshot) (*SendResult, error) {
	digest, err := telemetry.ComputeDigestSHA256(*snap)
	if err != nil {
		return nil, fmt.Errorf("%w: computing snapshot digest: %v", ErrPermanent, err)
	}
	if snap.DigestSHA256 == "" {
		snap.DigestSHA256 = digest
	} else if snap.DigestSHA256 != digest {
		return nil, fmt.Errorf("%w: snapshot digest_sha256 %q does not match computed digest %q", ErrPermanent, snap.DigestSHA256, digest)
	}

	body, err := json.Marshal(snap)
	if err != nil {
		return nil, fmt.Errorf("%w: encoding snapshot: %v", ErrPermanent, err)
	}
	return c.send(ctx, "/api/v1/ingest/snapshot", body)
}

func (c *Client) send(ctx context.Context, path string, body []byte) (*SendResult, error) {
	url := c.baseURL + path

	var lastErr error
	for attempt := 0; attempt <= c.maxRetries; attempt++ {
		result, retryAfter, err := c.attempt(ctx, url, body, attempt+1)
		if err == nil {
			return result, nil
		}

		if errors.Is(err, ErrPermanent) || errors.Is(err, ErrUnauthorized) {
			return nil, err
		}
		lastErr = err

		if attempt == c.maxRetries {
			break
		}

		delay := retryAfter
		if delay <= 0 {
			delay = backoff.NextDelay(retryBaseDelay, retryCapDelay, attempt, backoff.DefaultCryptoRandFloat)
		}
		if sleepErr := backoff.SleepWithContext(ctx, delay); sleepErr != nil {
			return nil, fmt.Errorf("%w: %v", ErrTransient, sleepErr)
		}
	}

	return nil, fmt.Errorf("%w: %v", ErrTransient, lastErr)
}

// attempt performs a single HTTP POST. It returns a non-nil retryAfter
// duration when the response carried a usable Retry-After header.
func (c *Client) attempt(ctx context.Context, url string, body []byte, attemptNum int) (*SendResult, time.Duration, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, 0, fmt.Errorf("%w: building request: %v", ErrPermanent, err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", c.userAgent)
	if c.authMode == AuthToken {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, 0, fmt.Errorf("%w: %v", ErrTransient, ctx.Err())
		}
		return nil, 0, fmt.Errorf("%w: request failed: %v", ErrTransient, safeDiagnostic(err.Error()))
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, c.maxRespLen))
		resp.Body.Close()
	}()

	limited := io.LimitReader(resp.Body, c.maxRespLen)
	rawBody, readErr := io.ReadAll(limited)

	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		var parsed ingestResponse
		if readErr == nil && len(rawBody) > 0 {
			_ = json.Unmarshal(rawBody, &parsed)
		}
		return &SendResult{
			StatusCode:   resp.StatusCode,
			Deduplicated: parsed.Deduplicated,
			Attempts:     attemptNum,
			Message:      safeDiagnostic(string(rawBody)),
		}, 0, nil

	case resp.StatusCode == http.StatusUnauthorized, resp.StatusCode == http.StatusForbidden:
		return nil, 0, fmt.Errorf("%w: HTTP %d: %s", ErrUnauthorized, resp.StatusCode, safeDiagnostic(string(rawBody)))

	case resp.StatusCode == http.StatusBadRequest, resp.StatusCode == http.StatusRequestEntityTooLarge:
		return nil, 0, fmt.Errorf("%w: HTTP %d: %s", ErrPermanent, resp.StatusCode, safeDiagnostic(string(rawBody)))

	case isRetryableStatus(resp.StatusCode):
		var retryAfter time.Duration
		if d, ok := backoff.ParseRetryAfter(resp.Header.Get("Retry-After"), time.Now(), maxRetryAfter); ok {
			retryAfter = d
		}
		return nil, retryAfter, fmt.Errorf("%w: HTTP %d: %s", ErrTransient, resp.StatusCode, safeDiagnostic(string(rawBody)))

	default:
		return nil, 0, fmt.Errorf("%w: HTTP %d: %s", ErrPermanent, resp.StatusCode, safeDiagnostic(string(rawBody)))
	}
}

// isRetryableStatus reports whether status should be retried: any 5xx
// (broader than internal/backoff.IsRetryableHTTPStatus's 502/503/504,
// since this client's contract treats every 5xx as transient) or 429.
func isRetryableStatus(status int) bool {
	return status == http.StatusTooManyRequests || (status >= 500 && status < 600)
}

// safeDiagnostic bounds a response/error snippet to a small size so
// diagnostics never grow unbounded; it never contains token values since
// the token is never part of a response body or error string we construct.
func safeDiagnostic(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > maxDiagnosticBytes {
		return s[:maxDiagnosticBytes] + "...(truncated)"
	}
	return s
}
