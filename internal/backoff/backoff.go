// Package backoff provides pure stdlib jitter and exponential backoff
// helpers for repin-agent's future fleet telemetry sender. It makes no
// network calls and starts no goroutines or daemons; repin-agent itself
// stays strictly one-shot (v0.3.0 PR2 scope).
package backoff

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// HostPhaseOffset derives a deterministic, host-specific phase offset in
// [0, baseInterval) from hostID, so a fleet of hosts sharing the same
// baseInterval does not all wake up in lockstep. Returns 0 if
// baseInterval <= 0.
func HostPhaseOffset(hostID string, baseInterval time.Duration) time.Duration {
	if baseInterval <= 0 {
		return 0
	}
	sum := sha256.Sum256([]byte(hostID))
	v := binary.BigEndian.Uint64(sum[:8])
	return time.Duration(v % uint64(baseInterval))
}

// ApplyScheduleJitter scales d by (1 + ratio*(2*u - 1)) where u = rngFloat()
// clamped to [0, 1). ratio <= 0 disables jitter (d is returned unscaled,
// still subject to the >= 1s clamp below). The result is clamped to never
// go below 1 second, except when d <= 0, in which case 0 is returned
// unconditionally (there is nothing meaningful to jitter).
func ApplyScheduleJitter(d time.Duration, ratio float64, rngFloat func() float64) time.Duration {
	if d <= 0 {
		return 0
	}
	if ratio <= 0 {
		if d < time.Second {
			return time.Second
		}
		return d
	}
	u := rngFloat()
	if u < 0 {
		u = 0
	} else if u >= 1 {
		u = 0.9999999999
	}
	scaled := float64(d) * (1 + ratio*(2*u-1))
	out := time.Duration(scaled)
	if out < time.Second {
		return time.Second
	}
	return out
}

// NextDelay computes the next retry delay for attempt (0-based) using
// overflow-safe integer doubling of base, capped at cap, then Full Jitter
// (Uniform[0, cur)) via rngFloat. attempt < 0 is treated as 0. base <= 0,
// cap <= 0, or base >= cap all degenerate to returning cap (if cap > 0) or
// 0 (if cap <= 0 too) without jitter, since there is no valid growth range.
func NextDelay(base, cap time.Duration, attempt int, rngFloat func() float64) time.Duration {
	if attempt < 0 {
		attempt = 0
	}
	if base <= 0 || cap <= 0 || base >= cap {
		if cap > 0 {
			return cap
		}
		return 0
	}

	cur := base
	for i := 0; i < attempt; i++ {
		if cur > cap/2 {
			cur = cap
			break
		}
		cur *= 2
	}
	if cur > cap {
		cur = cap
	}

	u := rngFloat()
	if u < 0 {
		u = 0
	} else if u >= 1 {
		u = 0.9999999999
	}
	return time.Duration(float64(cur) * u)
}

// ParseRetryAfter parses an HTTP Retry-After header value: either
// delta-seconds (a non-negative integer) or an HTTP-date
// (net/http.ParseTime). The result is clamped to [0, maxCap]. Returns
// ok=false for a negative delta-seconds value, an overflowing
// delta-seconds value, or an unparseable value.
func ParseRetryAfter(headerValue string, now time.Time, maxCap time.Duration) (time.Duration, bool) {
	headerValue = strings.TrimSpace(headerValue)
	if headerValue == "" {
		return 0, false
	}

	if secs, err := strconv.ParseInt(headerValue, 10, 64); err == nil {
		if secs < 0 {
			return 0, false
		}
		d := time.Duration(secs) * time.Second
		if secs > 0 && d/time.Second != time.Duration(secs) {
			return 0, false // overflow
		}
		return clampDuration(d, maxCap), true
	}

	if t, err := http.ParseTime(headerValue); err == nil {
		d := t.Sub(now)
		if d < 0 {
			d = 0
		}
		return clampDuration(d, maxCap), true
	}

	return 0, false
}

func clampDuration(d, maxCap time.Duration) time.Duration {
	if d < 0 {
		return 0
	}
	if maxCap > 0 && d > maxCap {
		return maxCap
	}
	return d
}

// IsRetryableHTTPStatus reports whether code is one of the HTTP statuses
// this package's callers should retry: 429, 502, 503, or 504.
func IsRetryableHTTPStatus(code int) bool {
	switch code {
	case 429, 502, 503, 504:
		return true
	default:
		return false
	}
}

// DefaultCryptoRandFloat returns a uniformly distributed float64 in
// [0.0, 1.0) derived from 8 bytes read from crypto/rand, using the top 53
// bits (float64's mantissa width) for an unbiased result.
func DefaultCryptoRandFloat() float64 {
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return 0
	}
	v := binary.BigEndian.Uint64(buf[:]) >> 11
	return float64(v) / float64(uint64(1)<<53)
}

// SleepWithContext blocks for d or until ctx is done, whichever comes
// first. It checks ctx.Err() before sleeping at all, returns nil
// immediately if d <= 0, and always stops the internal timer it creates.
func SleepWithContext(ctx context.Context, d time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if d <= 0 {
		return nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
