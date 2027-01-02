package backoff

import (
	"context"
	"net/http"
	"testing"
	"time"
)

func fixedRNG(u float64) func() float64 { return func() float64 { return u } }

func TestHostPhaseOffset(t *testing.T) {
	base := 10 * time.Second
	if got := HostPhaseOffset("host-a", 0); got != 0 {
		t.Fatalf("baseInterval<=0: got %v, want 0", got)
	}
	a := HostPhaseOffset("host-a", base)
	b := HostPhaseOffset("host-b", base)
	if a < 0 || a >= base {
		t.Fatalf("offset %v out of bounds [0,%v)", a, base)
	}
	if a2 := HostPhaseOffset("host-a", base); a2 != a {
		t.Fatalf("not deterministic: %v != %v", a, a2)
	}
	if a == b {
		t.Fatalf("host-a and host-b collided at %v; acceptable but suspicious for this test's fixture", a)
	}
}

func TestApplyScheduleJitter(t *testing.T) {
	if got := ApplyScheduleJitter(0, 0.2, fixedRNG(0.5)); got != 0 {
		t.Fatalf("d<=0: got %v, want 0", got)
	}
	if got := ApplyScheduleJitter(-5*time.Second, 0.2, fixedRNG(0.5)); got != 0 {
		t.Fatalf("d<0: got %v, want 0", got)
	}
	if got := ApplyScheduleJitter(10*time.Second, 0, fixedRNG(0.5)); got != 10*time.Second {
		t.Fatalf("ratio<=0: got %v, want unscaled 10s", got)
	}
	if got := ApplyScheduleJitter(500*time.Millisecond, 0, fixedRNG(0.5)); got != time.Second {
		t.Fatalf("ratio<=0 clamp: got %v, want 1s floor", got)
	}

	d := 10 * time.Second
	ratio := 0.2
	lo := ApplyScheduleJitter(d, ratio, fixedRNG(0))
	hi := ApplyScheduleJitter(d, ratio, fixedRNG(0.999999999))
	mid := ApplyScheduleJitter(d, ratio, fixedRNG(0.5))
	wantLo := time.Duration(float64(d) * 0.8)
	wantHi := time.Duration(float64(d) * 1.2)
	if lo < wantLo-time.Millisecond || lo > wantLo+time.Millisecond {
		t.Fatalf("u=0: got %v, want ~%v", lo, wantLo)
	}
	if hi < wantHi-time.Millisecond || hi > wantHi+time.Millisecond {
		t.Fatalf("u~1: got %v, want ~%v", hi, wantHi)
	}
	if mid != d {
		t.Fatalf("u=0.5: got %v, want %v (no jitter at midpoint)", mid, d)
	}

	if got := ApplyScheduleJitter(100*time.Millisecond, 1.0, fixedRNG(0)); got != time.Second {
		t.Fatalf(">=1s clamp: got %v, want 1s", got)
	}

	if got := ApplyScheduleJitter(d, 0.2, fixedRNG(-5)); got != wantLo {
		t.Fatalf("u<0 clamp: got %v, want %v", got, wantLo)
	}
	if got := ApplyScheduleJitter(d, 0.2, fixedRNG(5)); got < wantHi-time.Millisecond || got > wantHi+time.Millisecond {
		t.Fatalf("u>=1 clamp: got %v, want ~%v", got, wantHi)
	}
}

func TestNextDelay(t *testing.T) {
	base := time.Second
	capD := 60 * time.Second

	if got := NextDelay(base, capD, 0, fixedRNG(0.999999999)); got > base {
		t.Fatalf("attempt=0: got %v, want <= base %v", got, base)
	}

	prev := time.Duration(0)
	for attempt := 0; attempt < 6; attempt++ {
		got := NextDelay(base, capD, attempt, fixedRNG(0.999999999))
		if got < prev {
			t.Fatalf("attempt=%d: delay %v should not shrink below previous %v", attempt, got, prev)
		}
		prev = got
	}

	if got := NextDelay(base, capD, 1000, fixedRNG(0.999999999)); got > capD {
		t.Fatalf("huge attempt: got %v, exceeds cap %v", got, capD)
	}

	if got := NextDelay(base, base, 3, fixedRNG(0.5)); got != base {
		t.Fatalf("base>=cap: got %v, want cap %v", got, base)
	}
	if got := NextDelay(2*base, base, 3, fixedRNG(0.5)); got != base {
		t.Fatalf("base>cap: got %v, want cap %v", got, base)
	}
	if got := NextDelay(0, capD, 3, fixedRNG(0.5)); got != capD {
		t.Fatalf("base<=0: got %v, want cap %v", got, capD)
	}
	if got := NextDelay(base, 0, 3, fixedRNG(0.5)); got != 0 {
		t.Fatalf("cap<=0: got %v, want 0", got)
	}

	if got := NextDelay(base, capD, -1, fixedRNG(0.999999999)); got > base {
		t.Fatalf("attempt<0 treated as 0: got %v, want <= base %v", got, base)
	}

	if got := NextDelay(base, capD, 3, fixedRNG(0)); got != 0 {
		t.Fatalf("u=0: got %v, want 0", got)
	}
}

func TestParseRetryAfter(t *testing.T) {
	now := time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC)
	maxCap := 300 * time.Second

	if d, ok := ParseRetryAfter("120", now, maxCap); !ok || d != 120*time.Second {
		t.Fatalf("delta-seconds: got %v, %v", d, ok)
	}
	if d, ok := ParseRetryAfter("-5", now, maxCap); ok || d != 0 {
		t.Fatalf("negative delta-seconds: got %v, %v, want rejected", d, ok)
	}
	if _, ok := ParseRetryAfter("99999999999999999999", now, maxCap); ok {
		t.Fatalf("overflowing delta-seconds should be rejected")
	}
	if d, ok := ParseRetryAfter("600", now, maxCap); !ok || d != maxCap {
		t.Fatalf("clamp to maxCap: got %v, %v, want %v", d, ok, maxCap)
	}

	future := now.Add(30 * time.Second).Format(http.TimeFormat)
	if d, ok := ParseRetryAfter(future, now, maxCap); !ok || d < 29*time.Second || d > 30*time.Second {
		t.Fatalf("HTTP-date: got %v, %v", d, ok)
	}

	past := now.Add(-30 * time.Second).Format(http.TimeFormat)
	if d, ok := ParseRetryAfter(past, now, maxCap); !ok || d != 0 {
		t.Fatalf("past HTTP-date: got %v, %v, want 0", d, ok)
	}

	if _, ok := ParseRetryAfter("not-a-value", now, maxCap); ok {
		t.Fatalf("garbage value should be rejected")
	}
	if _, ok := ParseRetryAfter("", now, maxCap); ok {
		t.Fatalf("empty value should be rejected")
	}
}

func TestIsRetryableHTTPStatus(t *testing.T) {
	retryable := map[int]bool{429: true, 502: true, 503: true, 504: true}
	for code := 200; code <= 599; code++ {
		want := retryable[code]
		if got := IsRetryableHTTPStatus(code); got != want {
			t.Fatalf("code %d: got %v, want %v", code, got, want)
		}
	}
}

func TestDefaultCryptoRandFloat(t *testing.T) {
	for i := 0; i < 1000; i++ {
		v := DefaultCryptoRandFloat()
		if v < 0 || v >= 1 {
			t.Fatalf("out of [0,1): %v", v)
		}
	}
}

func TestSleepWithContext(t *testing.T) {
	if err := SleepWithContext(context.Background(), 0); err != nil {
		t.Fatalf("d<=0: got %v, want nil", err)
	}
	if err := SleepWithContext(context.Background(), -time.Second); err != nil {
		t.Fatalf("d<0: got %v, want nil", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := SleepWithContext(ctx, time.Hour); err == nil {
		t.Fatalf("already-cancelled ctx: want error, got nil")
	}

	ctx2, cancel2 := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel2()
	start := time.Now()
	err := SleepWithContext(ctx2, time.Hour)
	if err == nil {
		t.Fatalf("ctx deadline should cancel the sleep")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("sleep took too long: %v", elapsed)
	}

	start = time.Now()
	if err := SleepWithContext(context.Background(), 20*time.Millisecond); err != nil {
		t.Fatalf("normal sleep: got %v", err)
	}
	if elapsed := time.Since(start); elapsed < 15*time.Millisecond {
		t.Fatalf("sleep returned too early: %v", elapsed)
	}
}
