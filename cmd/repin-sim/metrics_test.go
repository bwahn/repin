package main

import (
	"testing"
	"time"
)

func TestMetrics_RecordAttempt_SuccessAndFailure(t *testing.T) {
	m := NewMetrics()

	m.RecordAttempt(true, false, 1, 202, "", 10*time.Millisecond)
	m.RecordAttempt(true, true, 2, 202, "", 20*time.Millisecond)
	m.RecordAttempt(false, false, 0, 401, ErrorClassUnauthorized, 5*time.Millisecond)
	m.RecordAttempt(false, false, 0, 0, ErrorClassTimeout, 30*time.Second)

	report := m.Finish()

	if report.Attempted != 4 {
		t.Fatalf("Attempted = %d, want 4", report.Attempted)
	}
	if report.Accepted != 2 {
		t.Fatalf("Accepted = %d, want 2", report.Accepted)
	}
	if report.Deduplicated != 1 {
		t.Fatalf("Deduplicated = %d, want 1", report.Deduplicated)
	}
	if report.Failed != 2 {
		t.Fatalf("Failed = %d, want 2", report.Failed)
	}
	if report.Retried != 1 {
		t.Fatalf("Retried = %d, want 1 (one send took 2 attempts)", report.Retried)
	}
	if report.ErrorClasses["unauthorized"] != 1 || report.ErrorClasses["timeout"] != 1 {
		t.Fatalf("ErrorClasses = %v, want unauthorized=1 timeout=1", report.ErrorClasses)
	}
	if report.StatusCodes["202"] != 2 || report.StatusCodes["401"] != 1 {
		t.Fatalf("StatusCodes = %v, want 202=2 401=1", report.StatusCodes)
	}
	if report.ErrorRate != 0.5 {
		t.Fatalf("ErrorRate = %v, want 0.5", report.ErrorRate)
	}
}

// TestMetrics_LatencyReservoirBounded asserts the latency sample never
// grows past latencyReservoirCap even when far more observations are
// recorded, keeping memory flat at 10,000-host scale.
func TestMetrics_LatencyReservoirBounded(t *testing.T) {
	m := NewMetrics()
	const n = latencyReservoirCap * 3
	for i := 0; i < n; i++ {
		m.RecordAttempt(true, false, 1, 202, "", time.Duration(i)*time.Microsecond)
	}
	if len(m.latencies) > latencyReservoirCap {
		t.Fatalf("latency sample grew to %d, want <= %d", len(m.latencies), latencyReservoirCap)
	}

	p50, p95, p99, max := m.LatencyPercentiles()
	if !(p50 <= p95 && p95 <= p99 && p99 <= max) {
		t.Fatalf("percentiles not monotonic: p50=%v p95=%v p99=%v max=%v", p50, p95, p99, max)
	}
}

func TestMetrics_ErrorRate_NoAttempts(t *testing.T) {
	m := NewMetrics()
	if rate := m.ErrorRate(); rate != 0 {
		t.Fatalf("ErrorRate() with no attempts = %v, want 0", rate)
	}
}
