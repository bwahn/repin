package main

import (
	"math/rand/v2"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// ErrorClass groups a send failure for reporting, per the task's
// "unauthorized, permanent, transient, timeout" buckets.
type ErrorClass string

const (
	ErrorClassUnauthorized ErrorClass = "unauthorized"
	ErrorClassPermanent    ErrorClass = "permanent"
	ErrorClassTransient    ErrorClass = "transient"
	ErrorClassTimeout      ErrorClass = "timeout"
)

// latencyReservoirCap bounds Metrics' latency sample slice so memory stays
// flat regardless of total request count (e.g. 10,000 hosts x many ticks).
const latencyReservoirCap = 10000

// Metrics accumulates thread-safe counters and a bounded latency sample
// across every worker goroutine in a run. All counters use atomics; only
// the latency reservoir and the status-code map take a mutex, and both are
// touched on a small fraction of calls relative to total request volume.
type Metrics struct {
	attempted    atomic.Int64
	accepted     atomic.Int64
	deduplicated atomic.Int64
	retried      atomic.Int64
	failed       atomic.Int64

	errorClassMu     sync.Mutex
	errorClassCounts map[ErrorClass]int64

	statusMu     sync.Mutex
	statusCounts map[int]int64

	latencyMu   sync.Mutex
	latencySeen atomic.Int64
	latencies   []time.Duration

	startedAt time.Time
}

// NewMetrics returns a ready-to-use Metrics with startedAt recorded now.
func NewMetrics() *Metrics {
	return &Metrics{
		errorClassCounts: make(map[ErrorClass]int64, 4),
		statusCounts:     make(map[int]int64, 8),
		latencies:        make([]time.Duration, 0, latencyReservoirCap),
		startedAt:        time.Now(),
	}
}

// RecordAttempt records one send attempt's outcome: attempts is
// reporter.SendResult.Attempts on success (>=1; any attempts beyond the
// first count as retries) or 0 on failure. statusCode is the last known
// HTTP status (0 if never obtained, e.g. a pure transport error).
func (m *Metrics) RecordAttempt(ok, deduplicated bool, attempts int, statusCode int, errClass ErrorClass, latency time.Duration) {
	m.attempted.Add(1)
	if attempts > 1 {
		m.retried.Add(int64(attempts - 1))
	}
	if ok {
		m.accepted.Add(1)
		if deduplicated {
			m.deduplicated.Add(1)
		}
	} else {
		m.failed.Add(1)
		m.errorClassMu.Lock()
		m.errorClassCounts[errClass]++
		m.errorClassMu.Unlock()
	}
	if statusCode != 0 {
		m.statusMu.Lock()
		m.statusCounts[statusCode]++
		m.statusMu.Unlock()
	}
	m.recordLatency(latency)
}

// recordLatency applies reservoir sampling (Algorithm R) so the sample
// slice never grows past latencyReservoirCap regardless of how many
// latencies are offered.
func (m *Metrics) recordLatency(d time.Duration) {
	n := m.latencySeen.Add(1)
	if n <= latencyReservoirCap {
		m.latencyMu.Lock()
		m.latencies = append(m.latencies, d)
		m.latencyMu.Unlock()
		return
	}
	j := rand.Int64N(n)
	if j < latencyReservoirCap {
		m.latencyMu.Lock()
		m.latencies[j] = d
		m.latencyMu.Unlock()
	}
}

// LatencyPercentiles returns p50/p95/p99/max across the current sample,
// all zero if no latency has been recorded yet.
func (m *Metrics) LatencyPercentiles() (p50, p95, p99, max time.Duration) {
	m.latencyMu.Lock()
	sample := slices.Clone(m.latencies)
	m.latencyMu.Unlock()

	if len(sample) == 0 {
		return 0, 0, 0, 0
	}
	slices.Sort(sample)
	pick := func(p float64) time.Duration {
		idx := int(p * float64(len(sample)-1))
		return sample[idx]
	}
	return pick(0.50), pick(0.95), pick(0.99), sample[len(sample)-1]
}

// ErrorClassCounts returns a snapshot copy of the per-error-class failure
// counts.
func (m *Metrics) ErrorClassCounts() map[ErrorClass]int64 {
	m.errorClassMu.Lock()
	defer m.errorClassMu.Unlock()
	out := make(map[ErrorClass]int64, len(m.errorClassCounts))
	for k, v := range m.errorClassCounts {
		out[k] = v
	}
	return out
}

// StatusCodeCounts returns a snapshot copy of the per-HTTP-status counts.
func (m *Metrics) StatusCodeCounts() map[int]int64 {
	m.statusMu.Lock()
	defer m.statusMu.Unlock()
	out := make(map[int]int64, len(m.statusCounts))
	for k, v := range m.statusCounts {
		out[k] = v
	}
	return out
}

// ErrorRate returns the fraction of attempted sends that failed, 0 if
// nothing was attempted.
func (m *Metrics) ErrorRate() float64 {
	attempted := m.attempted.Load()
	if attempted == 0 {
		return 0
	}
	return float64(m.failed.Load()) / float64(attempted)
}

// LatencyReport is the JSON-friendly percentile summary, in milliseconds.
type LatencyReport struct {
	P50Ms float64 `json:"p50_ms"`
	P95Ms float64 `json:"p95_ms"`
	P99Ms float64 `json:"p99_ms"`
	MaxMs float64 `json:"max_ms"`
}

// Report is the final, JSON-serializable metrics summary for one run.
type Report struct {
	Attempted      int64            `json:"attempted"`
	Accepted       int64            `json:"accepted"`
	Deduplicated   int64            `json:"deduplicated"`
	Retried        int64            `json:"retried"`
	Failed         int64            `json:"failed"`
	ErrorClasses   map[string]int64 `json:"error_classes"`
	StatusCodes    map[string]int64 `json:"status_codes"`
	ThroughputPerS float64          `json:"throughput_req_per_sec"`
	ElapsedMs      int64            `json:"elapsed_ms"`
	Latency        LatencyReport    `json:"latency"`
	ErrorRate      float64          `json:"error_rate"`
}

// Finish builds the final Report as of now, computing elapsed wall time
// from Metrics.startedAt.
func (m *Metrics) Finish() Report {
	elapsed := time.Since(m.startedAt)
	attempted := m.attempted.Load()

	errorClasses := make(map[string]int64)
	for k, v := range m.ErrorClassCounts() {
		errorClasses[string(k)] = v
	}
	statusCodes := make(map[string]int64)
	for k, v := range m.StatusCodeCounts() {
		statusCodes[httpStatusKey(k)] = v
	}

	p50, p95, p99, max := m.LatencyPercentiles()

	var throughput float64
	if elapsed > 0 {
		throughput = float64(attempted) / elapsed.Seconds()
	}

	return Report{
		Attempted:      attempted,
		Accepted:       m.accepted.Load(),
		Deduplicated:   m.deduplicated.Load(),
		Retried:        m.retried.Load(),
		Failed:         m.failed.Load(),
		ErrorClasses:   errorClasses,
		StatusCodes:    statusCodes,
		ThroughputPerS: throughput,
		ElapsedMs:      elapsed.Milliseconds(),
		Latency: LatencyReport{
			P50Ms: msOf(p50),
			P95Ms: msOf(p95),
			P99Ms: msOf(p99),
			MaxMs: msOf(max),
		},
		ErrorRate: m.ErrorRate(),
	}
}

func msOf(d time.Duration) float64 {
	return float64(d) / float64(time.Millisecond)
}

func httpStatusKey(code int) string {
	return strconv.Itoa(code)
}
