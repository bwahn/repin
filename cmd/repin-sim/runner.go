package main

import (
	"context"
	"errors"
	"io"
	"sync"
	"time"

	"github.com/bwahn/repin/internal/backoff"
	"github.com/bwahn/repin/internal/reporter"
	"github.com/bwahn/repin/pkg/telemetry"
)

// job is one scheduled send: host h's heartbeat (and, if sendSnapshot,
// snapshot too) for tick.
type job struct {
	host         HostState
	tick         int
	sendSnapshot bool
}

// Sender abstracts the two outbound paths a job can take: the shared
// reporter.Client (every scenario except spoof-tenant) or the isolated
// spoof sender (spoof-tenant only). Both satisfy this with the same
// shape so runner.go need not branch on scenario.
type Sender interface {
	SendHeartbeat(ctx context.Context, hb *telemetry.Heartbeat) (*reporter.SendResult, error)
	SendSnapshot(ctx context.Context, snap *telemetry.FleetSnapshot) (*reporter.SendResult, error)
}

// Runner drives the dispatch loop and worker pool for one simulation run.
type Runner struct {
	cfg      Config
	scenario ScenarioEngine
	sender   Sender
	metrics  *Metrics
	stderr   io.Writer
}

// NewRunner wires cfg, scenario, and sender into a ready-to-run Runner.
func NewRunner(cfg Config, scenario ScenarioEngine, sender Sender, stderr io.Writer) *Runner {
	return &Runner{
		cfg:      cfg,
		scenario: scenario,
		sender:   sender,
		metrics:  NewMetrics(),
		stderr:   stderr,
	}
}

// Run executes the dispatch loop: it builds the host fleet, ticks
// --ticks times (or until --duration elapses), enqueuing one job per
// active host per tick, and feeds a bounded pool of --workers goroutines
// that send jobs via r.sender. It returns once every tick has been
// dispatched and every in-flight job has completed, or ctx is canceled —
// in which case it drains in-flight work and returns promptly, leaking no
// goroutines.
func (r *Runner) Run(ctx context.Context) *Metrics {
	hosts := make([]HostState, r.cfg.Hosts)
	for i := range hosts {
		hosts[i] = NewHostState(r.cfg, i)
	}

	jobs := make(chan job, r.cfg.Workers*2)
	var wg sync.WaitGroup
	wg.Add(r.cfg.Workers)
	for w := 0; w < r.cfg.Workers; w++ {
		go func() {
			defer wg.Done()
			r.worker(ctx, jobs)
		}()
	}

	limiter := newRateLimiter(r.cfg.RPS)
	defer limiter.Stop()

	rngFloat := backoff.DefaultCryptoRandFloat
	maxTicks := r.cfg.EffectiveTicks()
	deadline := time.Time{}
	if r.cfg.Duration > 0 {
		deadline = time.Now().Add(r.cfg.Duration)
	}

dispatchLoop:
	for tick := 0; ; tick++ {
		if maxTicks > 0 && tick >= maxTicks {
			break
		}
		if !deadline.IsZero() && time.Now().After(deadline) {
			break
		}
		if ctx.Err() != nil {
			break
		}

		for i := range hosts {
			if !r.scenario.Active(hosts[i], tick) {
				continue
			}
			sendSnapshot := r.cfg.SnapshotEvery > 0 && tick%r.cfg.SnapshotEvery == 0
			if err := limiter.Wait(ctx); err != nil {
				break dispatchLoop
			}
			select {
			case jobs <- job{host: hosts[i], tick: tick, sendSnapshot: sendSnapshot}:
			case <-ctx.Done():
				break dispatchLoop
			}
		}

		if tick+1 < maxTicks || maxTicks == 0 {
			interval := backoff.ApplyScheduleJitter(r.cfg.Interval, r.cfg.Jitter, rngFloat)
			if err := backoff.SleepWithContext(ctx, interval); err != nil {
				break
			}
		}
	}

	close(jobs)
	wg.Wait()
	return r.metrics
}

func (r *Runner) worker(ctx context.Context, jobs <-chan job) {
	for j := range jobs {
		if ctx.Err() != nil {
			continue
		}
		r.sendHeartbeat(ctx, j)
		if j.sendSnapshot {
			r.sendSnapshot(ctx, j)
		}
	}
}

func (r *Runner) sendHeartbeat(ctx context.Context, j job) {
	hb := r.scenario.Heartbeat(j.host, j.tick)
	start := time.Now()
	res, err := r.sender.SendHeartbeat(ctx, hb)
	r.record(start, res, err)
}

func (r *Runner) sendSnapshot(ctx context.Context, j job) {
	snap := r.scenario.Snapshot(j.host, j.tick)
	start := time.Now()
	res, err := r.sender.SendSnapshot(ctx, snap)
	r.record(start, res, err)
}

func (r *Runner) record(start time.Time, res *reporter.SendResult, err error) {
	latency := time.Since(start)
	if err == nil {
		r.metrics.RecordAttempt(true, res.Deduplicated, res.Attempts, res.StatusCode, "", latency)
		return
	}
	class, status := classifyError(err)
	r.metrics.RecordAttempt(false, false, 0, status, class, latency)
}

// classifyError maps a reporter send error to an ErrorClass and a best-
// effort HTTP status code (0 if the error carries none, e.g. a pure
// transport/timeout failure).
func classifyError(err error) (ErrorClass, int) {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return ErrorClassTimeout, 0
	case errors.Is(err, reporter.ErrUnauthorized):
		return ErrorClassUnauthorized, 0
	case errors.Is(err, reporter.ErrPermanent):
		return ErrorClassPermanent, 0
	case errors.Is(err, reporter.ErrTransient):
		return ErrorClassTransient, 0
	default:
		return ErrorClassTransient, 0
	}
}

// rateLimiter implements an optional global requests-per-second cap via a
// stdlib time.Ticker-fed token channel. A zero rps means unlimited (Wait
// never blocks beyond ctx).
type rateLimiter struct {
	ticker *time.Ticker
	tokens chan struct{}
	done   chan struct{}
}

func newRateLimiter(rps float64) *rateLimiter {
	if rps <= 0 {
		return &rateLimiter{}
	}
	interval := time.Duration(float64(time.Second) / rps)
	if interval <= 0 {
		interval = time.Nanosecond
	}
	rl := &rateLimiter{
		ticker: time.NewTicker(interval),
		tokens: make(chan struct{}, 1),
		done:   make(chan struct{}),
	}
	go func() {
		for {
			select {
			case <-rl.ticker.C:
				select {
				case rl.tokens <- struct{}{}:
				default:
				}
			case <-rl.done:
				return
			}
		}
	}()
	return rl
}

func (rl *rateLimiter) Wait(ctx context.Context) error {
	if rl.tokens == nil {
		return ctx.Err()
	}
	select {
	case <-rl.tokens:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (rl *rateLimiter) Stop() {
	if rl.ticker == nil {
		return
	}
	rl.ticker.Stop()
	close(rl.done)
}
