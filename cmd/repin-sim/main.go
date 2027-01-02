// Command repin-sim is a stdlib-only virtual fleet load and scenario
// simulator for repin-platform's ingest endpoints
// (/api/v1/ingest/{heartbeat,snapshot}). It simulates 1 to 10,000+ hosts
// sending telemetry over HTTP, reusing internal/reporter as its transport
// and pkg/telemetry for payload shapes/digesting. It never opens an
// inbound listener, never polls for remote commands, and performs
// outbound telemetry simulation only.
//
// Exit codes: 0 clean run; 1 unexpected auth/config error at runtime or a
// breached --fail-on-error-rate threshold; 2 invalid CLI arguments.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/bwahn/repin/internal/reporter"
)

const (
	exitOK          = 0
	exitRuntimeErr  = 1
	exitInvalidArgs = 2
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	cfg, fatalExit, err := parseFlags(args, stderr)
	if fatalExit {
		return exitInvalidArgs
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitInvalidArgs
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	if cfg.DryRun {
		report, err := dryRun(cfg)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return exitRuntimeErr
		}
		emitReport(stdout, cfg, report)
		return exitOK
	}

	scenario, err := NewScenario(cfg)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitInvalidArgs
	}

	var sender Sender
	if cfg.Scenario == ScenarioSpoofTenant {
		sender, err = newSpoofSender(cfg)
	} else {
		sender, err = newReporterClient(cfg)
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitRuntimeErr
	}

	runner := NewRunner(cfg, scenario, sender, stderr)
	metrics := runner.Run(ctx)
	report := metrics.Finish()
	emitReport(stdout, cfg, report)

	if cfg.HasFailOnErrorRate && report.ErrorRate > cfg.FailOnErrorRate {
		fmt.Fprintf(stderr, "error rate %.4f exceeds --fail-on-error-rate %.4f\n", report.ErrorRate, cfg.FailOnErrorRate)
		return exitRuntimeErr
	}
	if report.StatusCodes["401"] > 0 || report.StatusCodes["403"] > 0 {
		return exitRuntimeErr
	}
	return exitOK
}

// newReporterClient translates cfg into a reporter.Config and builds the
// shared *reporter.Client every worker goroutine sends through, setting
// MaxIdleConnsPerHost from --workers so the pool scales with concurrency.
func newReporterClient(cfg Config) (*reporter.Client, error) {
	rcfg := reporter.Config{
		BaseURL:             cfg.BaseURL,
		Timeout:             cfg.Timeout,
		MaxRetries:          cfg.MaxRetries,
		UserAgent:           "repin-sim/dev",
		MaxIdleConnsPerHost: cfg.Workers,
	}
	switch cfg.AuthMode {
	case AuthModeToken:
		rcfg.AuthMode = reporter.AuthToken
		rcfg.TokenEnv = cfg.TokenEnv
		rcfg.TokenFile = cfg.TokenFile
	case AuthModeMTLS:
		rcfg.AuthMode = reporter.AuthMTLS
		rcfg.CertFile = cfg.CertFile
		rcfg.KeyFile = cfg.KeyFile
		rcfg.CAFile = cfg.CAFile
	default:
		return nil, fmt.Errorf("unknown auth mode %q", cfg.AuthMode)
	}
	return reporter.NewClient(rcfg)
}

// emitReport writes the final run report: JSON to stdout when --json,
// otherwise a human-readable summary to stdout. Progress/errors always go
// to stderr (handled by callers), never mixed into this output.
func emitReport(stdout io.Writer, cfg Config, report Report) {
	if cfg.JSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(report)
		return
	}
	fmt.Fprintf(stdout, "repin-sim: scenario=%s hosts=%d workers=%d dry_run=%v\n", cfg.Scenario, cfg.Hosts, cfg.Workers, cfg.DryRun)
	fmt.Fprintf(stdout, "  attempted=%d accepted=%d deduplicated=%d retried=%d failed=%d\n",
		report.Attempted, report.Accepted, report.Deduplicated, report.Retried, report.Failed)
	fmt.Fprintf(stdout, "  error_rate=%.4f throughput_req_per_sec=%.2f elapsed_ms=%d\n",
		report.ErrorRate, report.ThroughputPerS, report.ElapsedMs)
	fmt.Fprintf(stdout, "  latency_ms p50=%.1f p95=%.1f p99=%.1f max=%.1f\n",
		report.Latency.P50Ms, report.Latency.P95Ms, report.Latency.P99Ms, report.Latency.MaxMs)
	if len(report.ErrorClasses) > 0 {
		fmt.Fprintf(stdout, "  error_classes=%v\n", report.ErrorClasses)
	}
	if len(report.StatusCodes) > 0 {
		fmt.Fprintf(stdout, "  status_codes=%v\n", report.StatusCodes)
	}
}

// registerFlags registers every repin-sim flag onto fs, writing into cfg
// directly for fields whose type flag.FlagSet supports natively, and into
// the given string/float64 pointers for fields needing a post-parse
// string->type conversion (authMode, hostProfile, scenario) or an
// explicit "was this set" check (failOnRate). Split out from parseFlags so
// tests can enumerate the registered flag set (e.g. to assert there is no
// raw --token flag) without parsing or validating anything.
func registerFlags(fs *flag.FlagSet, cfg *Config, authMode, hostProfile, scenario *string, failOnRate *float64) {
	fs.StringVar(&cfg.BaseURL, "base-url", "", "repin-platform ingest base URL (required)")
	fs.StringVar(authMode, "auth-mode", string(AuthModeToken), "auth mode: token or mtls")
	fs.StringVar(&cfg.TokenEnv, "token-env", "REPIN_SIM_TOKEN", "env var holding the bearer token")
	fs.StringVar(&cfg.TokenFile, "token-file", "", "file holding the bearer token")
	fs.StringVar(&cfg.CertFile, "cert", "", "client certificate PEM file (mtls)")
	fs.StringVar(&cfg.KeyFile, "key", "", "client key PEM file (mtls)")
	fs.StringVar(&cfg.CAFile, "ca", "", "CA PEM file to trust the server (mtls)")
	fs.DurationVar(&cfg.Timeout, "timeout", 10*time.Second, "per-request timeout")
	fs.IntVar(&cfg.MaxRetries, "max-retries", 5, "max retry attempts per send")

	fs.IntVar(&cfg.Hosts, "hosts", 50, "number of simulated hosts (1 to 10000+)")
	fs.StringVar(hostProfile, "host-profile", string(HostProfileVM), "host profile: vm, k8s-pod, or mixed")
	fs.StringVar(&cfg.HostPrefix, "host-prefix", "sim", "synthetic host_id prefix")
	fs.DurationVar(&cfg.Interval, "interval", 30*time.Second, "heartbeat tick interval")
	fs.IntVar(&cfg.SnapshotEvery, "snapshot-every", 3, "send a snapshot every N ticks")
	fs.DurationVar(&cfg.Duration, "duration", 0, "total run duration (0 = run --ticks cycles then exit)")
	fs.IntVar(&cfg.Ticks, "ticks", 2, "number of tick rounds when --duration=0")
	fs.Float64Var(&cfg.Jitter, "jitter", 0.1, "schedule jitter ratio")
	fs.IntVar(&cfg.Workers, "workers", 0, "bounded sender goroutines (default min(hosts,64))")
	fs.Float64Var(&cfg.RPS, "rps", 0, "optional global requests/sec cap (0 = unlimited within --workers)")
	fs.Int64Var(&cfg.Seed, "seed", 1, "seed for deterministic reproducible runs")

	fs.StringVar(scenario, "scenario", string(ScenarioSteady), "scenario: steady, drift, failures, stale, spoof-tenant, churn")
	fs.Float64Var(&cfg.StaleRatio, "stale-ratio", 0.2, "fraction of hosts that go stale (scenario=stale)")
	fs.IntVar(&cfg.StaleAfterTick, "stale-after-tick", 1, "tick after which stale hosts stop emitting")
	fs.StringVar(&cfg.SpoofTenant, "spoof-tenant", "spoofed-tenant", "spoofed tenant id (scenario=spoof-tenant)")
	fs.BoolVar(&cfg.JSON, "json", false, "emit final run report as JSON to stdout")
	fs.BoolVar(&cfg.DryRun, "dry-run", false, "validate config and payloads without sending any network traffic")
	fs.Float64Var(failOnRate, "fail-on-error-rate", -1, "fail (exit 1) if the unexpected error rate exceeds this threshold")
}

// parseFlags parses args into a Config. fatalExit is true when flag.Parse
// itself handled a fatal condition (e.g. -h) and already wrote output;
// callers should exit immediately without printing err again.
func parseFlags(args []string, stderr io.Writer) (cfg Config, fatalExit bool, err error) {
	fs := flag.NewFlagSet("repin-sim", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		authMode    string
		hostProfile string
		scenario    string
		failOnRate  float64
	)

	registerFlags(fs, &cfg, &authMode, &hostProfile, &scenario, &failOnRate)

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return Config{}, true, nil
		}
		return Config{}, false, err
	}

	cfg.AuthMode = AuthMode(authMode)
	cfg.HostProfile = HostProfile(hostProfile)
	cfg.Scenario = Scenario(scenario)
	if !math.IsNaN(failOnRate) && failOnRate >= 0 {
		cfg.HasFailOnErrorRate = true
		cfg.FailOnErrorRate = failOnRate
	}
	if cfg.Workers <= 0 {
		cfg.Workers = cfg.Hosts
		if cfg.Workers > 64 {
			cfg.Workers = 64
		}
		if cfg.Workers <= 0 {
			cfg.Workers = 1
		}
	}

	if err := cfg.Validate(); err != nil {
		return Config{}, false, err
	}
	return cfg, false, nil
}
