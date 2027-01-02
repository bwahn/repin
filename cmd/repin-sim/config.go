// Command repin-sim is a stdlib-only virtual fleet load and scenario
// simulator for repin-platform's ingest endpoints. It never opens an
// inbound listener, never polls for commands, and performs outbound
// telemetry simulation only, reusing internal/reporter as its transport.
package main

import (
	"errors"
	"fmt"
	"time"
)

// AuthMode selects how repin-sim authenticates simulated hosts to
// repin-platform, mirroring reporter.AuthMode's two real options.
type AuthMode string

const (
	AuthModeToken AuthMode = "token"
	AuthModeMTLS  AuthMode = "mtls"
)

// HostProfile selects the synthetic host_id naming and platform/churn
// traits scenarios.go assigns to generated hosts.
type HostProfile string

const (
	HostProfileVM    HostProfile = "vm"
	HostProfileK8s   HostProfile = "k8s-pod"
	HostProfileMixed HostProfile = "mixed"
)

// Scenario selects the payload generator scenarios.go uses.
type Scenario string

const (
	ScenarioSteady      Scenario = "steady"
	ScenarioDrift       Scenario = "drift"
	ScenarioFailures    Scenario = "failures"
	ScenarioStale       Scenario = "stale"
	ScenarioSpoofTenant Scenario = "spoof-tenant"
	ScenarioChurn       Scenario = "churn"
)

// Config holds every repin-sim run parameter, populated by main.go's flag
// parsing and validated independently of it via Validate.
type Config struct {
	// Connection & auth.
	BaseURL    string
	AuthMode   AuthMode
	TokenEnv   string
	TokenFile  string
	CertFile   string
	KeyFile    string
	CAFile     string
	Timeout    time.Duration
	MaxRetries int

	// Fleet & load shaping.
	Hosts         int
	HostProfile   HostProfile
	HostPrefix    string
	Interval      time.Duration
	SnapshotEvery int
	Duration      time.Duration
	Ticks         int
	Jitter        float64
	Workers       int
	RPS           float64
	Seed          int64

	// Output & scenarios.
	Scenario           Scenario
	StaleRatio         float64
	StaleAfterTick     int
	SpoofTenant        string
	JSON               bool
	DryRun             bool
	FailOnErrorRate    float64
	HasFailOnErrorRate bool
}

var validScenarios = map[Scenario]bool{
	ScenarioSteady:      true,
	ScenarioDrift:       true,
	ScenarioFailures:    true,
	ScenarioStale:       true,
	ScenarioSpoofTenant: true,
	ScenarioChurn:       true,
}

var validHostProfiles = map[HostProfile]bool{
	HostProfileVM:    true,
	HostProfileK8s:   true,
	HostProfileMixed: true,
}

// Validate checks cfg for internal consistency, independent of how it was
// constructed (flag parsing or a test building Config directly). It does
// not perform any I/O (no env var or file reads) — those are resolved
// later, by internal/reporter.Config.Validate, once repin-sim builds its
// own reporter.Config from this one.
func (cfg Config) Validate() error {
	if cfg.BaseURL == "" {
		return errors.New("--base-url is required")
	}

	switch cfg.AuthMode {
	case AuthModeToken, AuthModeMTLS:
	default:
		return fmt.Errorf("--auth-mode %q must be %q or %q", cfg.AuthMode, AuthModeToken, AuthModeMTLS)
	}
	if cfg.AuthMode == AuthModeToken {
		if cfg.TokenEnv != "" && cfg.TokenFile != "" {
			return errors.New("--token-env and --token-file are mutually exclusive")
		}
	}
	if cfg.AuthMode == AuthModeMTLS {
		if cfg.CertFile == "" || cfg.KeyFile == "" {
			return errors.New("--auth-mode mtls requires --cert and --key")
		}
	}

	if !validScenarios[cfg.Scenario] {
		return fmt.Errorf("--scenario %q is not a recognized scenario", cfg.Scenario)
	}
	if !validHostProfiles[cfg.HostProfile] {
		return fmt.Errorf("--host-profile %q must be %q, %q, or %q", cfg.HostProfile, HostProfileVM, HostProfileK8s, HostProfileMixed)
	}
	if cfg.Scenario == ScenarioSpoofTenant && cfg.SpoofTenant == "" {
		return errors.New("--scenario spoof-tenant requires a non-empty --spoof-tenant")
	}

	if cfg.Hosts <= 0 {
		return fmt.Errorf("--hosts must be > 0, got %d", cfg.Hosts)
	}
	if cfg.HostPrefix == "" {
		return errors.New("--host-prefix must not be empty")
	}
	if cfg.Workers <= 0 {
		return fmt.Errorf("--workers must be > 0, got %d", cfg.Workers)
	}
	if cfg.RPS < 0 {
		return fmt.Errorf("--rps must be >= 0, got %v", cfg.RPS)
	}
	if cfg.Interval <= 0 {
		return fmt.Errorf("--interval must be > 0, got %v", cfg.Interval)
	}
	if cfg.SnapshotEvery <= 0 {
		return fmt.Errorf("--snapshot-every must be > 0, got %d", cfg.SnapshotEvery)
	}
	if cfg.Duration < 0 {
		return fmt.Errorf("--duration must be >= 0, got %v", cfg.Duration)
	}
	if cfg.Duration == 0 && cfg.Ticks <= 0 {
		return fmt.Errorf("--ticks must be > 0 when --duration is 0, got %d", cfg.Ticks)
	}
	if cfg.Jitter < 0 {
		return fmt.Errorf("--jitter must be >= 0, got %v", cfg.Jitter)
	}
	if cfg.Timeout <= 0 {
		return fmt.Errorf("--timeout must be > 0, got %v", cfg.Timeout)
	}
	if cfg.MaxRetries < 0 {
		return fmt.Errorf("--max-retries must be >= 0, got %d", cfg.MaxRetries)
	}

	if cfg.StaleRatio < 0 || cfg.StaleRatio > 1 {
		return fmt.Errorf("--stale-ratio must be in [0,1], got %v", cfg.StaleRatio)
	}
	if cfg.StaleAfterTick < 0 {
		return fmt.Errorf("--stale-after-tick must be >= 0, got %d", cfg.StaleAfterTick)
	}
	if cfg.HasFailOnErrorRate && (cfg.FailOnErrorRate < 0 || cfg.FailOnErrorRate > 1) {
		return fmt.Errorf("--fail-on-error-rate must be in [0,1], got %v", cfg.FailOnErrorRate)
	}

	return nil
}

// EffectiveTicks returns the number of dispatch rounds runner.go should
// execute: when Duration > 0, ticks run until elapsed wall time reaches
// Duration (signaled by returning 0, a sentinel meaning "duration-governed,
// not tick-count-governed"); otherwise it returns Ticks.
func (cfg Config) EffectiveTicks() int {
	if cfg.Duration > 0 {
		return 0
	}
	return cfg.Ticks
}
