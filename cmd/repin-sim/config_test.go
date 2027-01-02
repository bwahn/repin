package main

import (
	"flag"
	"testing"
)

func validConfig() Config {
	return Config{
		BaseURL:       "https://example.com",
		AuthMode:      AuthModeToken,
		TokenEnv:      "REPIN_SIM_TOKEN",
		Hosts:         10,
		HostProfile:   HostProfileVM,
		HostPrefix:    "sim",
		Interval:      30_000_000_000, // 30s in ns
		SnapshotEvery: 3,
		Ticks:         2,
		Workers:       4,
		Seed:          1,
		Scenario:      ScenarioSteady,
		StaleRatio:    0.2,
		Timeout:       10_000_000_000,
		MaxRetries:    5,
	}
}

func TestConfigValidate_Valid(t *testing.T) {
	if err := validConfig().Validate(); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}
}

func TestConfigValidate_MissingBaseURL(t *testing.T) {
	cfg := validConfig()
	cfg.BaseURL = ""
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error for missing --base-url")
	}
}

func TestConfigValidate_InvalidScenario(t *testing.T) {
	cfg := validConfig()
	cfg.Scenario = Scenario("not-a-scenario")
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error for invalid --scenario")
	}
}

func TestConfigValidate_InvalidHosts(t *testing.T) {
	for _, hosts := range []int{0, -1} {
		cfg := validConfig()
		cfg.Hosts = hosts
		if err := cfg.Validate(); err == nil {
			t.Fatalf("expected error for --hosts=%d", hosts)
		}
	}
}

func TestConfigValidate_InvalidStaleRatio(t *testing.T) {
	for _, ratio := range []float64{-0.1, 1.1} {
		cfg := validConfig()
		cfg.StaleRatio = ratio
		if err := cfg.Validate(); err == nil {
			t.Fatalf("expected error for --stale-ratio=%v", ratio)
		}
	}
}

func TestConfigValidate_BothTokenSourcesSet(t *testing.T) {
	cfg := validConfig()
	cfg.TokenEnv = "REPIN_SIM_TOKEN"
	cfg.TokenFile = "/tmp/token"
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error when both --token-env and --token-file are set")
	}
}

func TestConfigValidate_MTLSMissingCertKey(t *testing.T) {
	cfg := validConfig()
	cfg.AuthMode = AuthModeMTLS
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error for --auth-mode mtls without --cert/--key")
	}
}

func TestConfigValidate_SpoofTenantRequiresValue(t *testing.T) {
	cfg := validConfig()
	cfg.Scenario = ScenarioSpoofTenant
	cfg.SpoofTenant = ""
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error for --scenario spoof-tenant with empty --spoof-tenant")
	}
}

func TestConfigValidate_ZeroDurationRequiresTicks(t *testing.T) {
	cfg := validConfig()
	cfg.Duration = 0
	cfg.Ticks = 0
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error for --duration=0 with --ticks=0")
	}
}

// TestNoRawTokenFlag asserts repin-sim never registers a raw --token flag:
// the bearer token must come from --token-env or --token-file only.
func TestNoRawTokenFlag(t *testing.T) {
	fs := flag.NewFlagSet("repin-sim", flag.ContinueOnError)
	var cfg Config
	var authMode, hostProfile, scenario string
	var failOnRate float64
	registerFlags(fs, &cfg, &authMode, &hostProfile, &scenario, &failOnRate)

	fs.VisitAll(func(f *flag.Flag) {
		if f.Name == "token" {
			t.Fatal("repin-sim must not register a raw --token flag")
		}
	})
}
