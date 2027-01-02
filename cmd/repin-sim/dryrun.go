package main

import (
	"encoding/json"
	"fmt"

	"github.com/bwahn/repin/pkg/telemetry"
)

// dryRunTicks bounds how many tick rounds --dry-run validates per host
// when the run is duration-governed (--duration > 0, so there is no fixed
// tick count to replay); it is also used as a floor for a very large
// --ticks value, since dry-run's purpose is payload/digest validation,
// not simulating the full run length.
const dryRunTicks = 2

// dryRun validates every host's generated payload for up to
// dryRunTicks (or --ticks, whichever is smaller) rounds, without any
// network I/O: every heartbeat/snapshot must round-trip through
// telemetry.Decode{Heartbeat,FleetSnapshot} (the same strict validation
// repin-platform applies) and every snapshot's digest_sha256 must match
// telemetry.ComputeDigestSHA256.
func dryRun(cfg Config) (Report, error) {
	scenario, err := NewScenario(cfg)
	if err != nil {
		return Report{}, err
	}

	ticks := cfg.EffectiveTicks()
	if ticks <= 0 || ticks > dryRunTicks {
		ticks = dryRunTicks
	}

	metrics := NewMetrics()
	for i := 0; i < cfg.Hosts; i++ {
		host := NewHostState(cfg, i)
		for tick := 0; tick < ticks; tick++ {
			if !scenario.Active(host, tick) {
				continue
			}

			hb := scenario.Heartbeat(host, tick)
			if err := validateHeartbeat(hb); err != nil {
				return Report{}, fmt.Errorf("host %s tick %d: %w", host.HostID, tick, err)
			}
			metrics.RecordAttempt(true, false, 1, 0, "", 0)

			if cfg.SnapshotEvery > 0 && tick%cfg.SnapshotEvery == 0 {
				snap := scenario.Snapshot(host, tick)
				if err := validateSnapshot(snap); err != nil {
					return Report{}, fmt.Errorf("host %s tick %d: %w", host.HostID, tick, err)
				}
				metrics.RecordAttempt(true, false, 1, 0, "", 0)
			}
		}
	}

	return metrics.Finish(), nil
}

func validateHeartbeat(hb *telemetry.Heartbeat) error {
	raw, err := json.Marshal(hb)
	if err != nil {
		return fmt.Errorf("marshaling heartbeat: %w", err)
	}
	if _, err := telemetry.DecodeHeartbeat(raw); err != nil {
		return fmt.Errorf("decoding generated heartbeat: %w", err)
	}
	return nil
}

func validateSnapshot(snap *telemetry.FleetSnapshot) error {
	wantDigest, err := telemetry.ComputeDigestSHA256(*snap)
	if err != nil {
		return fmt.Errorf("computing digest: %w", err)
	}
	if snap.DigestSHA256 != wantDigest {
		return fmt.Errorf("digest_sha256 %q does not match recomputed %q", snap.DigestSHA256, wantDigest)
	}

	raw, err := json.Marshal(snap)
	if err != nil {
		return fmt.Errorf("marshaling snapshot: %w", err)
	}
	if _, err := telemetry.DecodeFleetSnapshot(raw); err != nil {
		return fmt.Errorf("decoding generated snapshot: %w", err)
	}
	return nil
}
