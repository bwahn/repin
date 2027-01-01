package adapter

import (
	"fmt"
	"regexp"
	"strings"
)

// nginxDefaultAllowPaths is the canonical default allowlist for the nginx
// target: the immutable versions root (standard layout
// /opt/nginx/versions/<version>/), plus the external config/runtime/log
// directories repin never places inside a version directory.
var nginxDefaultAllowPaths = []string{"/opt/nginx", "/var/lib/nginx", "/var/log/nginx"}

// nginxAdapter is the concrete Adapter for TargetNginx.
type nginxAdapter struct{}

func (nginxAdapter) Name() Target { return TargetNginx }

func (nginxAdapter) DefaultAllowPaths() []string {
	out := make([]string, len(nginxDefaultAllowPaths))
	copy(out, nginxDefaultAllowPaths)
	return out
}

// systemdUnitPattern restricts a systemd unit name to a conservative,
// argv-safe shape: must start with an alphanumeric, end in ".service", and
// never start with '-' (flag injection).
var systemdUnitPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.@-]*\.service$`)

// validatePathArg rejects empty, NUL-containing, flag-injecting (leading
// '-'), or non-absolute values for a path-shaped nginx CLI argument
// (prefix, conf, or the nginx binary path itself). Allowlist containment
// and symlink-escape checks against a configured AllowPaths are the
// caller's responsibility (internal/manifest, internal/swapper): this
// package is stdlib-only and has no notion of an allowlist policy.
func validatePathArg(name, value string) error {
	if value == "" {
		return fmt.Errorf("adapter: %s must not be empty", name)
	}
	if strings.ContainsRune(value, 0) {
		return fmt.Errorf("adapter: %s must not contain a NUL byte", name)
	}
	if strings.HasPrefix(value, "-") {
		return fmt.Errorf("adapter: %s must not start with '-'", name)
	}
	if !strings.HasPrefix(value, "/") {
		return fmt.Errorf("adapter: %s must be an absolute path", name)
	}
	return nil
}

// ValidateNginxPrefix validates the nginx_prefix manifest field / -p flag
// value (syntactic only; allowlist containment is checked elsewhere).
func ValidateNginxPrefix(prefix string) error {
	return validatePathArg("nginx_prefix", prefix)
}

// ValidateNginxConf validates the nginx_conf manifest field / -c flag value
// (syntactic only; allowlist containment is checked elsewhere).
func ValidateNginxConf(conf string) error {
	return validatePathArg("nginx_conf", conf)
}

// ValidateNginxBinary validates a staged or installed nginx binary path
// (syntactic only; allowlist containment is checked elsewhere).
func ValidateNginxBinary(bin string) error {
	return validatePathArg("nginx binary path", bin)
}

// ValidateSystemdUnit validates a systemd_unit manifest field value: must
// not be empty, must not contain a NUL byte, must not start with '-' (flag
// injection against systemctl), and must match systemdUnitPattern.
func ValidateSystemdUnit(unit string) error {
	if unit == "" {
		return fmt.Errorf("adapter: systemd_unit must not be empty")
	}
	if strings.ContainsRune(unit, 0) {
		return fmt.Errorf("adapter: systemd_unit must not contain a NUL byte")
	}
	if strings.HasPrefix(unit, "-") {
		return fmt.Errorf("adapter: systemd_unit must not start with '-'")
	}
	if !systemdUnitPattern.MatchString(unit) {
		return fmt.Errorf("adapter: systemd_unit %q is invalid", unit)
	}
	return nil
}

// NginxPreflightArgs returns the fixed argv for `nginx -t -p <prefix> -c
// <conf>`. Never "-T": that flag dumps full config contents and paths,
// which would leak into logs/output.
func NginxPreflightArgs(prefix, conf string) ([]string, error) {
	if err := ValidateNginxPrefix(prefix); err != nil {
		return nil, err
	}
	if err := ValidateNginxConf(conf); err != nil {
		return nil, err
	}
	return []string{"-t", "-p", prefix, "-c", conf}, nil
}

// NginxStopArgs returns the fixed argv for `nginx -p <prefix> -c <conf> -s
// stop`, used by the "direct" runner mode before the symlink swap.
func NginxStopArgs(prefix, conf string) ([]string, error) {
	if err := ValidateNginxPrefix(prefix); err != nil {
		return nil, err
	}
	if err := ValidateNginxConf(conf); err != nil {
		return nil, err
	}
	return []string{"-p", prefix, "-c", conf, "-s", "stop"}, nil
}

// NginxStartArgs returns the fixed argv for `nginx -p <prefix> -c <conf>`,
// used by the "direct" runner mode after the symlink swap.
func NginxStartArgs(prefix, conf string) ([]string, error) {
	if err := ValidateNginxPrefix(prefix); err != nil {
		return nil, err
	}
	if err := ValidateNginxConf(conf); err != nil {
		return nil, err
	}
	return []string{"-p", prefix, "-c", conf}, nil
}

// SystemdArgs returns the fixed argv for `systemctl <action> <unit>`,
// restricted to action in {"stop", "start"} (never "restart": the binary
// swap must happen between the two, per the "direct" mode rationale).
func SystemdArgs(action, unit string) ([]string, error) {
	switch action {
	case "stop", "start":
	default:
		return nil, fmt.Errorf("adapter: systemd action must be \"stop\" or \"start\", got %q", action)
	}
	if err := ValidateSystemdUnit(unit); err != nil {
		return nil, err
	}
	return []string{action, unit}, nil
}
