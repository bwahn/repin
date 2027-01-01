// Package adapter defines the per-target (tomcat, jdk, ...) abstraction
// that repin-agent's core packages (inventory, manifest, swapper, artifact)
// delegate target-specific defaults and behavior to. Stdlib only: this
// package must never import internal/inventory, internal/manifest,
// internal/artifact, internal/swapper, or internal/masker, so it stays
// free of import cycles as more targets are added.
package adapter

import "fmt"

// Target identifies a supported upgrade target.
type Target string

// TargetTomcat and TargetNginx are the Targets registered in v0.1.
const TargetTomcat Target = "tomcat"

// TargetNginx identifies the nginx adapter.
const TargetNginx Target = "nginx"

// TargetApache identifies the Apache HTTP Server (httpd) adapter.
const TargetApache Target = "apache"

// Adapter exposes target-specific behavior that would otherwise be
// duplicated or hardcoded across internal/* packages.
type Adapter interface {
	// Name returns the Target this Adapter implements.
	Name() Target
	// DefaultAllowPaths returns a fresh copy of this target's default path
	// allowlist. Callers may freely mutate the returned slice.
	DefaultAllowPaths() []string
}

var registry = map[Target]Adapter{
	TargetTomcat: tomcatAdapter{},
	TargetNginx:  nginxAdapter{},
	TargetApache: apacheAdapter{},
}

// For returns the Adapter registered for t, or an error if t is unknown or
// unsupported. Callers must treat an error as fail-closed: never fall back
// to another target's Adapter.
func For(t Target) (Adapter, error) {
	a, ok := registry[t]
	if !ok {
		return nil, fmt.Errorf("adapter: unsupported target %q", string(t))
	}
	return a, nil
}

// DefaultAllowPaths returns target t's default path allowlist via its
// registered Adapter, or an error if t is unknown or unsupported.
func DefaultAllowPaths(t Target) ([]string, error) {
	a, err := For(t)
	if err != nil {
		return nil, err
	}
	return a.DefaultAllowPaths(), nil
}
