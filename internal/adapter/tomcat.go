package adapter

// tomcatDefaultAllowPaths is the canonical default allowlist for the
// tomcat target, per docs/architecture.md.
var tomcatDefaultAllowPaths = []string{"/opt/tomcat", "/opt/java", "/var/lib/tomcat"}

// tomcatAdapter is the concrete Adapter for TargetTomcat.
type tomcatAdapter struct{}

func (tomcatAdapter) Name() Target { return TargetTomcat }

func (tomcatAdapter) DefaultAllowPaths() []string {
	out := make([]string, len(tomcatDefaultAllowPaths))
	copy(out, tomcatDefaultAllowPaths)
	return out
}
