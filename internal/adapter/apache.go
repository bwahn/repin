package adapter

// apacheDefaultAllowPaths is the canonical default allowlist for the apache
// target: the immutable versions root (standard layout
// /opt/apache/versions/<version>/, holding bin/httpd), plus the external
// server-root/config/log directories repin never places inside a version
// directory.
var apacheDefaultAllowPaths = []string{"/opt/apache", "/var/lib/apache", "/var/log/apache"}

// apacheAdapter is the concrete Adapter for TargetApache.
type apacheAdapter struct{}

func (apacheAdapter) Name() Target { return TargetApache }

func (apacheAdapter) DefaultAllowPaths() []string {
	out := make([]string, len(apacheDefaultAllowPaths))
	copy(out, apacheDefaultAllowPaths)
	return out
}

// ValidateApacheServerRoot validates the apache_server_root manifest field /
// -d flag value (syntactic only; allowlist containment is checked
// elsewhere).
func ValidateApacheServerRoot(root string) error {
	return validatePathArg("apache_server_root", root)
}

// ValidateApacheConf validates the apache_conf manifest field / -f flag
// value (syntactic only; allowlist containment is checked elsewhere).
func ValidateApacheConf(conf string) error {
	return validatePathArg("apache_conf", conf)
}

// ValidateApacheBinary validates a staged or installed httpd binary path
// (syntactic only; allowlist containment is checked elsewhere).
func ValidateApacheBinary(bin string) error {
	return validatePathArg("httpd binary path", bin)
}

// ApachePreflightArgs returns the fixed argv for `httpd -d <serverRoot> -f
// <conf> -t`. Never "-S" or "-D DUMP_*", which dump vhost/module/define
// details that would leak into logs/output.
func ApachePreflightArgs(serverRoot, conf string) ([]string, error) {
	if err := ValidateApacheServerRoot(serverRoot); err != nil {
		return nil, err
	}
	if err := ValidateApacheConf(conf); err != nil {
		return nil, err
	}
	return []string{"-d", serverRoot, "-f", conf, "-t"}, nil
}

// ApacheStopArgs returns the fixed argv for `httpd -d <serverRoot> -f <conf>
// -k stop`, used by the "direct" runner mode before the symlink swap.
func ApacheStopArgs(serverRoot, conf string) ([]string, error) {
	if err := ValidateApacheServerRoot(serverRoot); err != nil {
		return nil, err
	}
	if err := ValidateApacheConf(conf); err != nil {
		return nil, err
	}
	return []string{"-d", serverRoot, "-f", conf, "-k", "stop"}, nil
}

// ApacheStartArgs returns the fixed argv for `httpd -d <serverRoot> -f
// <conf> -k start`, used by the "direct" runner mode after the symlink
// swap.
func ApacheStartArgs(serverRoot, conf string) ([]string, error) {
	if err := ValidateApacheServerRoot(serverRoot); err != nil {
		return nil, err
	}
	if err := ValidateApacheConf(conf); err != nil {
		return nil, err
	}
	return []string{"-d", serverRoot, "-f", conf, "-k", "start"}, nil
}
