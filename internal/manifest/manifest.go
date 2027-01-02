// Package manifest implements the read-only `verify` step: strict JSON
// parsing, Ed25519 signature verification over the canonical payload, and
// typed field validation against docs/manifest-schema.md. This package is
// verify-only — it never signs anything (signing stays in
// manifest_test.go), never downloads an artifact, and never mutates any
// path. Stdlib only.
package manifest

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/bwahn/repin/internal/adapter"
	"github.com/bwahn/repin/internal/strictjson"
	"github.com/bwahn/repin/pkg/spec"
)

// Limits enforced by this package. docs/manifest-schema.md leaves exact
// numbers unspecified for these, so the values below are this package's
// chosen defaults (reported alongside test output).
const (
	// MaxManifestBytes bounds the raw input size checked before any
	// decoding happens.
	MaxManifestBytes = 64 * 1024
	// DefaultMaxFatalPatterns bounds how many entries fatal_log_patterns
	// may contain.
	DefaultMaxFatalPatterns = 64
	// DefaultMaxFatalPatternLen bounds the length of a single
	// fatal_log_patterns entry.
	DefaultMaxFatalPatternLen = 256
	// MaxHealthcheckTimeoutSeconds bounds healthcheck.http.timeout_seconds.
	MaxHealthcheckTimeoutSeconds = 300
)

// Options controls allowlist, local-artifact, clock, and bound behavior for
// Verify. Every field has a safe default applied by Verify so callers only
// need to set what they want to override.
type Options struct {
	// AllowPaths is the explicit path allowlist. If nil, it defaults to
	// the verified manifest's target's adapter defaults: tomcat/jdk get
	// {"/opt/tomcat", "/opt/java", "/var/lib/tomcat"}; nginx gets
	// {"/opt/nginx", "/var/lib/nginx", "/var/log/nginx"} (see
	// internal/adapter).
	AllowPaths []string
	// AllowLocalArtifact gates artifact.local_path. Default false.
	AllowLocalArtifact bool
	// Now supplies the current time for expires_at checks. Default time.Now.
	Now func() time.Time
	// MaxFatalPatterns bounds fatal_log_patterns length. Default
	// DefaultMaxFatalPatterns.
	MaxFatalPatterns int
	// MaxFatalPatternLen bounds each fatal_log_patterns entry's length.
	// Default DefaultMaxFatalPatternLen.
	MaxFatalPatternLen int
}

// defaultAllowPathsForTarget returns target's default path allowlist via
// internal/adapter. jdk has no registered adapter (it shares tomcat's
// layout in v0.1), so it falls back to the tomcat adapter's defaults,
// preserving pre-nginx behavior exactly; nginx gets its own adapter
// defaults rather than tomcat's paths.
func defaultAllowPathsForTarget(t spec.TargetKind) []string {
	at := adapter.TargetTomcat
	switch t {
	case spec.TargetNginx:
		at = adapter.TargetNginx
	case spec.TargetApache:
		at = adapter.TargetApache
	}
	paths, err := adapter.DefaultAllowPaths(at)
	if err != nil {
		panic(err) // unreachable: at is always registered
	}
	return paths
}

func (o Options) withDefaults() Options {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.MaxFatalPatterns <= 0 {
		o.MaxFatalPatterns = DefaultMaxFatalPatterns
	}
	if o.MaxFatalPatternLen <= 0 {
		o.MaxFatalPatternLen = DefaultMaxFatalPatternLen
	}
	return o
}

// canonicalTopLevelKeys are the exact (case-sensitive) field names allowed
// at the root of a manifest JSON document, per spec.Manifest's flattened
// (embedded) shape. encoding/json's DisallowUnknownFields falls back to a
// case-insensitive match before rejecting a key, so e.g. "Task_Id" would
// silently populate TaskID without this extra check. This check is applied
// to the root object only; nested objects (artifact, healthcheck, ...) rely
// on DisallowUnknownFields alone and so remain subject to that same
// case-insensitive fallback — a documented, accepted gap for v0.1.
var canonicalTopLevelKeys = map[string]bool{
	"task_id":            true,
	"target":             true,
	"symlink_path":       true,
	"catalina_base":      true,
	"service_name":       true,
	"runner_mode":        true,
	"nginx_prefix":       true,
	"nginx_conf":         true,
	"apache_server_root": true,
	"apache_conf":        true,
	"systemd_unit":       true,
	"artifact":           true,
	"healthcheck":        true,
	"fatal_log_patterns": true,
	"expires_at":         true,
	"signature":          true,
	"artifact_origin":    true,
	"platform":           true,
}

// maxJSONDepth bounds the nesting depth checkJSONStructure will walk, per
// the v0.3.0 PR1 task's "enforce max depth 64" requirement. A manifest
// legitimately never nests anywhere near this deep; the bound exists purely
// to fail closed against a hostile, deeply-nested document before it is
// otherwise fully walked.
const maxJSONDepth = 64

// checkJSONStructure walks raw as a token stream (without building any Go
// value) to reject duplicate keys at any nesting depth and non-exact-case
// or unknown keys at the root, via the shared internal/strictjson walker.
// It also surfaces malformed JSON early with a clear error, and rejects
// documents nested deeper than maxJSONDepth.
func checkJSONStructure(raw []byte) error {
	if err := strictjson.CheckStructure(raw, maxJSONDepth, func(k string) bool { return canonicalTopLevelKeys[k] }); err != nil {
		return fmt.Errorf("manifest: %w", errors.New(strings.TrimPrefix(err.Error(), "strictjson: ")))
	}
	return nil
}

// CanonicalBytes serializes p the way both signer and verifier must, per
// docs/manifest-schema.md "Canonicalization rule": compact JSON via
// json.Encoder with SetEscapeHTML(false), trailing newline trimmed.
func CanonicalBytes(p spec.ManifestPayload) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(p); err != nil {
		return nil, fmt.Errorf("manifest: canonicalizing payload: %w", err)
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// Verify strictly parses raw as a manifest, checks its Ed25519 signature
// over the canonical payload, and validates every typed field against
// docs/manifest-schema.md. It performs no network calls and no filesystem
// mutation; path fields are only read (via filepath.EvalSymlinks) to check
// allowlist containment. raw must be the exact bytes to trust end-to-end
// (see docs/architecture.md "TOCTOU note") — callers must not re-read the
// manifest from disk after calling Verify.
func Verify(raw []byte, pub ed25519.PublicKey, opts Options) (*spec.Manifest, error) {
	o := opts.withDefaults()

	if len(raw) == 0 {
		return nil, errors.New("manifest: empty input")
	}
	if len(raw) > MaxManifestBytes {
		return nil, fmt.Errorf("manifest: input size %d exceeds max %d bytes", len(raw), MaxManifestBytes)
	}

	if err := checkJSONStructure(raw); err != nil {
		return nil, err
	}

	var m spec.Manifest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("manifest: decode: %w", err)
	}
	if err := strictjson.CheckTrailing(dec); err != nil {
		return nil, fmt.Errorf("manifest: %w", errors.New(strings.TrimPrefix(err.Error(), "strictjson: ")))
	}

	if len(pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("manifest: public key must be %d bytes, got %d", ed25519.PublicKeySize, len(pub))
	}

	if strings.ContainsAny(m.Signature, " \t\r\n") {
		return nil, errors.New("manifest: signature must not contain whitespace")
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(m.Signature)
	if err != nil {
		return nil, fmt.Errorf("manifest: signature is not valid base64: %w", err)
	}
	if len(sig) != ed25519.SignatureSize {
		return nil, fmt.Errorf("manifest: signature must be %d bytes, got %d", ed25519.SignatureSize, len(sig))
	}

	canonical, err := CanonicalBytes(m.ManifestPayload)
	if err != nil {
		return nil, err
	}
	if !ed25519.Verify(pub, canonical, sig) {
		return nil, errors.New("manifest: signature verification failed")
	}

	if err := validatePayload(&m.ManifestPayload, o); err != nil {
		return nil, err
	}

	return &m, nil
}

func validatePayload(p *spec.ManifestPayload, o Options) error {
	if p.TaskID == "" || !taskIDRe.MatchString(p.TaskID) || strings.Contains(p.TaskID, "..") {
		return fmt.Errorf("manifest: task_id %q is not a safe identifier", p.TaskID)
	}

	switch p.Target {
	case spec.TargetTomcat, spec.TargetJDK, spec.TargetNginx, spec.TargetApache:
	default:
		return fmt.Errorf("manifest: target %q must be %q, %q, %q, or %q", p.Target, spec.TargetTomcat, spec.TargetJDK, spec.TargetNginx, spec.TargetApache)
	}

	allowPaths := o.AllowPaths
	if allowPaths == nil {
		allowPaths = defaultAllowPathsForTarget(p.Target)
	}
	allowRoots := resolveAllowRoots(allowPaths)

	if _, err := checkAllowlistedPath(p.SymlinkPath, "symlink_path", allowRoots); err != nil {
		return err
	}

	switch p.Target {
	case spec.TargetTomcat:
		if p.CatalinaBase == "" {
			return errors.New(`manifest: catalina_base is required when target is "tomcat"`)
		}
		if _, err := checkAllowlistedPath(p.CatalinaBase, "catalina_base", allowRoots); err != nil {
			return err
		}
		if cleanNoTrailingSlash(p.SymlinkPath) == cleanNoTrailingSlash(p.CatalinaBase) {
			return errors.New("manifest: catalina_base must be distinct from symlink_path")
		}
		if p.NginxPrefix != "" || p.NginxConf != "" || p.SystemdUnit != "" {
			return errors.New(`manifest: nginx_prefix, nginx_conf, and systemd_unit must be omitted when target is "tomcat"`)
		}
		if p.ApacheServerRoot != "" || p.ApacheConf != "" {
			return errors.New(`manifest: apache_server_root and apache_conf must be omitted when target is "tomcat"`)
		}
	case spec.TargetJDK:
		if p.CatalinaBase != "" {
			return errors.New(`manifest: catalina_base must be omitted when target is "jdk"`)
		}
		if p.NginxPrefix != "" || p.NginxConf != "" || p.SystemdUnit != "" {
			return errors.New(`manifest: nginx_prefix, nginx_conf, and systemd_unit must be omitted when target is "jdk"`)
		}
		if p.ApacheServerRoot != "" || p.ApacheConf != "" {
			return errors.New(`manifest: apache_server_root and apache_conf must be omitted when target is "jdk"`)
		}
	case spec.TargetNginx:
		if p.CatalinaBase != "" {
			return errors.New(`manifest: catalina_base must be omitted when target is "nginx"`)
		}
		if p.ApacheServerRoot != "" || p.ApacheConf != "" {
			return errors.New(`manifest: apache_server_root and apache_conf must be omitted when target is "nginx"`)
		}
		if err := validateNginxFields(p, allowRoots); err != nil {
			return err
		}
	case spec.TargetApache:
		if p.CatalinaBase != "" {
			return errors.New(`manifest: catalina_base must be omitted when target is "apache"`)
		}
		if p.NginxPrefix != "" || p.NginxConf != "" {
			return errors.New(`manifest: nginx_prefix and nginx_conf must be omitted when target is "apache"`)
		}
		if err := validateApacheFields(p, allowRoots); err != nil {
			return err
		}
	}

	if p.ServiceName == "" || !serviceNameRe.MatchString(p.ServiceName) || strings.HasPrefix(p.ServiceName, "-") {
		return fmt.Errorf("manifest: service_name %q is invalid", p.ServiceName)
	}

	switch p.Target {
	case spec.TargetNginx, spec.TargetApache:
		switch p.RunnerMode {
		case spec.RunnerModeSystemd, spec.RunnerModeDirect:
		default:
			return fmt.Errorf("manifest: runner_mode %q must be %q or %q for target %q", p.RunnerMode, spec.RunnerModeSystemd, spec.RunnerModeDirect, p.Target)
		}
	default:
		switch p.RunnerMode {
		case spec.RunnerModeSystemd, spec.RunnerModeCatalina:
		default:
			return fmt.Errorf("manifest: runner_mode %q must be %q or %q for target %q", p.RunnerMode, spec.RunnerModeSystemd, spec.RunnerModeCatalina, p.Target)
		}
	}

	if err := validateArtifact(&p.Artifact, o); err != nil {
		return err
	}
	if err := validateHealthcheck(&p.Healthcheck, allowRoots); err != nil {
		return err
	}
	if err := validateFatalLogPatterns(p.FatalLogPatterns, o); err != nil {
		return err
	}
	if err := validateExpiresAt(p.ExpiresAt, o.Now()); err != nil {
		return err
	}
	if err := validateArtifactOrigin(p.ArtifactOrigin); err != nil {
		return err
	}
	return validatePlatform(p.Platform)
}

// validateArtifactOrigin rejects any non-empty artifact_origin other than
// "binary" or "source_build". An omitted (empty) value always passes,
// keeping every existing manifest valid unchanged.
func validateArtifactOrigin(origin string) error {
	if origin == "" {
		return nil
	}
	switch origin {
	case "binary", "source_build":
		return nil
	default:
		return fmt.Errorf("manifest: artifact_origin %q must be \"binary\" or \"source_build\"", origin)
	}
}

var (
	platformFieldRe    = regexp.MustCompile(`^[a-z0-9._-]{1,32}$`)
	distroMajorFieldRe = regexp.MustCompile(`^\d+$`)
	libcMinRe          = regexp.MustCompile(`^\d+(\.\d+){1,2}$`)
)

// validatePlatform rejects an invalid optional platform spec. A nil spec
// always passes, keeping every existing manifest valid unchanged.
func validatePlatform(p *spec.PlatformSpec) error {
	if p == nil {
		return nil
	}
	if p.OS != "" && !platformFieldRe.MatchString(p.OS) {
		return fmt.Errorf("manifest: platform.os %q is invalid", p.OS)
	}
	if p.Arch != "" && !platformFieldRe.MatchString(p.Arch) {
		return fmt.Errorf("manifest: platform.arch %q is invalid", p.Arch)
	}
	if p.Distro != "" && !platformFieldRe.MatchString(p.Distro) {
		return fmt.Errorf("manifest: platform.distro %q is invalid", p.Distro)
	}
	if p.DistroMajor != "" && !distroMajorFieldRe.MatchString(p.DistroMajor) {
		return fmt.Errorf("manifest: platform.distro_major %q is invalid", p.DistroMajor)
	}
	if p.Libc != "" && p.Libc != "glibc" && p.Libc != "musl" {
		return fmt.Errorf("manifest: platform.libc %q must be \"glibc\" or \"musl\"", p.Libc)
	}
	if p.LibcMin != "" {
		if !libcMinRe.MatchString(p.LibcMin) {
			return fmt.Errorf("manifest: platform.libc_min %q is invalid", p.LibcMin)
		}
		if p.Libc == "" {
			return errors.New("manifest: platform.libc_min requires platform.libc to be set")
		}
	}
	return nil
}

var (
	taskIDRe      = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
	serviceNameRe = regexp.MustCompile(`^[A-Za-z0-9@_.-]+$`)
	versionRe     = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
	sha256Re      = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// validateNginxFields validates nginx_prefix/nginx_conf/systemd_unit,
// required for target == "nginx" (nginx_prefix/nginx_conf back the fixed
// `nginx -p <prefix> -c <conf>` argv used for preflight/stop/start in both
// runner modes; systemd_unit is required only for runner_mode ==
// "systemd").
func validateNginxFields(p *spec.ManifestPayload, allowRoots []string) error {
	if p.NginxPrefix == "" {
		return errors.New(`manifest: nginx_prefix is required when target is "nginx"`)
	}
	if err := adapter.ValidateNginxPrefix(p.NginxPrefix); err != nil {
		return fmt.Errorf("manifest: %w", err)
	}
	if _, err := checkAllowlistedPath(p.NginxPrefix, "nginx_prefix", allowRoots); err != nil {
		return err
	}
	if p.NginxConf == "" {
		return errors.New(`manifest: nginx_conf is required when target is "nginx"`)
	}
	if err := adapter.ValidateNginxConf(p.NginxConf); err != nil {
		return fmt.Errorf("manifest: %w", err)
	}
	if _, err := checkAllowlistedPath(p.NginxConf, "nginx_conf", allowRoots); err != nil {
		return err
	}

	switch p.RunnerMode {
	case spec.RunnerModeDirect:
		if p.SystemdUnit != "" {
			return errors.New(`manifest: systemd_unit must be omitted when runner_mode is "direct"`)
		}
	case spec.RunnerModeSystemd:
		if err := adapter.ValidateSystemdUnit(p.SystemdUnit); err != nil {
			return fmt.Errorf("manifest: %w", err)
		}
	}
	return nil
}

// validateApacheFields validates apache_server_root/apache_conf/
// systemd_unit, required for target == "apache" (apache_server_root/
// apache_conf back the fixed `httpd -d <server_root> -f <conf>` argv used
// for preflight/stop/start in both runner modes; systemd_unit is required
// only for runner_mode == "systemd").
func validateApacheFields(p *spec.ManifestPayload, allowRoots []string) error {
	if p.ApacheServerRoot == "" {
		return errors.New(`manifest: apache_server_root is required when target is "apache"`)
	}
	if err := adapter.ValidateApacheServerRoot(p.ApacheServerRoot); err != nil {
		return fmt.Errorf("manifest: %w", err)
	}
	if _, err := checkAllowlistedPath(p.ApacheServerRoot, "apache_server_root", allowRoots); err != nil {
		return err
	}
	if p.ApacheConf == "" {
		return errors.New(`manifest: apache_conf is required when target is "apache"`)
	}
	if err := adapter.ValidateApacheConf(p.ApacheConf); err != nil {
		return fmt.Errorf("manifest: %w", err)
	}
	if _, err := checkAllowlistedPath(p.ApacheConf, "apache_conf", allowRoots); err != nil {
		return err
	}

	switch p.RunnerMode {
	case spec.RunnerModeDirect:
		if p.SystemdUnit != "" {
			return errors.New(`manifest: systemd_unit must be omitted when runner_mode is "direct"`)
		}
	case spec.RunnerModeSystemd:
		if err := adapter.ValidateSystemdUnit(p.SystemdUnit); err != nil {
			return fmt.Errorf("manifest: %w", err)
		}
	}
	return nil
}

func validateArtifact(a *spec.ArtifactSpec, o Options) error {
	if a.Version == "" || a.Version == "." || !versionRe.MatchString(a.Version) || strings.Contains(a.Version, "..") {
		return fmt.Errorf("manifest: artifact.version %q is invalid", a.Version)
	}
	if !sha256Re.MatchString(a.SHA256) {
		return errors.New("manifest: artifact.sha256 must be exactly 64 lowercase hex characters")
	}

	hasURL := a.URL != ""
	hasLocal := a.LocalPath != ""
	if hasURL == hasLocal {
		return errors.New("manifest: artifact requires exactly one of url or local_path")
	}

	if hasURL {
		if containsControlOrWhitespace(a.URL) {
			return errors.New("manifest: artifact.url contains control or whitespace characters")
		}
		u, err := url.Parse(a.URL)
		if err != nil {
			return fmt.Errorf("manifest: artifact.url is invalid: %w", err)
		}
		if u.Scheme != "https" {
			return fmt.Errorf("manifest: artifact.url must use https, got %q", u.Scheme)
		}
		if u.Host == "" {
			return errors.New("manifest: artifact.url must have a non-empty host")
		}
		if u.User != nil {
			return errors.New("manifest: artifact.url must not contain userinfo")
		}
		return nil
	}

	if !o.AllowLocalArtifact {
		return errors.New("manifest: artifact.local_path requires --allow-local-artifact")
	}
	if !filepath.IsAbs(a.LocalPath) {
		return errors.New("manifest: artifact.local_path must be an absolute path")
	}
	if hasDotDotSegment(a.LocalPath) {
		return errors.New(`manifest: artifact.local_path must not contain ".."`)
	}
	return nil
}

func validateHealthcheck(h *spec.HealthcheckSpec, allowRoots []string) error {
	if h.HTTP == nil && h.LogPattern == nil {
		return errors.New("manifest: healthcheck requires at least one of http or log_pattern")
	}
	if h.HTTP != nil {
		if err := validateHTTPHealthcheck(h.HTTP); err != nil {
			return err
		}
	}
	if h.LogPattern != nil {
		if h.LogPattern.Path == "" {
			return errors.New("manifest: healthcheck.log_pattern.path is required")
		}
		if _, err := checkAllowlistedPath(h.LogPattern.Path, "healthcheck.log_pattern.path", allowRoots); err != nil {
			return err
		}
	}
	return nil
}

func validateHTTPHealthcheck(h *spec.HTTPHealthcheck) error {
	if containsControlOrWhitespace(h.URL) {
		return errors.New("manifest: healthcheck.http.url contains control or whitespace characters")
	}
	u, err := url.Parse(h.URL)
	if err != nil {
		return fmt.Errorf("manifest: healthcheck.http.url is invalid: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("manifest: healthcheck.http.url must use http or https, got %q", u.Scheme)
	}
	if u.User != nil {
		return errors.New("manifest: healthcheck.http.url must not contain userinfo")
	}
	host := strings.ToLower(u.Hostname())
	if host != "127.0.0.1" && host != "::1" && host != "localhost" {
		return fmt.Errorf("manifest: healthcheck.http.url host %q is not loopback", u.Hostname())
	}
	if h.ExpectedStatus < 100 || h.ExpectedStatus > 599 {
		return fmt.Errorf("manifest: healthcheck.http.expected_status %d out of range 100-599", h.ExpectedStatus)
	}
	if h.TimeoutSeconds <= 0 || h.TimeoutSeconds > MaxHealthcheckTimeoutSeconds {
		return fmt.Errorf("manifest: healthcheck.http.timeout_seconds %d out of range 1-%d", h.TimeoutSeconds, MaxHealthcheckTimeoutSeconds)
	}
	return nil
}

func validateFatalLogPatterns(patterns []string, o Options) error {
	if len(patterns) > o.MaxFatalPatterns {
		return fmt.Errorf("manifest: fatal_log_patterns has %d entries, exceeds max %d", len(patterns), o.MaxFatalPatterns)
	}
	for _, p := range patterns {
		if p == "" {
			return errors.New("manifest: fatal_log_patterns entries must not be empty")
		}
		if len(p) > o.MaxFatalPatternLen {
			return fmt.Errorf("manifest: fatal_log_patterns entry exceeds max length %d", o.MaxFatalPatternLen)
		}
		if containsControlRune(p) {
			return errors.New("manifest: fatal_log_patterns entries must not contain control characters")
		}
	}
	return nil
}

func validateExpiresAt(s string, now time.Time) error {
	if s == "" {
		return errors.New("manifest: expires_at is required")
	}
	if !strings.HasSuffix(s, "Z") {
		return fmt.Errorf("manifest: expires_at %q must be UTC RFC3339 ending in \"Z\"", s)
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return fmt.Errorf("manifest: expires_at %q is not valid RFC3339: %w", s, err)
	}
	if !t.After(now) {
		return fmt.Errorf("manifest: manifest expired at %s", s)
	}
	return nil
}

func containsControlOrWhitespace(s string) bool {
	for _, r := range s {
		if r <= 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func containsControlRune(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func hasDotDotSegment(p string) bool {
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

func cleanNoTrailingSlash(p string) string {
	return strings.TrimRight(filepath.Clean(p), "/")
}

// resolveAllowRoots cleans and (best-effort) resolves symlinks in the
// configured allowlist so later containment checks compare like with like
// (e.g. on macOS, /var is itself a symlink to /private/var).
func resolveAllowRoots(paths []string) []string {
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		cleaned := cleanNoTrailingSlash(p)
		if resolved, err := filepath.EvalSymlinks(cleaned); err == nil {
			out = append(out, cleanNoTrailingSlash(resolved))
		} else {
			out = append(out, cleaned)
		}
	}
	return out
}

// isWithinAllowed reports whether resolved is exactly one of allowRoots or
// a path-separator-bounded descendant of one, so "/opt/tomcat-evil" cannot
// match "/opt/tomcat".
func isWithinAllowed(resolved string, allowRoots []string) bool {
	if resolved == "" {
		return false
	}
	clean := cleanNoTrailingSlash(resolved)
	for _, root := range allowRoots {
		if clean == root || strings.HasPrefix(clean, root+"/") {
			return true
		}
	}
	return false
}

// evalDeepestExisting resolves path via filepath.EvalSymlinks. If path (or
// one of its trailing segments) does not yet exist — e.g. a log file that
// will only be created after the service restarts — it walks up to the
// deepest existing ancestor, resolves that, and rejoins the missing
// suffix, so a not-yet-created path can still be checked for allowlist
// containment without failing solely on os.ErrNotExist.
func evalDeepestExisting(path string) (string, error) {
	cur := path
	var suffix []string
	for {
		resolved, err := filepath.EvalSymlinks(cur)
		if err == nil {
			full := resolved
			for i := len(suffix) - 1; i >= 0; i-- {
				full = filepath.Join(full, suffix[i])
			}
			return cleanNoTrailingSlash(full), nil
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return "", err
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", fs.ErrNotExist
		}
		suffix = append(suffix, filepath.Base(cur))
		cur = parent
	}
}

// checkAllowlistedPath validates path per docs/manifest-schema.md /
// docs/architecture.md path rules: non-empty, absolute, no literal ".."
// segment, and resolves (via evalDeepestExisting) inside one of
// allowRoots.
func checkAllowlistedPath(path, field string, allowRoots []string) (string, error) {
	if path == "" {
		return "", fmt.Errorf("manifest: %s is required", field)
	}
	if !filepath.IsAbs(path) {
		return "", fmt.Errorf("manifest: %s must be an absolute path", field)
	}
	if hasDotDotSegment(path) {
		return "", fmt.Errorf("manifest: %s must not contain \"..\"", field)
	}
	cleaned := cleanNoTrailingSlash(path)
	resolved, err := evalDeepestExisting(cleaned)
	if err != nil {
		return "", fmt.Errorf("manifest: %s cannot be resolved: %w", field, err)
	}
	if !isWithinAllowed(resolved, allowRoots) {
		return "", fmt.Errorf("manifest: %s %q resolves outside the allowed paths", field, path)
	}
	return resolved, nil
}
