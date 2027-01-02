// Package platform detects the host's OS/arch/distro/libc profile and
// checks it against a manifest's optional platform requirement
// (pkg/spec.PlatformSpec). It is stdlib-only and never invokes a shell:
// distro detection reads /etc/os-release directly, libc identification
// checks well-known file paths, and the only external process ever run is
// the fixed /usr/bin/getconf binary with a fixed argv and a strict
// timeout — never ldd, which is a shell script on many distros.
package platform

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/bwahn/repin/pkg/spec"
)

// maxOSReleaseBytes bounds the /etc/os-release read.
const maxOSReleaseBytes = 64 * 1024

// getconfTimeout bounds the /usr/bin/getconf probe.
const getconfTimeout = 2 * time.Second

// HostProfile is the detected platform profile of the current host.
type HostProfile struct {
	OS          string
	Arch        string
	Distro      string
	DistroMajor string
	Libc        string
	LibcVersion string
}

// Option configures Detect for deterministic unit tests.
type Option func(*detectConfig)

type detectConfig struct {
	osReleasePath string
	goos          string
	goarch        string
	libcProbe     func() (libc, version string, err error)
}

// WithOSReleasePath overrides the path Detect reads instead of
// /etc/os-release.
func WithOSReleasePath(path string) Option {
	return func(c *detectConfig) { c.osReleasePath = path }
}

// WithGOOS overrides the OS Detect reports instead of runtime.GOOS.
func WithGOOS(goos string) Option {
	return func(c *detectConfig) { c.goos = goos }
}

// WithGOARCH overrides the arch Detect reports instead of runtime.GOARCH.
func WithGOARCH(goarch string) Option {
	return func(c *detectConfig) { c.goarch = goarch }
}

// WithLibcProbe overrides how Detect identifies libc and its version, for
// deterministic unit tests that cannot depend on the real host's libc.
func WithLibcProbe(probe func() (libc, version string, err error)) Option {
	return func(c *detectConfig) { c.libcProbe = probe }
}

// Detect builds a HostProfile for the current host, applying any opts for
// deterministic unit tests.
func Detect(opts ...Option) HostProfile {
	cfg := detectConfig{
		osReleasePath: "/etc/os-release",
		goos:          runtime.GOOS,
		goarch:        runtime.GOARCH,
	}
	for _, o := range opts {
		o(&cfg)
	}
	if cfg.libcProbe == nil {
		cfg.libcProbe = detectLibc
	}

	profile := HostProfile{OS: cfg.goos, Arch: cfg.goarch}

	if distro, major, err := parseOSRelease(cfg.osReleasePath); err == nil {
		profile.Distro = distro
		profile.DistroMajor = major
	}

	if libc, version, err := cfg.libcProbe(); err == nil {
		profile.Libc = libc
		profile.LibcVersion = version
	}

	return profile
}

// parseOSRelease reads and parses an /etc/os-release-formatted file,
// bounded to maxOSReleaseBytes, returning the lowercased ID ("distro") and
// the major segment of VERSION_ID ("distro_major").
func parseOSRelease(path string) (distro, distroMajor string, err error) {
	f, openErr := os.Open(path)
	if openErr != nil {
		return "", "", openErr
	}
	defer f.Close()

	data, readErr := io.ReadAll(io.LimitReader(f, maxOSReleaseBytes+1))
	if readErr != nil {
		return "", "", readErr
	}
	if len(data) > maxOSReleaseBytes {
		return "", "", fmt.Errorf("platform: /etc/os-release exceeds max size %d bytes", maxOSReleaseBytes)
	}

	var id, versionID string
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		value = unquoteOSReleaseValue(strings.TrimSpace(value))
		switch key {
		case "ID":
			id = value
		case "VERSION_ID":
			versionID = value
		}
	}

	distro = strings.ToLower(id)
	if versionID != "" {
		distroMajor = strings.SplitN(versionID, ".", 2)[0]
	}
	return distro, distroMajor, nil
}

func unquoteOSReleaseValue(v string) string {
	if len(v) >= 2 {
		if (v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'') {
			return v[1 : len(v)-1]
		}
	}
	return v
}

// muslLinkerGlob matches the well-known musl dynamic linker path pattern.
const muslLinkerGlob = "/lib/ld-musl-*.so.1"

// detectLibc identifies glibc vs musl without invoking a shell: it checks
// for the well-known musl dynamic linker path first (its presence is a
// reliable musl signal), then falls back to checking for a glibc-style
// dynamic linker, and finally probes /usr/bin/getconf for the glibc
// version when glibc is detected. It never shells out to ldd.
func detectLibc() (libc, version string, err error) {
	if matches, _ := filepath.Glob(muslLinkerGlob); len(matches) > 0 {
		return "musl", "", nil
	}

	glibcLinkerCandidates := []string{
		"/lib64/ld-linux-x86-64.so.2",
		"/lib/ld-linux.so.2",
		"/lib/ld-linux-aarch64.so.1",
		"/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
	}
	foundGlibcLinker := false
	for _, c := range glibcLinkerCandidates {
		if _, statErr := os.Lstat(c); statErr == nil {
			foundGlibcLinker = true
			break
		}
	}
	if !foundGlibcLinker {
		return "", "", errors.New("platform: could not identify libc")
	}

	v, probeErr := getconfGlibcVersion()
	if probeErr != nil {
		// glibc is identified, but its version is not: callers needing
		// libc_min must fail closed on this missing version themselves.
		return "glibc", "", nil
	}
	return "glibc", v, nil
}

// getconfGlibcVersion runs the fixed /usr/bin/getconf GNU_LIBC_VERSION
// argv, bounded to getconfTimeout, with bounded stdout. No shell is ever
// invoked, and ldd (a shell script on many distros) is never run.
func getconfGlibcVersion() (string, error) {
	const getconfBin = "/usr/bin/getconf"
	if _, err := os.Stat(getconfBin); err != nil {
		return "", err
	}

	ctx, cancel := context.WithTimeout(context.Background(), getconfTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, getconfBin, "GNU_LIBC_VERSION")
	var buf bytes.Buffer
	cmd.Stdout = &buf
	if err := cmd.Run(); err != nil {
		return "", err
	}

	out := strings.TrimSpace(buf.String())
	fields := strings.Fields(out)
	if len(fields) < 2 {
		return "", fmt.Errorf("platform: unexpected getconf output %q", out)
	}
	return fields[len(fields)-1], nil
}

// CheckCompatibility checks every non-empty field of req against host. A
// nil req always passes (no platform requirement). If req specifies a
// field the host lacks or differs on, it returns a descriptive mismatch
// error. If req.LibcMin is set but the host's libc version cannot be
// determined, it fails closed.
func CheckCompatibility(req *spec.PlatformSpec, host HostProfile) error {
	if req == nil {
		return nil
	}

	var mismatches []string
	if req.OS != "" && req.OS != host.OS {
		mismatches = append(mismatches, fmt.Sprintf("os %s != host %s", req.OS, host.OS))
	}
	if req.Arch != "" && req.Arch != host.Arch {
		mismatches = append(mismatches, fmt.Sprintf("arch %s != host %s", req.Arch, host.Arch))
	}
	if req.Distro != "" && req.Distro != host.Distro {
		mismatches = append(mismatches, fmt.Sprintf("distro %s != host %s", req.Distro, host.Distro))
	}
	if req.DistroMajor != "" && req.DistroMajor != host.DistroMajor {
		mismatches = append(mismatches, fmt.Sprintf("distro_major %s != host %s", req.DistroMajor, host.DistroMajor))
	}
	if req.Libc != "" && req.Libc != host.Libc {
		mismatches = append(mismatches, fmt.Sprintf("libc %s != host %s", req.Libc, host.Libc))
	}
	if req.LibcMin != "" {
		if host.Libc == "" {
			mismatches = append(mismatches, "libc_min requires a known host libc, but host libc could not be determined")
		} else if host.LibcVersion == "" {
			mismatches = append(mismatches, fmt.Sprintf("libc_min %s requires a known host libc version, but host libc version could not be determined (fail-closed)", req.LibcMin))
		} else if cmp, err := compareDottedVersions(host.LibcVersion, req.LibcMin); err != nil {
			mismatches = append(mismatches, fmt.Sprintf("libc_min comparison failed: %v", err))
		} else if cmp < 0 {
			mismatches = append(mismatches, fmt.Sprintf("libc_min %s > host glibc %s", req.LibcMin, host.LibcVersion))
		}
	}

	if len(mismatches) == 0 {
		return nil
	}
	return fmt.Errorf("platform mismatch: manifest requires %s %s %s %s glibc>=%s, host is %s %s %s %s %s %s (%s)",
		req.OS, req.Arch, req.Distro, req.DistroMajor, req.LibcMin,
		host.OS, host.Arch, host.Distro, host.DistroMajor, host.Libc, host.LibcVersion,
		strings.Join(mismatches, "; "))
}

// compareDottedVersions compares two dot-separated integer version
// strings (e.g. "2.34" vs "2.34.1"), returning -1, 0, or 1 the way
// strings.Compare does. Missing trailing segments are treated as 0 (so
// "2.34" == "2.34.0" < "2.34.1").
func compareDottedVersions(a, b string) (int, error) {
	as, err := splitDottedVersion(a)
	if err != nil {
		return 0, err
	}
	bs, err := splitDottedVersion(b)
	if err != nil {
		return 0, err
	}
	n := len(as)
	if len(bs) > n {
		n = len(bs)
	}
	for i := 0; i < n; i++ {
		var av, bv int
		if i < len(as) {
			av = as[i]
		}
		if i < len(bs) {
			bv = bs[i]
		}
		if av != bv {
			if av < bv {
				return -1, nil
			}
			return 1, nil
		}
	}
	return 0, nil
}

func splitDottedVersion(v string) ([]int, error) {
	parts := strings.Split(v, ".")
	out := make([]int, len(parts))
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil {
			return nil, fmt.Errorf("platform: version segment %q is not an integer", p)
		}
		out[i] = n
	}
	return out, nil
}
