// Package inventory implements the read-only `scan` step: discovering
// Tomcat/JDK processes under /proc, classifying them MANAGED/UNMANAGED per
// docs/architecture.md, and returning secret-masked config snippets.
// Nothing in this package mutates state.json, touches symlinks, acquires
// the repin lock, or triggers rollback. Stdlib only.
package inventory

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/bwahn/repin/internal/adapter"
	"github.com/bwahn/repin/internal/masker"
	"github.com/bwahn/repin/pkg/spec"
)

// bootstrapClass is the JVM main class that identifies a Tomcat process.
const bootstrapClass = "org.apache.catalina.startup.Bootstrap"

const defaultMaxSnippetBytes = 64 * 1024

// requiredBaseDirs are the directories a MANAGED CATALINA_BASE must contain.
var requiredBaseDirs = []string{"conf", "webapps", "logs"}

// VersionProbeFunc runs `<javaBin> -version` (or an injected fake) and
// returns a parsed version string.
type VersionProbeFunc func(javaBin string) (string, error)

// Config controls how Scan discovers and classifies instances. Every field
// has a safe default supplied by NewScanner so unit tests never need root
// or real /proc, /opt, /var/lib paths.
type Config struct {
	// ProcRoot is the root to scan for numeric PID directories. Default "/proc".
	ProcRoot string
	// StateDir is where state.json is read from (never written). Default "/var/lib/repin".
	StateDir string
	// AllowPaths is the explicit path allowlist. Default
	// {"/opt/tomcat", "/opt/java", "/var/lib/tomcat"}.
	AllowPaths []string
	// VersionProbe resolves a JVM version string from a java binary path.
	// Only ever invoked with a binary path that resolves inside AllowPaths.
	VersionProbe VersionProbeFunc
	// MaxSnippetBytes bounds how much of any single config file is read.
	// Default 64KiB.
	MaxSnippetBytes int64
}

func defaultAllowPaths() []string {
	paths, err := adapter.DefaultAllowPaths(adapter.TargetTomcat)
	if err != nil {
		panic(err) // unreachable: TargetTomcat is always registered
	}
	return paths
}

// ScanResult is the outcome of a Scan: the spec.HostInventory plus
// host-level metadata and non-fatal warnings that spec.HostInventory has no
// field for.
type ScanResult struct {
	Inventory spec.HostInventory
	Warnings  []string
	Hostname  string
	OS        string
	Arch      string
}

// Scanner performs read-only inventory discovery per Config.
type Scanner struct {
	cfg Config
}

// NewScanner builds a Scanner, filling any zero-valued Config field with
// its default.
func NewScanner(cfg Config) *Scanner {
	if cfg.ProcRoot == "" {
		cfg.ProcRoot = "/proc"
	}
	if cfg.StateDir == "" {
		cfg.StateDir = "/var/lib/repin"
	}
	if cfg.AllowPaths == nil {
		cfg.AllowPaths = defaultAllowPaths()
	}
	if cfg.VersionProbe == nil {
		cfg.VersionProbe = defaultVersionProbe
	}
	if cfg.MaxSnippetBytes <= 0 {
		cfg.MaxSnippetBytes = defaultMaxSnippetBytes
	}
	return &Scanner{cfg: cfg}
}

// Scan walks ProcRoot for Tomcat processes, classifies each as MANAGED or
// UNMANAGED, and returns the resulting inventory. It never returns an error
// for a single bad PID; only a failure to read ProcRoot itself is fatal.
func (s *Scanner) Scan() (ScanResult, error) {
	result := ScanResult{
		Hostname: hostnameOrEmpty(),
		OS:       runtime.GOOS,
		Arch:     runtime.GOARCH,
	}

	entries, err := os.ReadDir(s.cfg.ProcRoot)
	if err != nil {
		return result, fmt.Errorf("inventory: reading proc root %q: %w", s.cfg.ProcRoot, err)
	}

	allowRoots := resolveAllowRoots(s.cfg.AllowPaths)

	var instances []spec.InstanceInfo
	baseToPIDs := map[string][]int{}

	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}

		info, warn, ok := s.scanPID(pid, allowRoots)
		if warn != "" {
			result.Warnings = append(result.Warnings, warn)
		}
		if !ok {
			continue
		}
		instances = append(instances, info)

		if info.CatalinaBase != "" {
			key := info.CatalinaBase
			baseToPIDs[key] = append(baseToPIDs[key], pid)
		}
	}

	for base, pids := range baseToPIDs {
		if len(pids) > 1 {
			sort.Ints(pids)
			result.Warnings = append(result.Warnings, fmt.Sprintf(
				"duplicate CATALINA_BASE %q resolved from multiple PIDs %v", base, pids))
		}
	}

	sort.Slice(instances, func(i, j int) bool { return instances[i].PID < instances[j].PID })
	result.Inventory.Instances = instances

	if warn := s.checkStateFile(); warn != "" {
		result.Warnings = append(result.Warnings, warn)
	}

	return result, nil
}

// scanPID inspects a single PID. ok=false means "skip, nothing to add";
// warn is a non-fatal message to surface regardless of ok.
func (s *Scanner) scanPID(pid int, allowRoots []string) (info spec.InstanceInfo, warn string, ok bool) {
	pidStr := strconv.Itoa(pid)
	procDir := filepath.Join(s.cfg.ProcRoot, pidStr)

	cmdlineArgs, err := readNULFile(filepath.Join(procDir, "cmdline"))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return info, "", false
		}
		if errors.Is(err, fs.ErrPermission) {
			return info, fmt.Sprintf("pid %d: permission denied reading cmdline", pid), false
		}
		return info, fmt.Sprintf("pid %d: reading cmdline: %v", pid, err), false
	}

	if !isTomcatProcess(cmdlineArgs) {
		return info, "", false
	}

	environPairs, err := readNULFile(filepath.Join(procDir, "environ"))
	var environ map[string]string
	switch {
	case err == nil:
		environ = parseEnviron(environPairs)
	case errors.Is(err, fs.ErrNotExist):
		environ = map[string]string{}
	case errors.Is(err, fs.ErrPermission):
		warn = fmt.Sprintf("pid %d: permission denied reading environ", pid)
		environ = map[string]string{}
	default:
		warn = fmt.Sprintf("pid %d: reading environ: %v", pid, err)
		environ = map[string]string{}
	}

	cmdHome, cmdHomeOK := dFlag(cmdlineArgs, "catalina.home")
	cmdBase, cmdBaseOK := dFlag(cmdlineArgs, "catalina.base")
	envHome := environ["CATALINA_HOME"]
	envBase := environ["CATALINA_BASE"]

	catalinaHome := envHome
	if cmdHomeOK {
		catalinaHome = cmdHome
		if envHome != "" && envHome != cmdHome {
			warn = appendWarn(warn, fmt.Sprintf(
				"pid %d: cmdline -Dcatalina.home=%q differs from environ CATALINA_HOME=%q; using cmdline", pid, cmdHome, envHome))
		}
	}
	catalinaBase := envBase
	if cmdBaseOK {
		catalinaBase = cmdBase
		if envBase != "" && envBase != cmdBase {
			warn = appendWarn(warn, fmt.Sprintf(
				"pid %d: cmdline -Dcatalina.base=%q differs from environ CATALINA_BASE=%q; using cmdline", pid, cmdBase, envBase))
		}
	}

	javaHome := environ["JAVA_HOME"]
	if javaHome == "" {
		if inferred, ierr := inferJavaHomeFromExe(filepath.Join(procDir, "exe")); ierr == nil {
			javaHome = inferred
		}
	}

	status, reason, resolvedHome, _, resolvedJavaHome := classify(catalinaHome, catalinaBase, javaHome, allowRoots)

	info = spec.InstanceInfo{
		PID:                  pid,
		JavaHome:             javaHome,
		CatalinaHome:         catalinaHome,
		CatalinaBase:         catalinaBase,
		ResolvedJavaHome:     resolvedJavaHome,
		ResolvedCatalinaHome: resolvedHome,
		Status:               status,
		UnmanagedReason:      reason,
	}

	if resolvedJavaHome != "" && isWithinAllowed(resolvedJavaHome, allowRoots) {
		javaBin := filepath.Join(resolvedJavaHome, "bin", "java")
		if v, verr := s.cfg.VersionProbe(javaBin); verr == nil {
			info.JVMVersion = v
		} else {
			warn = appendWarn(warn, fmt.Sprintf("pid %d: java version probe failed: %v", pid, verr))
		}
	}

	if catalinaBase != "" {
		snippets, serr := s.readConfigSnippets(catalinaBase)
		if serr != "" {
			warn = appendWarn(warn, serr)
		}
		if len(snippets) > 0 {
			info.MaskedConfigSnippets = snippets
		}
	}

	return info, warn, true
}

func appendWarn(existing, next string) string {
	if existing == "" {
		return next
	}
	return existing + "; " + next
}

// isTomcatProcess reports whether cmdline args name the Tomcat bootstrap class.
func isTomcatProcess(args []string) bool {
	for _, a := range args {
		if a == bootstrapClass {
			return true
		}
	}
	return false
}

// dFlag extracts the value of a `-Dkey=value` JVM system property from a
// cmdline argv slice.
func dFlag(args []string, key string) (string, bool) {
	prefix := "-D" + key + "="
	for _, a := range args {
		if strings.HasPrefix(a, prefix) {
			return strings.TrimPrefix(a, prefix), true
		}
	}
	return "", false
}

func parseEnviron(pairs []string) map[string]string {
	out := make(map[string]string, len(pairs))
	for _, p := range pairs {
		if p == "" {
			continue
		}
		k, v, found := strings.Cut(p, "=")
		if !found {
			continue
		}
		out[k] = v
	}
	return out
}

// readNULFile reads a NUL-delimited /proc file (cmdline, environ) and
// returns its non-empty-trimmed entries.
func readNULFile(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	trimmed := bytes.TrimRight(data, "\x00")
	if len(trimmed) == 0 {
		return nil, nil
	}
	return strings.Split(string(trimmed), "\x00"), nil
}

// inferJavaHomeFromExe reads the /proc/<pid>/exe symlink and, if it points
// at a "bin/java" binary, derives JAVA_HOME as its grandparent directory.
func inferJavaHomeFromExe(exePath string) (string, error) {
	target, err := os.Readlink(exePath)
	if err != nil {
		return "", err
	}
	if filepath.Base(target) != "java" || filepath.Base(filepath.Dir(target)) != "bin" {
		return "", fmt.Errorf("inventory: exe target %q is not a bin/java binary", target)
	}
	return filepath.Dir(filepath.Dir(target)), nil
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

func cleanNoTrailingSlash(p string) string {
	return strings.TrimRight(filepath.Clean(p), string(os.PathSeparator))
}

// isWithinAllowed reports whether resolvedPath is exactly one of allowRoots
// or a path-separator-bounded descendant of one — "/opt/tomcat-evil" must
// not match "/opt/tomcat".
func isWithinAllowed(resolvedPath string, allowRoots []string) bool {
	if resolvedPath == "" {
		return false
	}
	clean := cleanNoTrailingSlash(resolvedPath)
	for _, root := range allowRoots {
		if clean == root || strings.HasPrefix(clean, root+string(os.PathSeparator)) {
			return true
		}
	}
	return false
}

// classify applies the MANAGED/UNMANAGED rules from docs/architecture.md
// ("Allowed path rules & MANAGED vs UNMANAGED classification") plus the
// JAVA_HOME symlink/allowlist check requested for inventory output.
func classify(home, base, javaHome string, allowRoots []string) (status spec.LayoutStatus, reason, resolvedHome, resolvedBase, resolvedJavaHome string) {
	unmanaged := func(r string) (spec.LayoutStatus, string, string, string, string) {
		return spec.LayoutUnmanaged, r, resolvedHome, resolvedBase, resolvedJavaHome
	}

	if home == "" || base == "" {
		return unmanaged("missing CATALINA_HOME or CATALINA_BASE")
	}
	home = cleanNoTrailingSlash(home)
	base = cleanNoTrailingSlash(base)

	if home == base {
		return unmanaged("CATALINA_HOME equals CATALINA_BASE")
	}

	homeInfo, err := os.Lstat(home)
	if err != nil {
		return unmanaged("CATALINA_HOME does not exist")
	}
	if homeInfo.Mode()&os.ModeSymlink == 0 {
		return unmanaged("CATALINA_HOME is not a symlink")
	}

	baseInfo, err := os.Lstat(base)
	if err != nil {
		return unmanaged("CATALINA_BASE does not exist")
	}
	if baseInfo.Mode()&os.ModeSymlink != 0 {
		return unmanaged("CATALINA_BASE is a symlink")
	}

	resolvedHome, err = filepath.EvalSymlinks(home)
	if err != nil {
		return unmanaged("CATALINA_HOME symlink target cannot be resolved")
	}
	resolvedBase, err = filepath.EvalSymlinks(base)
	if err != nil {
		return unmanaged("CATALINA_BASE path cannot be resolved")
	}

	if !isWithinAllowed(resolvedHome, allowRoots) {
		return unmanaged("CATALINA_HOME path outside allowlist")
	}
	if !isWithinAllowed(resolvedBase, allowRoots) {
		return unmanaged("CATALINA_BASE path outside allowlist")
	}

	if missing := missingBaseLayout(base); len(missing) > 0 {
		return unmanaged("missing required CATALINA_BASE layout: " + strings.Join(missing, ", "))
	}

	if javaHome != "" {
		javaHome = cleanNoTrailingSlash(javaHome)
		jInfo, err := os.Lstat(javaHome)
		if err != nil {
			return unmanaged("JAVA_HOME does not exist")
		}
		if jInfo.Mode()&os.ModeSymlink == 0 {
			return unmanaged("JAVA_HOME is not a symlink")
		}
		resolvedJavaHome, err = filepath.EvalSymlinks(javaHome)
		if err != nil {
			return unmanaged("JAVA_HOME symlink target cannot be resolved")
		}
		if !isWithinAllowed(resolvedJavaHome, allowRoots) {
			return unmanaged("JAVA_HOME path outside allowlist")
		}
	}

	return spec.LayoutManaged, "", resolvedHome, resolvedBase, resolvedJavaHome
}

func missingBaseLayout(base string) []string {
	var missing []string
	for _, dir := range requiredBaseDirs {
		fi, err := os.Stat(filepath.Join(base, dir))
		if err != nil || !fi.IsDir() {
			missing = append(missing, dir)
		}
	}
	setenv := filepath.Join(base, "bin", "setenv.sh")
	if fi, err := os.Stat(setenv); err != nil || fi.IsDir() {
		missing = append(missing, "bin/setenv.sh")
	}
	return missing
}

// configSnippetFiles maps a CATALINA_BASE-relative path to the masker
// function appropriate for its format.
var configSnippetFiles = map[string]func(string) string{
	"conf/server.xml":  masker.MaskXML,
	"conf/context.xml": masker.MaskXML,
	"bin/setenv.sh":    masker.MaskShell,
}

// readConfigSnippets reads and masks the known Tomcat config files (plus any
// conf/*.properties) under catalinaBase, skipping anything masker.IsSensitiveFile
// flags and never reading beyond MaxSnippetBytes per file.
func (s *Scanner) readConfigSnippets(catalinaBase string) (map[string]string, string) {
	snippets := map[string]string{}
	var warn string

	addSnippet := func(rel string, maskFn func(string) string) {
		if masker.IsSensitiveFile(rel) {
			return
		}
		content, err := s.readLimited(filepath.Join(catalinaBase, rel))
		if err != nil {
			if !errors.Is(err, fs.ErrNotExist) {
				warn = appendWarn(warn, fmt.Sprintf("reading %s: %v", rel, err))
			}
			return
		}
		snippets[rel] = maskFn(content)
	}

	for rel, maskFn := range configSnippetFiles {
		addSnippet(rel, maskFn)
	}

	confDir := filepath.Join(catalinaBase, "conf")
	entries, err := os.ReadDir(confDir)
	if err == nil {
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".properties") {
				continue
			}
			addSnippet(filepath.Join("conf", e.Name()), masker.MaskProperties)
		}
	}

	return snippets, warn
}

func (s *Scanner) readLimited(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, s.cfg.MaxSnippetBytes))
	if err != nil {
		return "", err
	}
	return string(data), nil
}

// checkStateFile reports (without ever modifying) an in-progress marker
// found in <StateDir>/state.json.
func (s *Scanner) checkStateFile() string {
	path := filepath.Join(s.cfg.StateDir, "state.json")
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	var sf spec.StateFile
	if err := json.Unmarshal(data, &sf); err != nil {
		return fmt.Sprintf("state.json at %s could not be parsed: %v", path, err)
	}
	if sf.InProgress != nil {
		return fmt.Sprintf("state.json shows an interrupted in-progress task %q (phase %q); run `repin-agent rollback` to resolve",
			sf.InProgress.TaskID, sf.InProgress.Phase)
	}
	return ""
}

func hostnameOrEmpty() string {
	h, err := os.Hostname()
	if err != nil {
		return ""
	}
	return h
}

var javaVersionRe = regexp.MustCompile(`version "([^"]+)"`)

// defaultVersionProbe runs `<javaBin> -version` with a fixed argv and a
// short timeout, reading combined stdout/stderr (the JVM prints its version
// banner to stderr). No shell is ever invoked.
func defaultVersionProbe(javaBin string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, javaBin, "-version")
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	if err := cmd.Run(); err != nil {
		return "", err
	}
	return parseJavaVersion(buf.String()), nil
}

func parseJavaVersion(output string) string {
	if m := javaVersionRe.FindStringSubmatch(output); m != nil {
		return m[1]
	}
	lines := strings.SplitN(strings.TrimSpace(output), "\n", 2)
	return strings.TrimSpace(lines[0])
}
