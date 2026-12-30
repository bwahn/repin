// Package artifact implements the "stage" step of the repin-agent apply
// pipeline: fetching an upgrade artifact (over HTTPS or, when explicitly
// allowed, from a local path), verifying its SHA-256, extracting it as a
// hardened tar.gz into the target allowlisted root, and promoting the
// result into an immutable version directory, per docs/architecture.md
// "stage (apply only)" and "Allowed path rules". Stdlib only.
package artifact

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

// Default bounds. Chosen generously for Tomcat/JDK distribution archives
// (tens of MB compressed, a few hundred MB extracted) while still bounding
// resource usage against a hostile or corrupt artifact.
const (
	DefaultMaxDownloadBytes = 1 << 30 // 1 GiB compressed download
	DefaultMaxArchiveBytes  = 4 << 30 // 4 GiB total extracted bytes
	DefaultMaxFileBytes     = 1 << 30 // 1 GiB for any single extracted file
	DefaultMaxFileCount     = 100000
	DefaultHTTPTimeout      = 15 * 60 // seconds
	DefaultMaxRedirects     = 5
)

// DefaultStateDir is the prod default for Options.StateDir, per
// docs/architecture.md "/var/lib/repin/ directory layout". Demo/tests must
// override this explicitly via Options, never via an environment variable.
const DefaultStateDir = "/var/lib/repin"

var versionPattern = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)

// FreeBytesStatfs is the default Options.FreeBytesFn, backed by
// syscall.Statfs. It casts Bavail/Bsize to uint64 so it builds cleanly on
// both macOS (where these fields are int32/uint32) and Linux (uint64).
func FreeBytesStatfs(path string) (uint64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, err
	}
	return uint64(st.Bavail) * uint64(st.Bsize), nil
}

// Options configures Stage. Zero-value fields are replaced with sane
// defaults by Normalize.
type Options struct {
	// StateDir is the root for scratch/staging data, per
	// docs/architecture.md "/var/lib/repin/ directory layout". Prod
	// default DefaultStateDir; demo/tests must pass this explicitly.
	StateDir string

	// AllowPaths is the explicit allowlist that TargetRoot must resolve
	// inside of. Demo/tests add paths only via this field, never via an
	// environment variable alone.
	AllowPaths []string

	// AllowLocalArtifact gates ArtifactSpec.LocalPath. Default false.
	AllowLocalArtifact bool

	// Transport is used for the HTTP client that fetches artifact URLs.
	// Tests may inject one (e.g. pointed at an httptest.NewTLSServer);
	// our own CheckRedirect policy is always enforced regardless, so
	// callers/tests cannot bypass redirect policy via this field.
	Transport http.RoundTripper

	// FreeBytesFn reports bytes available on the filesystem containing
	// path. Default FreeBytesStatfs.
	FreeBytesFn func(path string) (uint64, error)

	MaxDownloadBytes int64
	MaxArchiveBytes  int64
	MaxFileBytes     int64
	MaxFileCount     int
	HTTPTimeoutSecs  int
}

// Normalize returns a copy of o with zero-value fields replaced by defaults.
func (o Options) Normalize() Options {
	if o.StateDir == "" {
		o.StateDir = DefaultStateDir
	}
	if o.FreeBytesFn == nil {
		o.FreeBytesFn = FreeBytesStatfs
	}
	if o.MaxDownloadBytes <= 0 {
		o.MaxDownloadBytes = DefaultMaxDownloadBytes
	}
	if o.MaxArchiveBytes <= 0 {
		o.MaxArchiveBytes = DefaultMaxArchiveBytes
	}
	if o.MaxFileBytes <= 0 {
		o.MaxFileBytes = DefaultMaxFileBytes
	}
	if o.MaxFileCount <= 0 {
		o.MaxFileCount = DefaultMaxFileCount
	}
	if o.HTTPTimeoutSecs <= 0 {
		o.HTTPTimeoutSecs = DefaultHTTPTimeout
	}
	return o
}

// Request describes one stage+promote operation.
type Request struct {
	TaskID string
	// Version is the artifact version; validated against
	// ^[a-zA-Z0-9._-]+$, used verbatim as the immutable version
	// directory name.
	Version string
	// URL, when set, is fetched over HTTPS. Exactly one of URL or
	// LocalPath must be set.
	URL string
	// LocalPath is honored only when Options.AllowLocalArtifact is true.
	LocalPath string
	SHA256    string
	// TargetRoot is the allowlisted root under which versions/<version>
	// is promoted, e.g. /opt/tomcat or /opt/java.
	TargetRoot string
}

// Result reports the outcome of Stage.
type Result struct {
	// VersionDir is the final immutable version directory path.
	VersionDir string
	// AlreadyExisted is true when VersionDir already existed and was
	// preserved untouched (idempotent result), per
	// docs/architecture.md "stage (apply only)".
	AlreadyExisted bool
}

// Stage fetches, verifies, extracts, and promotes the artifact described by
// req, per docs/architecture.md "stage (apply only)".
func Stage(req Request, opts Options) (Result, error) {
	opts = opts.Normalize()

	if err := validateVersion(req.Version); err != nil {
		return Result{}, err
	}

	targetRoot, err := resolveAllowed(req.TargetRoot, opts.AllowPaths)
	if err != nil {
		return Result{}, fmt.Errorf("target root: %w", err)
	}

	versionDir := filepath.Join(targetRoot, "versions", strings.TrimRight(req.Version, "/"))
	if st, statErr := os.Lstat(versionDir); statErr == nil && st.IsDir() {
		return Result{VersionDir: versionDir, AlreadyExisted: true}, nil
	} else if statErr == nil {
		return Result{}, fmt.Errorf("version path exists and is not a directory: %s", versionDir)
	}

	stagingDir := filepath.Join(opts.StateDir, "staging", req.TaskID)
	if err := os.MkdirAll(stagingDir, 0o700); err != nil {
		return Result{}, fmt.Errorf("create staging dir: %w", err)
	}
	defer os.RemoveAll(stagingDir)

	archivePath, err := fetchArtifact(req, opts, stagingDir)
	if err != nil {
		return Result{}, err
	}

	versionsDir := filepath.Join(targetRoot, "versions")
	if err := os.MkdirAll(versionsDir, 0o755); err != nil {
		return Result{}, fmt.Errorf("create versions dir: %w", err)
	}

	if err := checkFreeSpace(opts, versionsDir, archivePath); err != nil {
		return Result{}, err
	}

	tmpDir := filepath.Join(versionsDir, ".tmp-"+req.TaskID)
	if err := os.RemoveAll(tmpDir); err != nil {
		return Result{}, fmt.Errorf("clear stale tmp dir: %w", err)
	}
	if err := os.MkdirAll(tmpDir, 0o755); err != nil {
		return Result{}, fmt.Errorf("create tmp extraction dir: %w", err)
	}
	extractOK := false
	defer func() {
		if !extractOK {
			os.RemoveAll(tmpDir)
		}
	}()

	if err := extractTarGz(archivePath, tmpDir, opts); err != nil {
		return Result{}, err
	}
	extractOK = true

	if err := promote(tmpDir, versionDir); err != nil {
		if errors.Is(err, os.ErrExist) || isDirExistsErr(versionDir) {
			os.RemoveAll(tmpDir)
			return Result{VersionDir: versionDir, AlreadyExisted: true}, nil
		}
		return Result{}, err
	}

	return Result{VersionDir: versionDir}, nil
}

func isDirExistsErr(path string) bool {
	st, err := os.Lstat(path)
	return err == nil && st.IsDir()
}

func validateVersion(version string) error {
	if version == "" || version == "." || version == ".." {
		return fmt.Errorf("invalid version %q", version)
	}
	if !versionPattern.MatchString(version) {
		return fmt.Errorf("invalid version %q: must match %s", version, versionPattern.String())
	}
	if strings.Contains(version, "..") {
		return fmt.Errorf("invalid version %q: contains ..", version)
	}
	return nil
}

// resolveAllowed resolves path with filepath.EvalSymlinks and checks
// separator-aware containment in allowPaths, per docs/architecture.md
// "Allowed path rules & MANAGED vs UNMANAGED classification".
func resolveAllowed(path string, allowPaths []string) (string, error) {
	if path == "" {
		return "", errors.New("empty path")
	}
	resolved, err := evalSymlinksBestEffort(path)
	if err != nil {
		return "", err
	}
	for _, allowed := range allowPaths {
		allowedResolved, err := evalSymlinksBestEffort(allowed)
		if err != nil {
			continue
		}
		if withinRoot(resolved, allowedResolved) {
			return resolved, nil
		}
	}
	return "", fmt.Errorf("path %q is not within an allowed path", path)
}

// evalSymlinksBestEffort resolves symlinks in path, falling back to
// resolving the deepest existing ancestor when path itself (or trailing
// components) does not yet exist, so a not-yet-created versions/<version>
// directory can still be validated against the allowlist.
func evalSymlinksBestEffort(path string) (string, error) {
	clean := filepath.Clean(path)
	resolved, err := filepath.EvalSymlinks(clean)
	if err == nil {
		return resolved, nil
	}
	if !os.IsNotExist(err) {
		return "", err
	}
	parent := filepath.Dir(clean)
	if parent == clean {
		return "", err
	}
	resolvedParent, err := evalSymlinksBestEffort(parent)
	if err != nil {
		return "", err
	}
	return filepath.Join(resolvedParent, filepath.Base(clean)), nil
}

func withinRoot(path, root string) bool {
	path = filepath.Clean(path)
	root = filepath.Clean(root)
	if path == root {
		return true
	}
	return strings.HasPrefix(path, root+string(filepath.Separator))
}

func checkFreeSpace(opts Options, versionsDir, archivePath string) error {
	st, err := os.Stat(archivePath)
	if err != nil {
		return fmt.Errorf("stat archive: %w", err)
	}
	free, err := opts.FreeBytesFn(versionsDir)
	if err != nil {
		return fmt.Errorf("check free disk space: %w", err)
	}
	needed := uint64(st.Size()) * 2
	if free < needed {
		return fmt.Errorf("insufficient disk space at %s: need ~%d bytes, have %d", versionsDir, needed, free)
	}
	return nil
}

// fetchArtifact streams the artifact (HTTPS URL or, when allowed, a local
// path) into stagingDir while computing its SHA-256, and returns the
// scratch file path. On error or hash mismatch the scratch file is deleted
// immediately.
func fetchArtifact(req Request, opts Options, stagingDir string) (string, error) {
	hasURL := req.URL != ""
	hasLocal := req.LocalPath != ""
	if hasURL == hasLocal {
		return "", errors.New("artifact must set exactly one of url or local_path")
	}

	dest := filepath.Join(stagingDir, "artifact.bin")

	var srcReader io.ReadCloser
	if hasLocal {
		if !opts.AllowLocalArtifact {
			return "", errors.New("local_path artifact not allowed: --allow-local-artifact was not set")
		}
		if strings.Contains(req.LocalPath, "..") {
			return "", fmt.Errorf("local_path %q contains .. traversal", req.LocalPath)
		}
		f, err := os.Open(req.LocalPath)
		if err != nil {
			return "", fmt.Errorf("open local artifact: %w", err)
		}
		srcReader = f
	} else {
		resp, err := fetchHTTPS(req.URL, opts)
		if err != nil {
			return "", err
		}
		srcReader = resp
	}
	defer srcReader.Close()

	out, err := os.OpenFile(dest, os.O_CREATE|os.O_WRONLY|os.O_TRUNC|os.O_EXCL, 0o600)
	if err != nil {
		return "", fmt.Errorf("create scratch file: %w", err)
	}

	hasher := sha256.New()
	limited := io.LimitReader(srcReader, opts.MaxDownloadBytes+1)
	written, err := io.Copy(out, io.TeeReader(limited, hasher))
	closeErr := out.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		os.Remove(dest)
		return "", fmt.Errorf("stream artifact: %w", err)
	}
	if written > opts.MaxDownloadBytes {
		os.Remove(dest)
		return "", fmt.Errorf("artifact exceeds max download bytes (%d)", opts.MaxDownloadBytes)
	}

	sum := hex.EncodeToString(hasher.Sum(nil))
	if !strings.EqualFold(sum, req.SHA256) {
		os.Remove(dest)
		return "", fmt.Errorf("sha256 mismatch: got %s, want %s", sum, req.SHA256)
	}

	return dest, nil
}

// fetchHTTPS fetches url over HTTPS only, enforcing our own redirect
// policy regardless of any caller-supplied Transport, per
// docs/manifest-schema.md "Artifact rules".
func fetchHTTPS(rawURL string, opts Options) (io.ReadCloser, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("parse artifact url: %w", err)
	}
	if err := validateHTTPSURL(parsed); err != nil {
		return nil, err
	}

	client := &http.Client{
		Transport: opts.Transport,
		Timeout:   timeoutDuration(opts.HTTPTimeoutSecs),
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if len(via) >= DefaultMaxRedirects {
				return fmt.Errorf("too many redirects (max %d)", DefaultMaxRedirects)
			}
			if r.URL.Scheme != "https" {
				return fmt.Errorf("redirect to non-https url rejected: %s", r.URL)
			}
			if len(via) > 0 && r.URL.Hostname() != via[0].URL.Hostname() {
				r.Header.Del("Authorization")
				r.Header.Del("Cookie")
			}
			return nil
		},
	}

	req, err := http.NewRequest(http.MethodGet, parsed.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch artifact: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("fetch artifact: unexpected status %s", resp.Status)
	}
	return resp.Body, nil
}

func validateHTTPSURL(u *url.URL) error {
	if u.Scheme != "https" {
		return fmt.Errorf("artifact url must be https, got %q", u.Scheme)
	}
	if u.User != nil {
		return errors.New("artifact url must not contain userinfo")
	}
	return nil
}

func timeoutDuration(secs int) time.Duration {
	return time.Duration(secs) * time.Second
}

// extractTarGz extracts a gzip-compressed tar archive from archivePath into
// extractRoot, applying the hardened extraction rules in
// docs/architecture.md "stage (apply only)".
func extractTarGz(archivePath, extractRoot string, opts Options) error {
	f, err := os.Open(archivePath)
	if err != nil {
		return fmt.Errorf("open archive: %w", err)
	}
	defer f.Close()

	gz, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("open gzip stream: %w", err)
	}
	defer gz.Close()

	tr := tar.NewReader(io.LimitReader(gz, opts.MaxArchiveBytes+1))

	entries, err := collectEntries(tr, opts)
	if err != nil {
		return err
	}

	strip, err := sharedTopLevelDir(entries)
	if err != nil {
		return err
	}

	var totalBytes int64
	for i, e := range entries {
		relPath := e.header.Name
		if strip != "" {
			relPath = strings.TrimPrefix(relPath, strip+"/")
		}
		relPath = strings.TrimSuffix(relPath, "/")
		if relPath == "" {
			continue
		}

		destPath, err := safeJoin(extractRoot, relPath)
		if err != nil {
			return err
		}

		// Strip setuid/setgid/sticky bits from the archived mode; only
		// ordinary permission bits survive extraction.
		mode := os.FileMode(e.header.Mode) & 0o777

		switch e.header.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(destPath, mode|0o700); err != nil {
				return fmt.Errorf("mkdir %s: %w", relPath, err)
			}
		case tar.TypeReg, tar.TypeRegA:
			if err := os.MkdirAll(filepath.Dir(destPath), 0o755); err != nil {
				return fmt.Errorf("mkdir parent of %s: %w", relPath, err)
			}
			out, err := os.OpenFile(destPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
			if err != nil {
				return fmt.Errorf("create %s: %w", relPath, err)
			}
			n, err := io.Copy(out, io.LimitReader(e.data, opts.MaxFileBytes+1))
			closeErr := out.Close()
			if err == nil {
				err = closeErr
			}
			if err != nil {
				return fmt.Errorf("write %s: %w", relPath, err)
			}
			if n > opts.MaxFileBytes {
				return fmt.Errorf("file %s exceeds max file bytes (%d)", relPath, opts.MaxFileBytes)
			}
			totalBytes += n
		case tar.TypeSymlink:
			if err := validateSymlinkTarget(extractRoot, destPath, e.header.Linkname); err != nil {
				return fmt.Errorf("symlink %s: %w", relPath, err)
			}
			if err := os.MkdirAll(filepath.Dir(destPath), 0o755); err != nil {
				return fmt.Errorf("mkdir parent of %s: %w", relPath, err)
			}
			if err := os.Symlink(e.header.Linkname, destPath); err != nil {
				return fmt.Errorf("symlink %s: %w", relPath, err)
			}
		case tar.TypeLink:
			linkRel := strings.TrimPrefix(e.header.Linkname, strip+"/")
			linkTarget, err := safeJoin(extractRoot, linkRel)
			if err != nil {
				return fmt.Errorf("hardlink %s: %w", relPath, err)
			}
			if err := os.MkdirAll(filepath.Dir(destPath), 0o755); err != nil {
				return fmt.Errorf("mkdir parent of %s: %w", relPath, err)
			}
			if err := os.Link(linkTarget, destPath); err != nil {
				return fmt.Errorf("hardlink %s: %w", relPath, err)
			}
		default:
			return fmt.Errorf("rejected entry type %q for %s", e.header.Typeflag, relPath)
		}

		if totalBytes > opts.MaxArchiveBytes {
			return fmt.Errorf("archive exceeds max extracted bytes (%d)", opts.MaxArchiveBytes)
		}
		_ = i
	}

	return nil
}

type tarEntry struct {
	header *tar.Header
	data   io.Reader
}

// collectEntries reads every entry from tr into memory (bounded by
// opts.MaxFileBytes per entry and opts.MaxFileCount overall) up front, so
// the shared top-level directory can be determined before any file is
// written to disk.
func collectEntries(tr *tar.Reader, opts Options) ([]tarEntry, error) {
	var entries []tarEntry
	count := 0
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read tar entry: %w", err)
		}

		count++
		if count > opts.MaxFileCount {
			return nil, fmt.Errorf("archive exceeds max file count (%d)", opts.MaxFileCount)
		}

		if hdr.Name == "" {
			return nil, errors.New("rejected empty entry name")
		}
		if filepath.IsAbs(hdr.Name) {
			return nil, fmt.Errorf("rejected absolute path entry %q", hdr.Name)
		}
		if containsDotDot(hdr.Name) {
			return nil, fmt.Errorf("rejected path-traversal entry %q", hdr.Name)
		}

		switch hdr.Typeflag {
		case tar.TypeChar, tar.TypeBlock, tar.TypeFifo:
			return nil, fmt.Errorf("rejected device/fifo entry %q", hdr.Name)
		case tar.TypeReg, tar.TypeRegA:
			limited := io.LimitReader(tr, opts.MaxFileBytes+1)
			data, err := io.ReadAll(limited)
			if err != nil {
				return nil, fmt.Errorf("read entry %q: %w", hdr.Name, err)
			}
			if int64(len(data)) > opts.MaxFileBytes {
				return nil, fmt.Errorf("file %q exceeds max file bytes (%d)", hdr.Name, opts.MaxFileBytes)
			}
			entries = append(entries, tarEntry{header: hdr, data: bytes.NewReader(data)})
		case tar.TypeSymlink, tar.TypeLink:
			if hdr.Linkname == "" {
				return nil, fmt.Errorf("rejected entry %q: empty link target", hdr.Name)
			}
			if filepath.IsAbs(hdr.Linkname) {
				return nil, fmt.Errorf("rejected entry %q: absolute link target %q", hdr.Name, hdr.Linkname)
			}
			entries = append(entries, tarEntry{header: hdr})
		case tar.TypeDir:
			entries = append(entries, tarEntry{header: hdr})
		default:
			return nil, fmt.Errorf("rejected entry type %q for %q", hdr.Typeflag, hdr.Name)
		}
	}
	return entries, nil
}

func containsDotDot(name string) bool {
	for _, part := range strings.Split(filepath.ToSlash(name), "/") {
		if part == ".." {
			return true
		}
	}
	return false
}

// sharedTopLevelDir returns the single shared top-level directory name
// (without trailing slash) when every entry lives under it, or "" when
// entries already sit at the extraction root. Mixed roots are rejected.
func sharedTopLevelDir(entries []tarEntry) (string, error) {
	var top string
	seen := false
	for _, e := range entries {
		name := strings.TrimSuffix(filepath.ToSlash(e.header.Name), "/")
		if name == "" {
			return "", errors.New("rejected empty entry name")
		}
		first := strings.SplitN(name, "/", 2)[0]
		if first == "" {
			return "", fmt.Errorf("rejected entry with empty path segment: %q", e.header.Name)
		}
		if !seen {
			top = first
			seen = true
			continue
		}
		if first != top {
			return "", nil
		}
	}
	if !seen {
		return "", errors.New("archive contains no entries")
	}
	return top, nil
}

// safeJoin joins root and rel, rejecting any result that escapes root.
func safeJoin(root, rel string) (string, error) {
	if filepath.IsAbs(rel) {
		return "", fmt.Errorf("absolute path rejected: %q", rel)
	}
	joined := filepath.Join(root, rel)
	cleanRoot := filepath.Clean(root)
	if joined != cleanRoot && !strings.HasPrefix(joined, cleanRoot+string(filepath.Separator)) {
		return "", fmt.Errorf("path %q escapes extraction root", rel)
	}
	return joined, nil
}

// validateSymlinkTarget rejects a symlink whose resolved target (following
// chained symlinks already written to disk) would escape root.
func validateSymlinkTarget(root, linkPath, target string) error {
	if filepath.IsAbs(target) {
		return fmt.Errorf("absolute symlink target rejected: %q", target)
	}
	// Resolve the link's directory through any already-created symlinks
	// (chained symlinks) before joining the new target, so a symlink
	// pointing through a previously extracted symlinked directory is
	// evaluated against its real location, not its nominal one.
	resolvedDir, err := evalSymlinksBestEffort(filepath.Dir(linkPath))
	if err != nil {
		resolvedDir = filepath.Dir(linkPath)
	}
	candidate := filepath.Join(resolvedDir, target)
	cleanRoot := filepath.Clean(root)
	if candidate != cleanRoot && !strings.HasPrefix(candidate, cleanRoot+string(filepath.Separator)) {
		return fmt.Errorf("symlink target %q escapes extraction root", target)
	}
	return nil
}

// promote performs the final atomic rename from the temporary extraction
// directory to the immutable version directory, and fsyncs the containing
// directory.
func promote(tmpDir, versionDir string) error {
	if err := os.Rename(tmpDir, versionDir); err != nil {
		if os.IsExist(err) {
			return err
		}
		return fmt.Errorf("promote version dir: %w", err)
	}
	if err := fsyncDir(filepath.Dir(versionDir)); err != nil {
		return fmt.Errorf("fsync versions dir: %w", err)
	}
	return nil
}

func fsyncDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}
