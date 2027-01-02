package platform

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/bwahn/repin/pkg/spec"
)

func writeOSRelease(t *testing.T, content string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "os-release")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	return path
}

func TestParseOSReleaseRocky(t *testing.T) {
	path := writeOSRelease(t, "NAME=\"Rocky Linux\"\nID=\"rocky\"\nVERSION_ID=\"9.3\"\n")
	profile := Detect(WithOSReleasePath(path), WithGOOS("linux"), WithGOARCH("amd64"), WithLibcProbe(func() (string, string, error) { return "glibc", "2.34", nil }))
	if profile.Distro != "rocky" || profile.DistroMajor != "9" {
		t.Fatalf("got distro=%q major=%q", profile.Distro, profile.DistroMajor)
	}
}

func TestParseOSReleaseUbuntu(t *testing.T) {
	path := writeOSRelease(t, "NAME=Ubuntu\nID=ubuntu\nVERSION_ID=\"24.04\"\n")
	profile := Detect(WithOSReleasePath(path))
	if profile.Distro != "ubuntu" || profile.DistroMajor != "24" {
		t.Fatalf("got distro=%q major=%q", profile.Distro, profile.DistroMajor)
	}
}

func TestParseOSReleaseAlpine(t *testing.T) {
	path := writeOSRelease(t, "NAME=Alpine\nID=alpine\nVERSION_ID=3.19.1\n")
	profile := Detect(WithOSReleasePath(path))
	if profile.Distro != "alpine" || profile.DistroMajor != "3" {
		t.Fatalf("got distro=%q major=%q", profile.Distro, profile.DistroMajor)
	}
}

func TestParseOSReleaseMissingFile(t *testing.T) {
	profile := Detect(WithOSReleasePath("/nonexistent/os-release"))
	if profile.Distro != "" || profile.DistroMajor != "" {
		t.Fatalf("expected empty distro fields, got %+v", profile)
	}
}

func TestParseOSReleaseOverCap(t *testing.T) {
	big := make([]byte, maxOSReleaseBytes+1024)
	for i := range big {
		big[i] = 'a'
	}
	path := writeOSRelease(t, string(big))
	distro, major, err := parseOSRelease(path)
	if err == nil {
		t.Fatalf("expected size cap error, got distro=%q major=%q", distro, major)
	}
}

func TestLibcMinComparator(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"2.9", "2.34", -1},
		{"2.34", "2.34", 0},
		{"2.34.1", "2.34", 1},
		{"2.34", "2.34.1", -1},
		{"2.34.0", "2.34", 0},
	}
	for _, c := range cases {
		got, err := compareDottedVersions(c.a, c.b)
		if err != nil {
			t.Fatalf("compareDottedVersions(%q,%q): %v", c.a, c.b, err)
		}
		if got != c.want {
			t.Fatalf("compareDottedVersions(%q,%q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestCheckCompatibilityNilPasses(t *testing.T) {
	if err := CheckCompatibility(nil, HostProfile{}); err != nil {
		t.Fatalf("nil platform should pass: %v", err)
	}
}

func TestCheckCompatibilityExactMatch(t *testing.T) {
	host := HostProfile{OS: "linux", Arch: "amd64", Distro: "rocky", DistroMajor: "9", Libc: "glibc", LibcVersion: "2.34"}
	req := &spec.PlatformSpec{OS: "linux", Arch: "amd64", Distro: "rocky", DistroMajor: "9", Libc: "glibc", LibcMin: "2.34"}
	if err := CheckCompatibility(req, host); err != nil {
		t.Fatalf("exact match should pass: %v", err)
	}
}

func TestCheckCompatibilityMismatchPerField(t *testing.T) {
	host := HostProfile{OS: "linux", Arch: "amd64", Distro: "ubuntu", DistroMajor: "24", Libc: "glibc", LibcVersion: "2.39"}
	cases := []*spec.PlatformSpec{
		{OS: "windows"},
		{Arch: "arm64"},
		{Distro: "rocky"},
		{DistroMajor: "9"},
		{Libc: "musl"},
		{LibcMin: "2.40"},
	}
	for _, req := range cases {
		if err := CheckCompatibility(req, host); err == nil {
			t.Fatalf("expected mismatch error for %+v", req)
		}
	}
}

func TestCheckCompatibilityMissingHostFieldFailsClosed(t *testing.T) {
	host := HostProfile{OS: "linux", Arch: "amd64"} // no libc info at all
	req := &spec.PlatformSpec{LibcMin: "2.34"}
	if err := CheckCompatibility(req, host); err == nil {
		t.Fatalf("expected fail-closed error when host libc is unknown")
	}

	host2 := HostProfile{OS: "linux", Arch: "amd64", Libc: "musl"} // libc known, version unknown
	req2 := &spec.PlatformSpec{LibcMin: "2.34"}
	if err := CheckCompatibility(req2, host2); err == nil {
		t.Fatalf("expected fail-closed error when host libc version is unknown")
	}
}

func TestDetectLibcMusl(t *testing.T) {
	probe := func() (string, string, error) { return "musl", "", nil }
	profile := Detect(WithLibcProbe(probe))
	if profile.Libc != "musl" {
		t.Fatalf("got libc=%q", profile.Libc)
	}
}
