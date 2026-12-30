package inventory

import (
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/bwahn/repin/pkg/spec"
)

// writeProcPID builds a synthetic /proc/<pid> directory with cmdline and
// environ files (NUL-delimited, as the kernel presents them).
func writeProcPID(t *testing.T, procRoot string, pid int, args []string, environ map[string]string) string {
	t.Helper()
	dir := filepath.Join(procRoot, strconv.Itoa(pid))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir pid dir: %v", err)
	}
	if args != nil {
		if err := os.WriteFile(filepath.Join(dir, "cmdline"), nulJoin(args), 0o644); err != nil {
			t.Fatalf("write cmdline: %v", err)
		}
	}
	if environ != nil {
		pairs := make([]string, 0, len(environ))
		for k, v := range environ {
			pairs = append(pairs, k+"="+v)
		}
		sort.Strings(pairs)
		if err := os.WriteFile(filepath.Join(dir, "environ"), nulJoin(pairs), 0o644); err != nil {
			t.Fatalf("write environ: %v", err)
		}
	}
	return dir
}

func nulJoin(parts []string) []byte {
	return []byte(strings.Join(parts, "\x00") + "\x00")
}

// mkManagedLayout builds a MANAGED Tomcat + JDK layout under root and
// returns (catalinaHome symlink, catalinaBase dir, javaHome symlink).
func mkManagedLayout(t *testing.T, root, name string) (home, base, javaHome string) {
	t.Helper()
	tomcatVersions := filepath.Join(root, "opt", "tomcat", "versions", "9")
	mustMkdirAll(t, tomcatVersions)
	home = filepath.Join(root, "opt", "tomcat", "current-"+name)
	mustSymlink(t, tomcatVersions, home)

	base = filepath.Join(root, "var", "lib", "tomcat", name)
	mustMkdirAll(t, filepath.Join(base, "conf"))
	mustMkdirAll(t, filepath.Join(base, "webapps"))
	mustMkdirAll(t, filepath.Join(base, "logs"))
	mustMkdirAll(t, filepath.Join(base, "bin"))
	mustWriteFile(t, filepath.Join(base, "bin", "setenv.sh"), "export CATALINA_OPTS=\"-Ddb.password=supersecret\"\n")
	mustWriteFile(t, filepath.Join(base, "conf", "server.xml"), `<Server><Connector password="topsecret"/></Server>`)
	mustWriteFile(t, filepath.Join(base, "conf", "app.properties"), "db.password=hunter2\napp.name=demo\n")

	javaVersions := filepath.Join(root, "opt", "java", "versions", "17")
	mustMkdirAll(t, filepath.Join(javaVersions, "bin"))
	mustWriteFile(t, filepath.Join(javaVersions, "bin", "java"), "#!/bin/sh\necho fake\n")
	javaHome = filepath.Join(root, "opt", "java", "current-"+name)
	mustSymlink(t, javaVersions, javaHome)
	return home, base, javaHome
}

func defaultAllowRootsFor(root string) []string {
	return []string{
		filepath.Join(root, "opt", "tomcat"),
		filepath.Join(root, "opt", "java"),
		filepath.Join(root, "var", "lib", "tomcat"),
	}
}

func mustMkdirAll(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(path, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", path, err)
	}
}

func mustWriteFile(t *testing.T, path, content string) {
	t.Helper()
	mustMkdirAll(t, filepath.Dir(path))
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func mustSymlink(t *testing.T, target, link string) {
	t.Helper()
	mustMkdirAll(t, filepath.Dir(link))
	if err := os.Symlink(target, link); err != nil {
		t.Fatalf("symlink %s -> %s: %v", link, target, err)
	}
}

func fakeVersionProbe(version string) VersionProbeFunc {
	return func(javaBin string) (string, error) {
		return version, nil
	}
}

func findInstance(t *testing.T, instances []spec.InstanceInfo, pid int) spec.InstanceInfo {
	t.Helper()
	for _, inst := range instances {
		if inst.PID == pid {
			return inst
		}
	}
	t.Fatalf("no instance found for pid %d", pid)
	return spec.InstanceInfo{}
}

func TestScan_HealthyManagedInstance(t *testing.T) {
	root := t.TempDir()
	procRoot := t.TempDir()
	stateDir := t.TempDir()

	home, base, javaHome := mkManagedLayout(t, root, "a")
	writeProcPID(t, procRoot, 100, []string{
		"java",
		"-Dcatalina.home=" + home,
		"-Dcatalina.base=" + base,
		"org.apache.catalina.startup.Bootstrap",
	}, map[string]string{
		"CATALINA_HOME": home,
		"CATALINA_BASE": base,
		"JAVA_HOME":     javaHome,
	})

	sc := NewScanner(Config{
		ProcRoot:     procRoot,
		StateDir:     stateDir,
		AllowPaths:   defaultAllowRootsFor(root),
		VersionProbe: fakeVersionProbe("17.0.1"),
	})

	result, err := sc.Scan()
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if len(result.Inventory.Instances) != 1 {
		t.Fatalf("expected 1 instance, got %d: %+v", len(result.Inventory.Instances), result.Inventory.Instances)
	}
	inst := result.Inventory.Instances[0]
	if inst.Status != spec.LayoutManaged {
		t.Fatalf("expected MANAGED, got %s (reason %q)", inst.Status, inst.UnmanagedReason)
	}
	if inst.JVMVersion != "17.0.1" {
		t.Fatalf("expected JVM version from fake probe, got %q", inst.JVMVersion)
	}
	if inst.ResolvedCatalinaHome == "" || inst.ResolvedJavaHome == "" {
		t.Fatalf("expected resolved paths to be populated: %+v", inst)
	}

	setenv, ok := inst.MaskedConfigSnippets["bin/setenv.sh"]
	if !ok || strings.Contains(setenv, "supersecret") || !strings.Contains(setenv, "[REDACTED]") {
		t.Fatalf("setenv.sh not masked correctly: %q", setenv)
	}
	serverXML, ok := inst.MaskedConfigSnippets["conf/server.xml"]
	if !ok || strings.Contains(serverXML, "topsecret") || !strings.Contains(serverXML, "[REDACTED]") {
		t.Fatalf("server.xml not masked correctly: %q", serverXML)
	}
	props, ok := inst.MaskedConfigSnippets["conf/app.properties"]
	if !ok || strings.Contains(props, "hunter2") || !strings.Contains(props, "[REDACTED]") {
		t.Fatalf("app.properties not masked correctly: %q", props)
	}
	if !strings.Contains(props, "app.name=demo") {
		t.Fatalf("non-sensitive property should survive masking: %q", props)
	}
}

func TestScan_UnmanagedCases(t *testing.T) {
	tests := []struct {
		name       string
		wantReason string
		build      func(t *testing.T, root string) (home, base string)
	}{
		{
			name:       "home equals base",
			wantReason: "CATALINA_HOME equals CATALINA_BASE",
			build: func(t *testing.T, root string) (string, string) {
				dir := filepath.Join(root, "opt", "tomcat", "current")
				mustMkdirAll(t, dir)
				return dir, dir
			},
		},
		{
			name:       "home not a symlink",
			wantReason: "CATALINA_HOME is not a symlink",
			build: func(t *testing.T, root string) (string, string) {
				home := filepath.Join(root, "opt", "tomcat", "current")
				mustMkdirAll(t, home)
				base := filepath.Join(root, "var", "lib", "tomcat", "app")
				mustMkdirAll(t, filepath.Join(base, "conf"))
				mustMkdirAll(t, filepath.Join(base, "webapps"))
				mustMkdirAll(t, filepath.Join(base, "logs"))
				mustWriteFile(t, filepath.Join(base, "bin", "setenv.sh"), "")
				return home, base
			},
		},
		{
			name:       "base is a symlink",
			wantReason: "CATALINA_BASE is a symlink",
			build: func(t *testing.T, root string) (string, string) {
				versions := filepath.Join(root, "opt", "tomcat", "versions", "9")
				mustMkdirAll(t, versions)
				home := filepath.Join(root, "opt", "tomcat", "current")
				mustSymlink(t, versions, home)

				realBase := filepath.Join(root, "var", "lib", "tomcat", "real-app")
				mustMkdirAll(t, filepath.Join(realBase, "conf"))
				mustMkdirAll(t, filepath.Join(realBase, "webapps"))
				mustMkdirAll(t, filepath.Join(realBase, "logs"))
				mustWriteFile(t, filepath.Join(realBase, "bin", "setenv.sh"), "")

				base := filepath.Join(root, "var", "lib", "tomcat", "app-link")
				mustSymlink(t, realBase, base)
				return home, base
			},
		},
		{
			name:       "path outside allowlist",
			wantReason: "CATALINA_HOME path outside allowlist",
			build: func(t *testing.T, root string) (string, string) {
				outside := filepath.Join(root, "elsewhere", "versions", "9")
				mustMkdirAll(t, outside)
				home := filepath.Join(root, "opt", "tomcat", "current")
				mustSymlink(t, outside, home)
				base := filepath.Join(root, "var", "lib", "tomcat", "app")
				mustMkdirAll(t, filepath.Join(base, "conf"))
				mustMkdirAll(t, filepath.Join(base, "webapps"))
				mustMkdirAll(t, filepath.Join(base, "logs"))
				mustWriteFile(t, filepath.Join(base, "bin", "setenv.sh"), "")
				return home, base
			},
		},
		{
			name:       "prefix collision bypass rejected",
			wantReason: "CATALINA_HOME path outside allowlist",
			build: func(t *testing.T, root string) (string, string) {
				evil := filepath.Join(root, "opt", "tomcat-evil", "versions", "9")
				mustMkdirAll(t, evil)
				home := filepath.Join(root, "opt", "tomcat-evil-link")
				mustSymlink(t, evil, home)
				base := filepath.Join(root, "var", "lib", "tomcat", "app")
				mustMkdirAll(t, filepath.Join(base, "conf"))
				mustMkdirAll(t, filepath.Join(base, "webapps"))
				mustMkdirAll(t, filepath.Join(base, "logs"))
				mustWriteFile(t, filepath.Join(base, "bin", "setenv.sh"), "")
				return home, base
			},
		},
		{
			name:       "missing setenv.sh",
			wantReason: "missing required CATALINA_BASE layout: bin/setenv.sh",
			build: func(t *testing.T, root string) (string, string) {
				versions := filepath.Join(root, "opt", "tomcat", "versions", "9")
				mustMkdirAll(t, versions)
				home := filepath.Join(root, "opt", "tomcat", "current")
				mustSymlink(t, versions, home)
				base := filepath.Join(root, "var", "lib", "tomcat", "app")
				mustMkdirAll(t, filepath.Join(base, "conf"))
				mustMkdirAll(t, filepath.Join(base, "webapps"))
				mustMkdirAll(t, filepath.Join(base, "logs"))
				return home, base
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			procRoot := t.TempDir()
			stateDir := t.TempDir()

			home, base := tc.build(t, root)
			writeProcPID(t, procRoot, 200, []string{
				"java",
				"-Dcatalina.home=" + home,
				"-Dcatalina.base=" + base,
				"org.apache.catalina.startup.Bootstrap",
			}, map[string]string{
				"CATALINA_HOME": home,
				"CATALINA_BASE": base,
			})

			sc := NewScanner(Config{
				ProcRoot:     procRoot,
				StateDir:     stateDir,
				AllowPaths:   defaultAllowRootsFor(root),
				VersionProbe: fakeVersionProbe("17"),
			})
			result, err := sc.Scan()
			if err != nil {
				t.Fatalf("Scan: %v", err)
			}
			if len(result.Inventory.Instances) != 1 {
				t.Fatalf("expected 1 instance, got %d", len(result.Inventory.Instances))
			}
			inst := result.Inventory.Instances[0]
			if inst.Status != spec.LayoutUnmanaged {
				t.Fatalf("expected UNMANAGED, got %s", inst.Status)
			}
			if inst.UnmanagedReason != tc.wantReason {
				t.Fatalf("reason = %q, want %q", inst.UnmanagedReason, tc.wantReason)
			}
		})
	}
}

func TestScan_CmdlineOverridesMismatchedEnviron(t *testing.T) {
	root := t.TempDir()
	procRoot := t.TempDir()
	stateDir := t.TempDir()

	home, base, javaHome := mkManagedLayout(t, root, "x")
	wrongBase := filepath.Join(root, "var", "lib", "tomcat", "wrong")
	mustMkdirAll(t, wrongBase)

	writeProcPID(t, procRoot, 300, []string{
		"java",
		"-Dcatalina.home=" + home,
		"-Dcatalina.base=" + base,
		"org.apache.catalina.startup.Bootstrap",
	}, map[string]string{
		"CATALINA_HOME": home,
		"CATALINA_BASE": wrongBase,
		"JAVA_HOME":     javaHome,
	})

	sc := NewScanner(Config{
		ProcRoot:     procRoot,
		StateDir:     stateDir,
		AllowPaths:   defaultAllowRootsFor(root),
		VersionProbe: fakeVersionProbe("17"),
	})
	result, err := sc.Scan()
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	inst := findInstance(t, result.Inventory.Instances, 300)
	if inst.CatalinaBase != base {
		t.Fatalf("expected cmdline catalina.base to win, got %q", inst.CatalinaBase)
	}
	if inst.Status != spec.LayoutManaged {
		t.Fatalf("expected MANAGED, got %s (%s)", inst.Status, inst.UnmanagedReason)
	}

	foundDiscrepancy := false
	for _, w := range result.Warnings {
		if strings.Contains(w, "cmdline -Dcatalina.base") && strings.Contains(w, "differs from environ") {
			foundDiscrepancy = true
		}
	}
	if !foundDiscrepancy {
		t.Fatalf("expected a cmdline/environ discrepancy warning, got %v", result.Warnings)
	}
}

func TestScan_DuplicateCatalinaBaseWarning(t *testing.T) {
	root := t.TempDir()
	procRoot := t.TempDir()
	stateDir := t.TempDir()

	home, base, javaHome := mkManagedLayout(t, root, "dup")

	for _, pid := range []int{10, 11} {
		writeProcPID(t, procRoot, pid, []string{
			"java",
			"-Dcatalina.home=" + home,
			"-Dcatalina.base=" + base,
			"org.apache.catalina.startup.Bootstrap",
		}, map[string]string{
			"CATALINA_HOME": home,
			"CATALINA_BASE": base,
			"JAVA_HOME":     javaHome,
		})
	}

	sc := NewScanner(Config{
		ProcRoot:     procRoot,
		StateDir:     stateDir,
		AllowPaths:   defaultAllowRootsFor(root),
		VersionProbe: fakeVersionProbe("17"),
	})
	result, err := sc.Scan()
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if len(result.Inventory.Instances) != 2 {
		t.Fatalf("expected 2 instances, got %d", len(result.Inventory.Instances))
	}
	found := false
	for _, w := range result.Warnings {
		if strings.Contains(w, "duplicate CATALINA_BASE") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected duplicate CATALINA_BASE warning, got %v", result.Warnings)
	}
}

func TestScan_DisappearingPIDAndNonTomcatIgnored(t *testing.T) {
	root := t.TempDir()
	procRoot := t.TempDir()
	stateDir := t.TempDir()

	// PID directory exists but has no cmdline file at all (simulates a
	// process that exited between readdir and our read).
	mustMkdirAll(t, filepath.Join(procRoot, "999"))

	// A real, readable process that is not Tomcat.
	writeProcPID(t, procRoot, 1, []string{"bash", "-c", "sleep 1"}, nil)

	home, base, javaHome := mkManagedLayout(t, root, "live")
	writeProcPID(t, procRoot, 42, []string{
		"java",
		"-Dcatalina.home=" + home,
		"-Dcatalina.base=" + base,
		"org.apache.catalina.startup.Bootstrap",
	}, map[string]string{
		"CATALINA_HOME": home,
		"CATALINA_BASE": base,
		"JAVA_HOME":     javaHome,
	})

	sc := NewScanner(Config{
		ProcRoot:     procRoot,
		StateDir:     stateDir,
		AllowPaths:   defaultAllowRootsFor(root),
		VersionProbe: fakeVersionProbe("17"),
	})
	result, err := sc.Scan()
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if len(result.Inventory.Instances) != 1 {
		t.Fatalf("expected exactly 1 instance (the live Tomcat), got %d: %+v", len(result.Inventory.Instances), result.Inventory.Instances)
	}
	if result.Inventory.Instances[0].PID != 42 {
		t.Fatalf("expected pid 42, got %d", result.Inventory.Instances[0].PID)
	}
	for _, w := range result.Warnings {
		if strings.Contains(w, "999") {
			t.Fatalf("disappearing PID must not produce a warning, got %v", result.Warnings)
		}
	}
}

func TestScan_StateJSONInProgressWarningWithoutMutation(t *testing.T) {
	root := t.TempDir()
	procRoot := t.TempDir()
	stateDir := t.TempDir()

	statePath := filepath.Join(stateDir, "state.json")
	original := `{"active_snapshot_id":"snap-1","last_successful_task_id":"task-1","in_progress":{"task_id":"task-2","phase":"swap"}}`
	if err := os.WriteFile(statePath, []byte(original), 0o644); err != nil {
		t.Fatalf("write state.json: %v", err)
	}

	sc := NewScanner(Config{
		ProcRoot:   procRoot,
		StateDir:   stateDir,
		AllowPaths: defaultAllowRootsFor(root),
	})
	result, err := sc.Scan()
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}

	found := false
	for _, w := range result.Warnings {
		if strings.Contains(w, "task-2") && strings.Contains(w, "swap") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected in-progress warning mentioning task-2/swap, got %v", result.Warnings)
	}

	after, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("reread state.json: %v", err)
	}
	if string(after) != original {
		t.Fatalf("state.json was mutated: got %q, want %q", after, original)
	}
}

func TestScan_SymlinkEscapeOutsideAllowlist(t *testing.T) {
	root := t.TempDir()
	outsideRoot := t.TempDir()
	procRoot := t.TempDir()
	stateDir := t.TempDir()

	escapeTarget := filepath.Join(outsideRoot, "payload")
	mustMkdirAll(t, escapeTarget)
	home := filepath.Join(root, "opt", "tomcat", "current")
	mustSymlink(t, escapeTarget, home)

	base := filepath.Join(root, "var", "lib", "tomcat", "app")
	mustMkdirAll(t, filepath.Join(base, "conf"))
	mustMkdirAll(t, filepath.Join(base, "webapps"))
	mustMkdirAll(t, filepath.Join(base, "logs"))
	mustWriteFile(t, filepath.Join(base, "bin", "setenv.sh"), "")

	writeProcPID(t, procRoot, 7, []string{
		"java",
		"-Dcatalina.home=" + home,
		"-Dcatalina.base=" + base,
		"org.apache.catalina.startup.Bootstrap",
	}, map[string]string{
		"CATALINA_HOME": home,
		"CATALINA_BASE": base,
	})

	sc := NewScanner(Config{
		ProcRoot:     procRoot,
		StateDir:     stateDir,
		AllowPaths:   defaultAllowRootsFor(root),
		VersionProbe: fakeVersionProbe("17"),
	})
	result, err := sc.Scan()
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	inst := findInstance(t, result.Inventory.Instances, 7)
	if inst.Status != spec.LayoutUnmanaged {
		t.Fatalf("expected UNMANAGED for symlink escape, got %s", inst.Status)
	}
	if inst.UnmanagedReason != "CATALINA_HOME path outside allowlist" {
		t.Fatalf("unexpected reason: %q", inst.UnmanagedReason)
	}
}

func TestScan_JavaHomeInferredFromExeWhenUnset(t *testing.T) {
	root := t.TempDir()
	procRoot := t.TempDir()
	stateDir := t.TempDir()

	home, base, javaHome := mkManagedLayout(t, root, "inferred")
	writeProcPID(t, procRoot, 55, []string{
		"java",
		"-Dcatalina.home=" + home,
		"-Dcatalina.base=" + base,
		"org.apache.catalina.startup.Bootstrap",
	}, map[string]string{
		"CATALINA_HOME": home,
		"CATALINA_BASE": base,
		// JAVA_HOME intentionally omitted; inferred from /proc/<pid>/exe.
	})
	mustSymlink(t, filepath.Join(javaHome, "bin", "java"), filepath.Join(procRoot, "55", "exe"))

	sc := NewScanner(Config{
		ProcRoot:     procRoot,
		StateDir:     stateDir,
		AllowPaths:   defaultAllowRootsFor(root),
		VersionProbe: fakeVersionProbe("17"),
	})
	result, err := sc.Scan()
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	inst := findInstance(t, result.Inventory.Instances, 55)
	if inst.JavaHome != javaHome {
		t.Fatalf("expected inferred JAVA_HOME %q, got %q", javaHome, inst.JavaHome)
	}
	if inst.Status != spec.LayoutManaged {
		t.Fatalf("expected MANAGED, got %s (%s)", inst.Status, inst.UnmanagedReason)
	}
}

func TestClassify_MissingHomeOrBase(t *testing.T) {
	root := t.TempDir()
	status, reason, _, _, _ := classify("", filepath.Join(root, "var", "lib", "tomcat", "x"), "", defaultAllowRootsFor(root))
	if status != spec.LayoutUnmanaged || reason != "missing CATALINA_HOME or CATALINA_BASE" {
		t.Fatalf("got status=%s reason=%q", status, reason)
	}
}
