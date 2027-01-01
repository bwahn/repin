package adapter

import "testing"

func TestFor(t *testing.T) {
	cases := []struct {
		name    string
		target  Target
		wantErr bool
	}{
		{"tomcat", TargetTomcat, false},
		{"empty", "", true},
		{"nginx", TargetNginx, false},
		{"apache", TargetApache, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, err := For(tc.target)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("For(%q): expected error, got adapter %v", tc.target, a)
				}
				return
			}
			if err != nil {
				t.Fatalf("For(%q): unexpected error: %v", tc.target, err)
			}
			if a.Name() != tc.target {
				t.Fatalf("Name() = %q, want %q", a.Name(), tc.target)
			}
		})
	}
}

func TestTomcatDefaultAllowPaths(t *testing.T) {
	want := []string{"/opt/tomcat", "/opt/java", "/var/lib/tomcat"}

	got, err := DefaultAllowPaths(TargetTomcat)
	if err != nil {
		t.Fatalf("DefaultAllowPaths(tomcat): unexpected error: %v", err)
	}
	if len(got) != len(want) {
		t.Fatalf("DefaultAllowPaths = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("DefaultAllowPaths = %v, want %v", got, want)
		}
	}

	// Mutating the returned slice must not affect subsequent calls.
	got[0] = "/tmp/mutated"
	again, err := DefaultAllowPaths(TargetTomcat)
	if err != nil {
		t.Fatalf("DefaultAllowPaths(tomcat): unexpected error: %v", err)
	}
	if again[0] != "/opt/tomcat" {
		t.Fatalf("mutating a previously returned slice leaked into a later call: got %q", again[0])
	}
}

func TestDefaultAllowPathsUnsupportedTarget(t *testing.T) {
	if _, err := DefaultAllowPaths("jdk"); err == nil {
		t.Fatal("DefaultAllowPaths(jdk): expected error, got nil")
	}
}

func TestNginxDefaultAllowPaths(t *testing.T) {
	want := []string{"/opt/nginx", "/var/lib/nginx", "/var/log/nginx"}

	got, err := DefaultAllowPaths(TargetNginx)
	if err != nil {
		t.Fatalf("DefaultAllowPaths(nginx): unexpected error: %v", err)
	}
	if len(got) != len(want) {
		t.Fatalf("DefaultAllowPaths = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("DefaultAllowPaths = %v, want %v", got, want)
		}
	}

	// Mutating the returned slice must not affect subsequent calls
	// (isolation from the backing array, same clone pattern as tomcat).
	got[0] = "/tmp/mutated"
	again, err := DefaultAllowPaths(TargetNginx)
	if err != nil {
		t.Fatalf("DefaultAllowPaths(nginx): unexpected error: %v", err)
	}
	if again[0] != "/opt/nginx" {
		t.Fatalf("mutating a previously returned slice leaked into a later call: got %q", again[0])
	}
}

func TestNginxArgBuilders(t *testing.T) {
	t.Run("preflight args", func(t *testing.T) {
		argv, err := NginxPreflightArgs("/opt/nginx/current", "/etc/nginx/nginx.conf")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := []string{"-t", "-p", "/opt/nginx/current", "-c", "/etc/nginx/nginx.conf"}
		if !equalSlices(argv, want) {
			t.Fatalf("argv = %v, want %v", argv, want)
		}
	})
	t.Run("stop args", func(t *testing.T) {
		argv, err := NginxStopArgs("/opt/nginx/current", "/etc/nginx/nginx.conf")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := []string{"-p", "/opt/nginx/current", "-c", "/etc/nginx/nginx.conf", "-s", "stop"}
		if !equalSlices(argv, want) {
			t.Fatalf("argv = %v, want %v", argv, want)
		}
	})
	t.Run("start args", func(t *testing.T) {
		argv, err := NginxStartArgs("/opt/nginx/current", "/etc/nginx/nginx.conf")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := []string{"-p", "/opt/nginx/current", "-c", "/etc/nginx/nginx.conf"}
		if !equalSlices(argv, want) {
			t.Fatalf("argv = %v, want %v", argv, want)
		}
	})
	t.Run("systemd args", func(t *testing.T) {
		argv, err := SystemdArgs("stop", "repin-demo-nginx.service")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := []string{"stop", "repin-demo-nginx.service"}
		if !equalSlices(argv, want) {
			t.Fatalf("argv = %v, want %v", argv, want)
		}
	})

	badPaths := []string{"", "-rf", "relative/path", "/has\x00nul"}
	for _, p := range badPaths {
		if _, err := NginxPreflightArgs(p, "/etc/nginx/nginx.conf"); err == nil {
			t.Fatalf("NginxPreflightArgs(prefix=%q): expected error, got nil", p)
		}
		if _, err := NginxPreflightArgs("/opt/nginx/current", p); err == nil {
			t.Fatalf("NginxPreflightArgs(conf=%q): expected error, got nil", p)
		}
	}

	if _, err := SystemdArgs("restart", "repin-demo-nginx.service"); err == nil {
		t.Fatal(`SystemdArgs("restart", ...): expected error for invalid action, got nil`)
	}

	badUnits := []string{"", "-rf", "nginx", "nginx.service; rm -rf /", "-nginx.service"}
	for _, u := range badUnits {
		if _, err := SystemdArgs("stop", u); err == nil {
			t.Fatalf("SystemdArgs(stop, %q): expected error, got nil", u)
		}
		if err := ValidateSystemdUnit(u); err == nil {
			t.Fatalf("ValidateSystemdUnit(%q): expected error, got nil", u)
		}
	}
	if err := ValidateSystemdUnit("repin-demo-nginx.service"); err != nil {
		t.Fatalf("ValidateSystemdUnit: unexpected error: %v", err)
	}
}

func TestApacheDefaultAllowPaths(t *testing.T) {
	want := []string{"/opt/apache", "/var/lib/apache", "/var/log/apache"}

	got, err := DefaultAllowPaths(TargetApache)
	if err != nil {
		t.Fatalf("DefaultAllowPaths(apache): unexpected error: %v", err)
	}
	if len(got) != len(want) {
		t.Fatalf("DefaultAllowPaths = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("DefaultAllowPaths = %v, want %v", got, want)
		}
	}

	// Mutating the returned slice must not affect subsequent calls
	// (isolation from the backing array, same clone pattern as tomcat/nginx).
	got[0] = "/tmp/mutated"
	again, err := DefaultAllowPaths(TargetApache)
	if err != nil {
		t.Fatalf("DefaultAllowPaths(apache): unexpected error: %v", err)
	}
	if again[0] != "/opt/apache" {
		t.Fatalf("mutating a previously returned slice leaked into a later call: got %q", again[0])
	}
}

func TestApacheArgBuilders(t *testing.T) {
	t.Run("preflight args", func(t *testing.T) {
		argv, err := ApachePreflightArgs("/opt/apache/current", "/etc/httpd/httpd.conf")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := []string{"-d", "/opt/apache/current", "-f", "/etc/httpd/httpd.conf", "-t"}
		if !equalSlices(argv, want) {
			t.Fatalf("argv = %v, want %v", argv, want)
		}
	})
	t.Run("stop args", func(t *testing.T) {
		argv, err := ApacheStopArgs("/opt/apache/current", "/etc/httpd/httpd.conf")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := []string{"-d", "/opt/apache/current", "-f", "/etc/httpd/httpd.conf", "-k", "stop"}
		if !equalSlices(argv, want) {
			t.Fatalf("argv = %v, want %v", argv, want)
		}
	})
	t.Run("start args", func(t *testing.T) {
		argv, err := ApacheStartArgs("/opt/apache/current", "/etc/httpd/httpd.conf")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := []string{"-d", "/opt/apache/current", "-f", "/etc/httpd/httpd.conf", "-k", "start"}
		if !equalSlices(argv, want) {
			t.Fatalf("argv = %v, want %v", argv, want)
		}
	})
	t.Run("systemd args", func(t *testing.T) {
		argv, err := SystemdArgs("stop", "repin-demo-apache.service")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := []string{"stop", "repin-demo-apache.service"}
		if !equalSlices(argv, want) {
			t.Fatalf("argv = %v, want %v", argv, want)
		}
	})

	badPaths := []string{"", "-rf", "relative/path", "/has\x00nul"}
	for _, p := range badPaths {
		if _, err := ApachePreflightArgs(p, "/etc/httpd/httpd.conf"); err == nil {
			t.Fatalf("ApachePreflightArgs(serverRoot=%q): expected error, got nil", p)
		}
		if _, err := ApachePreflightArgs("/opt/apache/current", p); err == nil {
			t.Fatalf("ApachePreflightArgs(conf=%q): expected error, got nil", p)
		}
	}
}

func equalSlices(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
