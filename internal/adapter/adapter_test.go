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
		{"nginx", "nginx", true},
		{"apache", "apache", true},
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
