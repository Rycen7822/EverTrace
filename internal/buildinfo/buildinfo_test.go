package buildinfo

import "testing"

func TestDefaults(t *testing.T) {
	if Version != "0.0.0" {
		t.Fatalf("Version = %q, want %q", Version, "0.0.0")
	}
	if BuildID == "" {
		t.Fatal("BuildID must not be empty by default")
	}
	if got := UserAgent(); got != "evertrace/0.0.0" {
		t.Fatalf("UserAgent() = %q, want %q", got, "evertrace/0.0.0")
	}
}
