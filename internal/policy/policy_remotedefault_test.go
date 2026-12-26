package policy

import (
	"slices"
	"testing"
)

// The built-in policy lets RDP, SSH, Screen Sharing, Remote Management and
// VNC be on for the internal network only. A policy written before that,
// with a remote-access section and no "internal", must not be loosened by it.
func TestRemoteAccessInternalDefault(t *testing.T) {
	want := []string{"rdp", "ssh", "screen-sharing", "remote-management", "vnc"}
	if got := Default().Checks.RemoteAccess.Internal; !slices.Equal(got, want) {
		t.Fatalf("built-in internal = %v, want %v", got, want)
	}
	for _, c := range []struct {
		name, json string
		want       []string
	}{
		{"no remote-access section: the built-in list", `{"checks": {"firewall": {}}}`, want},
		{"a section without internal: none", `{"checks": {"remote-access": {"allow": ["guest", "ssh"]}}}`, nil},
		{"an empty section: none", `{"checks": {"remote-access": {}}}`, nil},
		{"its own list", `{"checks": {"remote-access": {"internal": ["rdp"]}}}`, []string{"rdp"}},
		{"an empty list", `{"checks": {"remote-access": {"internal": []}}}`, []string{}},
	} {
		p, err := Parse([]byte(c.json), "test")
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got := p.Checks.RemoteAccess.Internal; !slices.Equal(got, c.want) {
			t.Errorf("%s: internal = %v, want %v", c.name, got, c.want)
		}
	}
	// What a new role or a new policy file starts from carries the list itself.
	for _, f := range []string{"../../receiver/src/sample-policy.json", "../../policies.example.json"} {
		p, err := Load(f)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(p.Checks.RemoteAccess.Internal, want) || !slices.Equal(p.Checks.RemoteAccess.Allow, []string{"guest"}) {
			t.Errorf("%s: remote-access = %+v", f, p.Checks.RemoteAccess)
		}
		if n := len(p.Checks.Listeners.Allow); n != 5 {
			t.Errorf("%s: %d listener rules, want 5", f, n)
		}
	}
}
