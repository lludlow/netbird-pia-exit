package firewall

import (
	"os/exec"
	"strings"
	"testing"
)

func TestRenderKillSwitch(t *testing.T) {
	s, err := Render(Spec{Tunnel: "pia0", Forward: []string{"wt0", "wt1"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`elements = { "wt0", "wt1" }`,
		`iifname @forward_ifs oifname "pia0" accept`,
		"iifname @forward_ifs drop",
		`oifname "pia0" masquerade`,
		"meta nfproto ipv6 iifname @forward_ifs drop",
		"delete table inet pia_wg",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("ruleset missing %q:\n%s", want, s)
		}
	}
	if strings.Contains(s, `oifname != "pia0" accept`) {
		t.Error("LAN access must be off by default")
	}
}

func TestRenderAllowLAN(t *testing.T) {
	s, err := Render(Spec{Tunnel: "pia0", Forward: []string{"wt0"}, AllowLAN: true})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(s, `iifname @forward_ifs oifname != "pia0" accept`) {
		t.Errorf("AllowLAN rule missing:\n%s", s)
	}
	if strings.Contains(s, "\t\tiifname @forward_ifs drop\n") {
		t.Error("drop rule should be replaced when AllowLAN is set")
	}
}

func TestRenderRequiresInterfaces(t *testing.T) {
	if _, err := Render(Spec{Tunnel: "pia0"}); err == nil {
		t.Fatal("expected error")
	}
}

// TestRulesetParses checks the syntax with nft when it is installed and
// usable (Linux with CAP_NET_ADMIN, e.g. in CI). It is skipped elsewhere.
func TestRulesetParses(t *testing.T) {
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("nft not installed")
	}
	s, _ := Render(Spec{Tunnel: "pia0", Forward: []string{"wt0"}})
	cmd := exec.Command("nft", "-c", "-f", "-")
	cmd.Stdin = strings.NewReader(s)
	if out, err := cmd.CombinedOutput(); err != nil {
		if strings.Contains(string(out), "Operation not permitted") {
			t.Skip("nft needs CAP_NET_ADMIN")
		}
		t.Fatalf("nft rejected the ruleset: %v\n%s\n%s", err, out, s)
	}
}
