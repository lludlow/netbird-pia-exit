// Package firewall owns one nftables table that turns this host into a
// fail-closed VPN exit:
//
//   - traffic arriving on a forward interface (NetBird's wt0) may only leave
//     through the VPN interface, so nothing ever leaks out the host's own
//     uplink, even while the tunnel is down or being rebuilt;
//   - IPv6 from forward interfaces is dropped (the tunnel is IPv4 only);
//   - forwarded traffic is masqueraded behind the tunnel address;
//   - TCP MSS is clamped to the tunnel path MTU;
//   - nothing from the VPN side may open connections into this host or the
//     networks behind it.
//
// The table is replaced atomically and left in place on exit, so a crash
// keeps the kill switch on.
package firewall

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
	"text/template"
)

// TableName is the nftables table this package owns.
const TableName = "pia_wg"

// Spec describes the rules to install.
type Spec struct {
	Tunnel   string   // VPN interface, e.g. pia0 or vpn0
	Forward  []string // interfaces whose traffic must exit through the VPN
	AllowLAN bool     // also let forwarded traffic reach non-VPN interfaces
}

var tmpl = template.Must(template.New("nft").Parse(`table inet {{.Table}}
delete table inet {{.Table}}
table inet {{.Table}} {
	set forward_ifs {
		type ifname
		elements = { {{.ForwardList}} }
	}

	chain forward {
		type filter hook forward priority filter - 10; policy accept;
		# The tunnel is IPv4 only: never route forwarded IPv6 anywhere.
		meta nfproto ipv6 iifname @forward_ifs drop
		meta nfproto ipv6 oifname @forward_ifs drop
		# Nothing on the VPN side may open connections inward.
		iifname "{{.Tunnel}}" ct state established,related accept
		iifname "{{.Tunnel}}" drop
		# Kill switch: forwarded traffic leaves through the tunnel or not at all.
		iifname @forward_ifs oifname "{{.Tunnel}}" tcp flags syn / syn,rst tcp option maxseg size set rt mtu
		iifname @forward_ifs oifname "{{.Tunnel}}" accept
{{- if .AllowLAN}}
		iifname @forward_ifs oifname != "{{.Tunnel}}" accept
{{- else}}
		iifname @forward_ifs drop
{{- end}}
	}

	chain input {
		type filter hook input priority filter - 10; policy accept;
		iifname "{{.Tunnel}}" ct state established,related accept
		iifname "{{.Tunnel}}" drop
	}

	chain postrouting {
		type nat hook postrouting priority srcnat - 10; policy accept;
		oifname "{{.Tunnel}}" masquerade
	}
}
`))

// Render returns the nftables script for spec.
func Render(spec Spec) (string, error) {
	if spec.Tunnel == "" || len(spec.Forward) == 0 {
		return "", fmt.Errorf("firewall: tunnel and forward interfaces are required")
	}
	quoted := make([]string, len(spec.Forward))
	for i, f := range spec.Forward {
		quoted[i] = `"` + f + `"`
	}
	var b bytes.Buffer
	err := tmpl.Execute(&b, map[string]any{
		"Table":       TableName,
		"Tunnel":      spec.Tunnel,
		"ForwardList": strings.Join(quoted, ", "),
		"AllowLAN":    spec.AllowLAN,
	})
	return b.String(), err
}

// Apply installs the table, replacing any previous version atomically.
func Apply(ctx context.Context, spec Spec) error {
	script, err := Render(spec)
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("nft: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
