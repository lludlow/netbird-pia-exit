//go:build linux

// Package tunnel manages the kernel WireGuard interface and the policy
// routing that sends forwarded traffic into it.
//
// Only packets that arrive on a forward interface (NetBird's wt0) use the
// tunnel. The host's own traffic, including the WireGuard handshake with the
// VPN server and NetBird's connections to its peers, keeps using the main
// routing table.
package tunnel

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// Params describes one tunnel configuration.
type Params struct {
	Interface    string
	MTU          int
	PrivateKey   wgtypes.Key
	PeerKey      wgtypes.Key
	PresharedKey *wgtypes.Key // optional
	Endpoint     *net.UDPAddr
	Address      net.IP // tunnel address assigned by the server, used as /32
	Table        int
	RulePriority int
	Forward      []string
}

// Status is the live state of the tunnel peer.
type Status struct {
	Up            bool
	LastHandshake time.Time
	RxBytes       int64
	TxBytes       int64
	Endpoint      string
}

// Manager owns the interface.
type Manager struct {
	wg *wgctrl.Client
}

// New opens the WireGuard control socket.
func New() (*Manager, error) {
	c, err := wgctrl.New()
	if err != nil {
		return nil, fmt.Errorf("wireguard control: %w", err)
	}
	return &Manager{wg: c}, nil
}

// Close releases the control socket.
func (m *Manager) Close() error { return m.wg.Close() }

// GenerateKey returns a new private key.
func GenerateKey() (wgtypes.Key, error) { return wgtypes.GeneratePrivateKey() }

// ParseKey parses a base64 WireGuard key.
func ParseKey(s string) (wgtypes.Key, error) { return wgtypes.ParseKey(s) }

// EnsureSysctls enables forwarding and loose reverse-path filtering. Replies
// from the internet arrive on the tunnel while the main table points the
// other way, so strict rp_filter would drop them.
func EnsureSysctls(iface string) error {
	settings := map[string]string{
		"net/ipv4/ip_forward":             "1",
		"net/ipv4/conf/all/rp_filter":     "2",
		"net/ipv4/conf/default/rp_filter": "2",
	}
	if iface != "" {
		settings["net/ipv4/conf/"+iface+"/rp_filter"] = "2"
	}
	var errs []error
	for k, v := range settings {
		p := filepath.Join("/proc/sys", k)
		cur, err := os.ReadFile(p)
		if err == nil && strings.TrimSpace(string(cur)) == v {
			continue
		}
		if err := os.WriteFile(p, []byte(v), 0o644); err != nil {
			errs = append(errs, fmt.Errorf("sysctl %s=%s: %w", strings.ReplaceAll(k, "/", "."), v, err))
		}
	}
	return errors.Join(errs...)
}

// Up creates or reconfigures the interface and its routing. It is safe to
// call repeatedly; each call replaces the peer, key, address and routes.
func (m *Manager) Up(p Params) error {
	link, err := ensureLink(p.Interface, p.MTU)
	if err != nil {
		return err
	}

	keepalive := 25 * time.Second
	err = m.wg.ConfigureDevice(p.Interface, wgtypes.Config{
		PrivateKey:   &p.PrivateKey,
		ReplacePeers: true,
		Peers: []wgtypes.PeerConfig{{
			PublicKey:                   p.PeerKey,
			PresharedKey:                p.PresharedKey,
			Endpoint:                    p.Endpoint,
			PersistentKeepaliveInterval: &keepalive,
			ReplaceAllowedIPs:           true,
			AllowedIPs:                  []net.IPNet{{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)}},
		}},
	})
	if err != nil {
		return fmt.Errorf("configure %s: %w", p.Interface, err)
	}

	// Exactly one address: the one the provider assigned for this key.
	want := &netlink.Addr{IPNet: &net.IPNet{IP: p.Address.To4(), Mask: net.CIDRMask(32, 32)}}
	addrs, err := netlink.AddrList(link, netlink.FAMILY_V4)
	if err != nil {
		return fmt.Errorf("list addresses: %w", err)
	}
	have := false
	for _, a := range addrs {
		if a.IPNet.String() == want.IPNet.String() {
			have = true
			continue
		}
		if err := netlink.AddrDel(link, &a); err != nil {
			return fmt.Errorf("remove old address %s: %w", a.IPNet, err)
		}
	}
	if !have {
		if err := netlink.AddrAdd(link, want); err != nil {
			return fmt.Errorf("add address %s: %w", want.IPNet, err)
		}
	}

	if err := netlink.LinkSetUp(link); err != nil {
		return fmt.Errorf("set %s up: %w", p.Interface, err)
	}
	if err := EnsureSysctls(p.Interface); err != nil {
		return err
	}

	if err := netlink.RouteReplace(&netlink.Route{
		LinkIndex: link.Attrs().Index,
		Dst:       &net.IPNet{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)},
		Table:     p.Table,
		Scope:     netlink.SCOPE_LINK,
	}); err != nil {
		return fmt.Errorf("default route in table %d: %w", p.Table, err)
	}
	return ensureRules(p.Forward, p.Table, p.RulePriority)
}

func ensureLink(name string, mtu int) (netlink.Link, error) {
	link, err := netlink.LinkByName(name)
	if err != nil {
		var nf netlink.LinkNotFoundError
		if !errors.As(err, &nf) {
			return nil, fmt.Errorf("look up %s: %w", name, err)
		}
		attrs := netlink.NewLinkAttrs()
		attrs.Name = name
		attrs.MTU = mtu
		if err := netlink.LinkAdd(&netlink.Wireguard{LinkAttrs: attrs}); err != nil {
			if errors.Is(err, unix.EOPNOTSUPP) {
				return nil, fmt.Errorf("create %s: the kernel has no WireGuard support (Linux 5.6+ or the wireguard module is required): %w", name, err)
			}
			return nil, fmt.Errorf("create %s: %w", name, err)
		}
		if link, err = netlink.LinkByName(name); err != nil {
			return nil, err
		}
	}
	if link.Type() != "wireguard" {
		return nil, fmt.Errorf("interface %s exists but is %q, not wireguard", name, link.Type())
	}
	if link.Attrs().MTU != mtu {
		if err := netlink.LinkSetMTU(link, mtu); err != nil {
			return nil, fmt.Errorf("set mtu: %w", err)
		}
	}
	return link, nil
}

// ensureRules installs `iif <forward> lookup <table>` for every forward
// interface. The rules match by name, so they work before NetBird creates its
// interface and keep working when it is recreated.
func ensureRules(forward []string, table, priority int) error {
	existing, err := netlink.RuleList(netlink.FAMILY_V4)
	if err != nil {
		return fmt.Errorf("list rules: %w", err)
	}
	for i, iif := range forward {
		found := false
		for _, r := range existing {
			if r.IifName == iif && r.Table == table {
				found = true
				break
			}
		}
		if found {
			continue
		}
		rule := netlink.NewRule()
		rule.IifName = iif
		rule.Table = table
		rule.Priority = priority + i
		rule.Family = netlink.FAMILY_V4
		if err := netlink.RuleAdd(rule); err != nil {
			return fmt.Errorf("rule iif %s lookup %d: %w", iif, table, err)
		}
	}
	return nil
}

// Status reads the peer state from the kernel.
func (m *Manager) Status(iface string) (Status, error) {
	dev, err := m.wg.Device(iface)
	if err != nil {
		return Status{}, err
	}
	if len(dev.Peers) == 0 {
		return Status{}, nil
	}
	p := dev.Peers[0]
	s := Status{
		Up:            true,
		LastHandshake: p.LastHandshakeTime,
		RxBytes:       p.ReceiveBytes,
		TxBytes:       p.TransmitBytes,
	}
	if p.Endpoint != nil {
		s.Endpoint = p.Endpoint.String()
	}
	return s, nil
}

// Down removes the peer so no traffic can pass while a new key is
// negotiated. The interface, routes and kill switch stay in place, so
// forwarded traffic is dropped rather than routed elsewhere.
func (m *Manager) Down(iface string) error {
	if _, err := netlink.LinkByName(iface); err != nil {
		return nil
	}
	return m.wg.ConfigureDevice(iface, wgtypes.Config{ReplacePeers: true})
}

// Delete removes the interface entirely.
func Delete(iface string) error {
	link, err := netlink.LinkByName(iface)
	if err != nil {
		return nil
	}
	return netlink.LinkDel(link)
}
