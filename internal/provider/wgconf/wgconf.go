// Package wgconf is a provider for any service that hands out standard
// WireGuard config files: Proton VPN, AirVPN, or a server of your own.
//
// Point it at one .conf file, or at a directory of them. Each file is one
// server; when a tunnel goes stale the supervisor moves on to the next file,
// so downloading several configs for different servers buys failover.
//
// Only what an exit node needs is used: the interface's private key and
// IPv4 address, and the peer's public key, preshared key and endpoint.
// AllowedIPs, DNS and other wg-quick settings are ignored because routing
// and the kill switch are managed here.
package wgconf

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/lludlow/netbird-pia-exit/internal/provider"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// Config is the part of a WireGuard config file the exit uses.
type Config struct {
	PrivateKey   wgtypes.Key
	Address      netip.Addr // IPv4
	PublicKey    wgtypes.Key
	PresharedKey *wgtypes.Key
	Host         string // endpoint host, name or IP
	Port         int
}

// Provider serves servers from WireGuard config files.
type Provider struct {
	name string
	path string

	// Resolve looks up endpoint host names. Tests replace it.
	Resolve func(ctx context.Context, host string) ([]netip.Addr, error)
}

// New returns a provider that reports itself as name and reads configs
// from path, a .conf file or a directory of them.
func New(name, path string) *Provider {
	return &Provider{name: name, path: path, Resolve: func(ctx context.Context, host string) ([]netip.Addr, error) {
		return net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
	}}
}

// Name implements provider.Provider.
func (p *Provider) Name() string { return p.name }

// Location implements provider.Provider. The files are read again each
// time, so new configs are picked up when the supervisor refreshes.
func (p *Provider) Location(context.Context) (*provider.Location, error) {
	files, err := p.files()
	if err != nil {
		return nil, err
	}
	loc := &provider.Location{ID: p.path, Name: p.name + " WireGuard configs"}
	var errs []error
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		c, err := Parse(b)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", f, err))
			continue
		}
		loc.Servers = append(loc.Servers, provider.Server{
			ID:   strings.TrimSuffix(filepath.Base(f), ".conf"),
			IP:   c.Host,
			Data: c,
		})
	}
	if len(loc.Servers) == 0 {
		if len(errs) == 0 {
			errs = append(errs, fmt.Errorf("no .conf files in %s", p.path))
		}
		return nil, errors.Join(errs...)
	}
	return loc, nil
}

func (p *Provider) files() ([]string, error) {
	st, err := os.Stat(p.path)
	if err != nil {
		return nil, fmt.Errorf("WG_CONFIG: %w", err)
	}
	if !st.IsDir() {
		return []string{p.path}, nil
	}
	files, err := filepath.Glob(filepath.Join(p.path, "*.conf"))
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	return files, nil
}

// Rank implements provider.Provider. Configs are tried in random order so
// several exits sharing a set of configs spread out.
func (p *Provider) Rank(_ context.Context, servers []provider.Server) []provider.Server {
	return provider.Shuffle(servers)
}

// Connect implements provider.Provider.
func (p *Provider) Connect(ctx context.Context, server provider.Server) (*provider.Peer, error) {
	c := server.Data.(*Config)
	ip, err := netip.ParseAddr(c.Host)
	if err != nil {
		addrs, rerr := p.Resolve(ctx, c.Host)
		if rerr != nil {
			return nil, fmt.Errorf("resolve %s: %w", c.Host, rerr)
		}
		if len(addrs) == 0 {
			return nil, fmt.Errorf("resolve %s: no IPv4 address", c.Host)
		}
		ip = addrs[0]
	}
	if !ip.Is4() {
		return nil, fmt.Errorf("endpoint %s is not IPv4; the exit only tunnels IPv4", ip)
	}
	return &provider.Peer{
		PrivateKey:   c.PrivateKey,
		PublicKey:    c.PublicKey,
		PresharedKey: c.PresharedKey,
		Endpoint:     net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, uint16(c.Port))),
		Address:      net.IP(c.Address.AsSlice()),
	}, nil
}

// Parse reads a WireGuard config file. It needs exactly one [Peer].
func Parse(b []byte) (*Config, error) {
	var (
		c       Config
		section string
		peers   int
		haveKey bool
		havePub bool
	)
	sc := bufio.NewScanner(bytes.NewReader(b))
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		if i := strings.IndexAny(line, "#;"); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			if section == "peer" {
				peers++
			}
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("line %d: expected key = value", n)
		}
		k, v = strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
		var err error
		switch section + "." + k {
		case "interface.privatekey":
			c.PrivateKey, err = wgtypes.ParseKey(v)
			haveKey = err == nil
		case "interface.address":
			for _, a := range strings.Split(v, ",") {
				pfx, perr := netip.ParsePrefix(strings.TrimSpace(a))
				if perr != nil {
					addr, aerr := netip.ParseAddr(strings.TrimSpace(a))
					if aerr != nil {
						err = perr
						break
					}
					pfx = netip.PrefixFrom(addr, addr.BitLen())
				}
				if pfx.Addr().Is4() && !c.Address.IsValid() {
					c.Address = pfx.Addr()
				}
			}
		case "peer.publickey":
			c.PublicKey, err = wgtypes.ParseKey(v)
			havePub = err == nil
		case "peer.presharedkey":
			var psk wgtypes.Key
			psk, err = wgtypes.ParseKey(v)
			c.PresharedKey = &psk
		case "peer.endpoint":
			host, port, serr := net.SplitHostPort(v)
			if serr != nil {
				err = serr
				break
			}
			c.Host = host
			c.Port, err = strconv.Atoi(port)
			if err == nil && (c.Port < 1 || c.Port > 65535) {
				err = errors.New("port out of range")
			}
		}
		if err != nil {
			// Never echo the value: it may be a key.
			return nil, fmt.Errorf("line %d: invalid %s", n, k)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	switch {
	case peers != 1:
		return nil, fmt.Errorf("need exactly one [Peer], found %d", peers)
	case !haveKey:
		return nil, errors.New("[Interface] PrivateKey is missing")
	case !c.Address.IsValid():
		return nil, errors.New("[Interface] Address has no IPv4 address")
	case !havePub:
		return nil, errors.New("[Peer] PublicKey is missing")
	case c.Host == "":
		return nil, errors.New("[Peer] Endpoint is missing")
	}
	return &c, nil
}
