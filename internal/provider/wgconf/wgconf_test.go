package wgconf

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func key(t *testing.T) wgtypes.Key {
	t.Helper()
	k, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func conf(t *testing.T, endpoint string, psk bool) string {
	t.Helper()
	s := "# downloaded from the provider\n[Interface]\nPrivateKey = " + key(t).String() +
		"\nAddress = 10.2.0.2/32, fd00::2/128\nDNS = 10.2.0.1\n\n[Peer]\nPublicKey = " + key(t).PublicKey().String() +
		"\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = " + endpoint + "\n"
	if psk {
		s += "PresharedKey = " + key(t).String() + "\n"
	}
	return s
}

func TestParse(t *testing.T) {
	c, err := Parse([]byte(conf(t, "203.0.113.9:51820", true)))
	if err != nil {
		t.Fatal(err)
	}
	if c.Address != netip.MustParseAddr("10.2.0.2") || c.Host != "203.0.113.9" || c.Port != 51820 || c.PresharedKey == nil {
		t.Fatalf("parsed %+v", c)
	}
}

func TestParseErrorsDoNotLeakKeys(t *testing.T) {
	bad := "[Interface]\nPrivateKey = not-a-key-SECRET\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = x\nEndpoint = h:1\n"
	_, err := Parse([]byte(bad))
	if err == nil || strings.Contains(err.Error(), "SECRET") {
		t.Fatalf("err = %v", err)
	}
}

func TestParseRejectsIncomplete(t *testing.T) {
	cases := map[string]string{
		"two peers":  conf(t, "h:1", false) + "[Peer]\nPublicKey = " + key(t).String() + "\n",
		"no ipv4":    strings.Replace(conf(t, "h:1", false), "10.2.0.2/32, ", "", 1),
		"no port":    conf(t, "h", false),
		"bad port":   conf(t, "h:70000", false),
		"no section": "PrivateKey = x\n",
	}
	for name, in := range cases {
		if _, err := Parse([]byte(in)); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestDirectoryOfConfigs(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("ch-1.conf", conf(t, "203.0.113.1:51820", false))
	write("ch-2.conf", conf(t, "ch-2.example.net:1637", false))
	write("notes.txt", "ignored")
	p := New("proton", dir)
	p.Resolve = func(_ context.Context, host string) ([]netip.Addr, error) {
		if host != "ch-2.example.net" {
			return nil, errors.New("unexpected lookup")
		}
		return []netip.Addr{netip.MustParseAddr("203.0.113.2")}, nil
	}
	loc, err := p.Location(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(loc.Servers) != 2 || loc.Servers[0].ID != "ch-1" || loc.Servers[1].ID != "ch-2" {
		t.Fatalf("servers = %+v", loc.Servers)
	}
	peer, err := p.Connect(context.Background(), loc.Servers[1])
	if err != nil {
		t.Fatal(err)
	}
	if peer.Endpoint.String() != "203.0.113.2:1637" || peer.Address.String() != "10.2.0.2" {
		t.Fatalf("peer = %+v", peer)
	}
}

func TestEmptyDirectoryFails(t *testing.T) {
	if _, err := New("wireguard", t.TempDir()).Location(context.Background()); err == nil || !strings.Contains(err.Error(), "no .conf") {
		t.Fatalf("err = %v", err)
	}
}

func TestSingleFileAndIPv6EndpointRejected(t *testing.T) {
	f := filepath.Join(t.TempDir(), "home.conf")
	if err := os.WriteFile(f, []byte(conf(t, "[2001:db8::1]:51820", false)), 0o600); err != nil {
		t.Fatal(err)
	}
	p := New("wireguard", f)
	loc, err := p.Location(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Connect(context.Background(), loc.Servers[0]); err == nil || !strings.Contains(err.Error(), "IPv4") {
		t.Fatalf("err = %v", err)
	}
}
