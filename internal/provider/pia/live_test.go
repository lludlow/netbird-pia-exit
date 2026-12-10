package pia

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// TestLiveTLS talks to real PIA servers without credentials: it fetches the
// server list and sends a deliberately invalid token to a WireGuard key API.
// A "login failed" reply proves the certificate pinning and CN check work
// against PIA's real certificates. Run with PIA_LIVE=1.
func TestLiveTLS(t *testing.T) {
	if os.Getenv("PIA_LIVE") == "" {
		t.Skip("set PIA_LIVE=1 to run against real PIA servers")
	}
	region := os.Getenv("PIA_LIVE_REGION")
	if region == "" {
		region = "uk_2"
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	c, err := NewClient("https://serverlist.piaservers.net/vpninfo/servers/v6", "")
	if err != nil {
		t.Fatal(err)
	}
	l, err := c.ServerList(ctx)
	if err != nil {
		t.Fatal(err)
	}
	r, err := l.Region(region)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range c.Rank(ctx, r.Servers.WG, 3*time.Second) {
		_, err = c.AddKey(ctx, s, "invalid-token", "bm90LWEtcmVhbC1rZXktbm90LWEtcmVhbC1rZXk=")
		switch {
		case err == nil:
			t.Fatal("expected PIA to reject an invalid token")
		case strings.Contains(err.Error(), "certificate"):
			t.Fatalf("TLS verification failed against %s: %v", s.CN, err)
		case strings.Contains(strings.ToLower(err.Error()), "login failed"):
			t.Logf("%s (%s) verified and answered: %v", s.CN, s.IP, err)
			return
		default:
			t.Logf("%s (%s) inconclusive: %v", s.CN, s.IP, err)
		}
	}
	t.Fatalf("no server in %s gave a definite answer", region)
}

// TestLiveAddKey logs in and registers a throwaway key. It needs real
// credentials: PIA_LIVE=1 PIA_USERNAME_FILE=... PIA_PASSWORD_FILE=...
func TestLiveAddKey(t *testing.T) {
	if os.Getenv("PIA_LIVE") == "" || os.Getenv("PIA_USERNAME_FILE") == "" {
		t.Skip("set PIA_LIVE=1, PIA_USERNAME_FILE and PIA_PASSWORD_FILE")
	}
	read := func(env string) string {
		b, err := os.ReadFile(os.Getenv(env))
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(b))
	}
	region := os.Getenv("PIA_LIVE_REGION")
	if region == "" {
		region = "us_michigan-pf"
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	c, err := NewClient("https://serverlist.piaservers.net/vpninfo/servers/v6", "https://www.privateinternetaccess.com/api/client/v2/token")
	if err != nil {
		t.Fatal(err)
	}
	token, err := c.Token(ctx, read("PIA_USERNAME_FILE"), read("PIA_PASSWORD_FILE"))
	if err != nil {
		t.Fatal(err)
	}
	l, err := c.ServerList(ctx)
	if err != nil {
		t.Fatal(err)
	}
	r, err := l.Region(region)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range c.Rank(ctx, r.Servers.WG, 3*time.Second) {
		res, err := c.AddKey(ctx, s, token, priv.PublicKey().String())
		if err != nil {
			t.Logf("%s: %v", s.CN, err)
			continue
		}
		if _, err := wgtypes.ParseKey(res.ServerKey); err != nil {
			t.Fatalf("server key: %v", err)
		}
		t.Logf("%s registered key: endpoint %s:%d, tunnel address %s", s.CN, res.ServerIP, res.ServerPort, res.PeerIP)
		return
	}
	t.Fatalf("no server in %s accepted the key", region)
}
