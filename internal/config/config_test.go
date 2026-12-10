package config

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func noFiles(string) ([]byte, error) { return nil, errors.New("no files in this test") }

func TestDefaults(t *testing.T) {
	c, err := load(env(map[string]string{
		"PIA_USERNAME": "p1234567",
		"PIA_PASSWORD": "secret",
		"PIA_REGION":   "uk_2",
	}), noFiles)
	if err != nil {
		t.Fatal(err)
	}
	if c.Interface != "pia0" || c.RouteTable != 20553 || c.MTU != 1420 {
		t.Errorf("unexpected defaults: %+v", c)
	}
	if len(c.ForwardInterfaces) != 1 || c.ForwardInterfaces[0] != "wt0" {
		t.Errorf("forward interfaces = %v", c.ForwardInterfaces)
	}
	if c.HandshakeTimeout != 3*time.Minute || c.AllowLAN {
		t.Errorf("unexpected defaults: %+v", c)
	}
}

func TestSecretFromFile(t *testing.T) {
	c, err := load(env(map[string]string{
		"PIA_USERNAME":      "p1234567",
		"PIA_PASSWORD_FILE": "/run/secrets/pw",
		"PIA_REGION":        "uk_2",
	}), func(p string) ([]byte, error) {
		if p != "/run/secrets/pw" {
			t.Fatalf("read %q", p)
		}
		return []byte("from-file\n"), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if c.PIA.Password != "from-file" {
		t.Errorf("password = %q", c.PIA.Password)
	}
}

func TestErrorsAreCollected(t *testing.T) {
	_, err := load(env(map[string]string{
		"PIA_PASSWORD":       "x",
		"PIA_PASSWORD_FILE":  "/x",
		"FORWARD_INTERFACES": "wt0,bad name",
		"WG_MTU":             "9000",
		"LOG_LEVEL":          "loud",
	}), noFiles)
	if err == nil {
		t.Fatal("expected an error")
	}
	for _, want := range []string{"PIA_USERNAME", "not both", "PIA_REGION", "bad name", "WG_MTU", "LOG_LEVEL"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error does not mention %q:\n%v", want, err)
		}
	}
}

func TestTunnelCannotBeForwardInterface(t *testing.T) {
	_, err := load(env(map[string]string{
		"PIA_USERNAME": "u", "PIA_PASSWORD": "p", "PIA_REGION": "uk_2",
		"FORWARD_INTERFACES": "pia0",
	}), noFiles)
	if err == nil || !strings.Contains(err.Error(), "tunnel interface") {
		t.Fatalf("err = %v", err)
	}
}

func TestOtherProvidersDoNotNeedPIASettings(t *testing.T) {
	for _, p := range []string{"wireguard", "proton", "AirVPN"} {
		c, err := load(env(map[string]string{"VPN_PROVIDER": p}), noFiles)
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		if c.Interface != "vpn0" || c.WireGuard.Configs != "/config/wireguard" {
			t.Errorf("%s: unexpected defaults: %+v", p, c)
		}
	}
}

func TestUnknownProvider(t *testing.T) {
	_, err := load(env(map[string]string{"VPN_PROVIDER": "nordish"}), noFiles)
	if err == nil || !strings.Contains(err.Error(), "VPN_PROVIDER") {
		t.Fatalf("err = %v", err)
	}
}

func TestMullvad(t *testing.T) {
	c, err := load(env(map[string]string{
		"VPN_PROVIDER": "mullvad", "MULLVAD_ACCOUNT": "1234 5678", "MULLVAD_LOCATION": "se-got, ch",
	}), noFiles)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Mullvad.Locations) != 2 || c.Mullvad.Locations[1] != "ch" || c.StateDir == "" {
		t.Errorf("unexpected: %+v", c)
	}
	for name, e := range map[string]map[string]string{
		"both":       {"MULLVAD_ACCOUNT": "1", "MULLVAD_PRIVATE_KEY": "k", "MULLVAD_ADDRESS": "10.0.0.1", "MULLVAD_LOCATION": "se"},
		"neither":    {"MULLVAD_LOCATION": "se"},
		"no address": {"MULLVAD_PRIVATE_KEY": "k", "MULLVAD_LOCATION": "se"},
		"no place":   {"MULLVAD_ACCOUNT": "1"},
	} {
		e["VPN_PROVIDER"] = "mullvad"
		if _, err := load(env(e), noFiles); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestIVPN(t *testing.T) {
	c, err := load(env(map[string]string{
		"VPN_PROVIDER": "ivpn", "IVPN_ACCOUNT_FILE": "/run/secrets/ivpn", "IVPN_LOCATION": "us-ny",
	}), func(string) ([]byte, error) { return []byte("i-AAAA-BBBB-CCCC\n"), nil })
	if err != nil {
		t.Fatal(err)
	}
	if c.IVPN.Account != "i-AAAA-BBBB-CCCC" || c.IVPN.Locations[0] != "us-ny" {
		t.Errorf("unexpected: %+v", c.IVPN)
	}
	if _, err := load(env(map[string]string{"VPN_PROVIDER": "ivpn", "IVPN_LOCATION": "ch"}), noFiles); err == nil {
		t.Error("expected an error without credentials")
	}
}
