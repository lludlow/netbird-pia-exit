package mullvad

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/lludlow/netbird-pia-exit/internal/provider"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type fakeAPI struct {
	mu       sync.Mutex
	devices  []map[string]string
	logins   int
	creates  int
	badAcct  bool
	full     bool
	failList bool
}

func (f *fakeAPI) handler(t *testing.T) http.Handler {
	relays, err := os.ReadFile("testdata/relays.json")
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /public/relays/wireguard/v2", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(relays) })
	mux.HandleFunc("POST /auth/v1/token", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.logins++
		var in map[string]string
		_ = json.NewDecoder(r.Body).Decode(&in)
		if f.badAcct || in["account_number"] != "1234567890123456" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"code":"INVALID_ACCOUNT","error":"Bad account number"}`))
			return
		}
		_, _ = w.Write([]byte(`{"access_token":"at","expiry":"2099-01-01T00:00:00Z"}`))
	})
	auth := func(w http.ResponseWriter, r *http.Request) bool {
		if r.Header.Get("Authorization") != "Bearer at" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"code":"INVALID_ACCESS_TOKEN"}`))
			return false
		}
		return true
	}
	mux.HandleFunc("GET /accounts/v1/devices", func(w http.ResponseWriter, r *http.Request) {
		if !auth(w, r) {
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.failList {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_ = json.NewEncoder(w).Encode(f.devices)
	})
	mux.HandleFunc("POST /accounts/v1/devices", func(w http.ResponseWriter, r *http.Request) {
		if !auth(w, r) {
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.full {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"code":"MAX_DEVICES_REACHED"}`))
			return
		}
		var in struct {
			Pubkey    string `json:"pubkey"`
			HijackDNS *bool  `json:"hijack_dns"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		if in.HijackDNS == nil || *in.HijackDNS {
			t.Errorf("hijack_dns must be sent as false")
		}
		f.creates++
		d := map[string]string{"id": "dev" + string(rune('0'+f.creates)), "name": "happy fox", "pubkey": in.Pubkey, "ipv4_address": "10.66.1.2/32", "ipv6_address": "fc00:bbbb::2/128"}
		f.devices = append(f.devices, d)
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(d)
	})
	return mux
}

func newTest(t *testing.T, opts Options) (*Provider, *fakeAPI) {
	t.Helper()
	f := &fakeAPI{}
	srv := httptest.NewServer(f.handler(t))
	t.Cleanup(srv.Close)
	opts.APIURL = srv.URL
	if opts.Locations == nil {
		opts.Locations = []string{"se-got"}
	}
	p, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	return p, f
}

func TestSelectByCountryCityAndHost(t *testing.T) {
	p, _ := newTest(t, Options{})
	l, err := p.RelayList(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		locs  []string
		owned bool
		want  int
		name  string
	}{
		{[]string{"se"}, false, 5, "Sweden"}, // one of six is inactive
		{[]string{"se"}, true, 4, "Sweden"},  // and one is rented
		{[]string{"se-got"}, false, 2, "Gothenburg, Sweden"},
		{[]string{"ch-zrh-wg-002"}, false, 1, "ch-zrh-wg-002"},
		{[]string{"SE-GOT", "ch-zrh"}, false, 5, "Gothenburg, Sweden, Zurich, Switzerland"},
	}
	for _, c := range cases {
		loc, err := Select(l, c.locs, c.owned)
		if err != nil {
			t.Fatalf("%v: %v", c.locs, err)
		}
		if len(loc.Servers) != c.want || loc.Name != c.name {
			t.Errorf("%v owned=%v: %d servers named %q, want %d named %q", c.locs, c.owned, len(loc.Servers), loc.Name, c.want, c.name)
		}
		for _, s := range loc.Servers {
			if s.Data.(Relay).Hostname == "se-got-wg-002" {
				t.Errorf("inactive relay selected")
			}
		}
	}
	if _, err := Select(l, []string{"xx"}, false); err == nil || !strings.Contains(err.Error(), "unknown") {
		t.Errorf("unknown location: %v", err)
	}
}

func TestStaticKeyNeedsNoAccount(t *testing.T) {
	k, _ := wgtypes.GeneratePrivateKey()
	p, f := newTest(t, Options{PrivateKey: k.String(), Address: "10.68.1.2/32,fc00:bbbb:bbbb:bb01::5:102/128"})
	loc, err := p.Location(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	peer, err := p.Connect(context.Background(), loc.Servers[0])
	if err != nil {
		t.Fatal(err)
	}
	if peer.PrivateKey != k || peer.Address.String() != "10.68.1.2" || peer.Endpoint.Port != 51820 {
		t.Errorf("peer = %+v", peer)
	}
	if f.logins != 0 {
		t.Errorf("logged in %d times with a static key", f.logins)
	}
}

func TestAccountRegistersOnceAndPersists(t *testing.T) {
	dir := t.TempDir()
	p, f := newTest(t, Options{Account: "1234 5678 9012 3456", StateDir: dir})
	loc, _ := p.Location(context.Background())
	peer, err := p.Connect(context.Background(), loc.Servers[0])
	if err != nil {
		t.Fatal(err)
	}
	if peer.Address.String() != "10.66.1.2" || f.creates != 1 {
		t.Fatalf("peer = %+v creates = %d", peer, f.creates)
	}
	if _, err := p.Connect(context.Background(), loc.Servers[1]); err != nil || f.creates != 1 || f.logins != 1 {
		t.Fatalf("second connect: err %v creates %d logins %d", err, f.creates, f.logins)
	}
	st, err := os.Stat(filepath.Join(dir, stateFile))
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("state file: %v %v", st, err)
	}

	// A restart reuses the saved device.
	p2, err := New(Options{Account: "1234567890123456", StateDir: dir, APIURL: p.opts.APIURL, Locations: []string{"se"}})
	if err != nil {
		t.Fatal(err)
	}
	peer2, err := p2.Connect(context.Background(), loc.Servers[0])
	if err != nil || peer2.PrivateKey != peer.PrivateKey || f.creates != 1 {
		t.Fatalf("restart: err %v, same key %v, creates %d", err, peer2.PrivateKey == peer.PrivateKey, f.creates)
	}

	// Removing the device on the website makes the next start register again.
	f.devices = nil
	p3, _ := New(Options{Account: "1234567890123456", StateDir: dir, APIURL: p.opts.APIURL})
	peer3, err := p3.Connect(context.Background(), loc.Servers[0])
	if err != nil || peer3.PrivateKey == peer.PrivateKey || f.creates != 2 {
		t.Fatalf("after removal: err %v creates %d", err, f.creates)
	}
}

func TestInterruptedRegistrationIsAdopted(t *testing.T) {
	dir := t.TempDir()
	p, f := newTest(t, Options{Account: "1234567890123456", StateDir: dir})
	k, _ := wgtypes.GeneratePrivateKey()
	// The device was created but the reply was lost before its id was saved.
	if err := p.save(&device{PrivateKey: k.String()}); err != nil {
		t.Fatal(err)
	}
	f.devices = []map[string]string{{"id": "lost", "pubkey": k.PublicKey().String(), "ipv4_address": "10.66.9.9/32"}}
	loc, _ := p.Location(context.Background())
	peer, err := p.Connect(context.Background(), loc.Servers[0])
	if err != nil || f.creates != 0 || peer.Address.String() != "10.66.9.9" {
		t.Fatalf("err %v creates %d peer %+v", err, f.creates, peer)
	}
	saved, _ := p.load()
	if saved.ID != "lost" {
		t.Errorf("saved = %+v", saved)
	}
}

func TestNoStateDirRefusesToRegister(t *testing.T) {
	p, f := newTest(t, Options{Account: "1234567890123456"})
	loc, _ := p.Location(context.Background())
	_, err := p.Connect(context.Background(), loc.Servers[0])
	if err == nil || !strings.Contains(err.Error(), "cannot be saved") || f.creates != 0 {
		t.Fatalf("err %v creates %d", err, f.creates)
	}
	if !errors.Is(err, provider.ErrRetry) {
		t.Errorf("a local problem must not blame the relay: %v", err)
	}
}

func TestBadAccountIsAuthError(t *testing.T) {
	p, _ := newTest(t, Options{Account: "0000", StateDir: t.TempDir()})
	loc, _ := p.Location(context.Background())
	_, err := p.Connect(context.Background(), loc.Servers[0])
	if !errors.Is(err, provider.ErrAuth) || strings.Contains(err.Error(), "0000") {
		t.Fatalf("err = %v", err)
	}
}

func TestDeviceLimit(t *testing.T) {
	p, f := newTest(t, Options{Account: "1234567890123456", StateDir: t.TempDir()})
	f.full = true
	loc, _ := p.Location(context.Background())
	_, err := p.Connect(context.Background(), loc.Servers[0])
	if !errors.Is(err, provider.ErrAuth) || !strings.Contains(err.Error(), "device") {
		t.Fatalf("err = %v", err)
	}
}

func TestDeviceListOutageIsRetry(t *testing.T) {
	dir := t.TempDir()
	p, f := newTest(t, Options{Account: "1234567890123456", StateDir: dir})
	k, _ := wgtypes.GeneratePrivateKey()
	_ = p.save(&device{ID: "d", PrivateKey: k.String(), Address: "10.66.1.2/32"})
	f.failList = true
	loc, _ := p.Location(context.Background())
	if _, err := p.Connect(context.Background(), loc.Servers[0]); !errors.Is(err, provider.ErrRetry) {
		t.Fatalf("err = %v", err)
	}
}

func TestLocations(t *testing.T) {
	p, _ := newTest(t, Options{})
	got, err := p.Locations(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[0].ID != "ch-zrh" || got[0].Name != "Zurich" || got[1].Servers != 2 {
		t.Fatalf("locations = %+v", got)
	}
}

func TestResetRechecksDevice(t *testing.T) {
	p, f := newTest(t, Options{Account: "1234567890123456", StateDir: t.TempDir()})
	loc, _ := p.Location(context.Background())
	first, err := p.Connect(context.Background(), loc.Servers[0])
	if err != nil {
		t.Fatal(err)
	}
	f.devices = nil // removed on the website while running
	p.Reset()
	second, err := p.Connect(context.Background(), loc.Servers[0])
	if err != nil || second.PrivateKey == first.PrivateKey || f.creates != 2 {
		t.Fatalf("err %v creates %d", err, f.creates)
	}
}

func TestResetKeepsStaticKey(t *testing.T) {
	k, _ := wgtypes.GeneratePrivateKey()
	p, f := newTest(t, Options{PrivateKey: k.String(), Address: "10.68.1.2"})
	p.Reset()
	loc, _ := p.Location(context.Background())
	if _, err := p.Connect(context.Background(), loc.Servers[0]); err != nil || f.logins != 0 {
		t.Fatalf("err %v logins %d", err, f.logins)
	}
}
