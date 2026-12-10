package ivpn

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/lludlow/netbird-pia-exit/internal/provider"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type fakeAPI struct {
	mu       sync.Mutex
	sessions map[string]bool
	news     int
	statuses int
	newReply func() map[string]any // overrides the session/new reply
}

func (f *fakeAPI) handler(t *testing.T) http.Handler {
	servers, err := os.ReadFile("testdata/servers.json")
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v5/servers.json", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(servers) })
	mux.HandleFunc("POST /v4/session/new", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.news++
		var in map[string]any
		_ = json.NewDecoder(r.Body).Decode(&in)
		if f.newReply != nil {
			_ = json.NewEncoder(w).Encode(f.newReply())
			return
		}
		if in["username"] != "i-AAAA-BBBB-CCCC" {
			_ = json.NewEncoder(w).Encode(map[string]any{"status": 401, "message": "Invalid Credentials"})
			return
		}
		if in["force"] != false || in["wg_public_key"] == "" {
			t.Errorf("bad request %v", in)
		}
		tok := "tok" + string(rune('0'+f.news))
		f.sessions[tok] = true
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": 200, "token": tok,
			"wireguard": map[string]any{"status": 200, "ip_address": "172.21.4.5"},
		})
	})
	mux.HandleFunc("POST /v4/session/status", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.statuses++
		var in map[string]string
		_ = json.NewDecoder(r.Body).Decode(&in)
		if !f.sessions[in["session_token"]] {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"status": 601, "message": "Session not found"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"status": 200})
	})
	return mux
}

func newTest(t *testing.T, opts Options) (*Provider, *fakeAPI) {
	t.Helper()
	f := &fakeAPI{sessions: map[string]bool{}}
	srv := httptest.NewServer(f.handler(t))
	t.Cleanup(srv.Close)
	opts.APIURL = srv.URL
	if opts.Locations == nil {
		opts.Locations = []string{"ch"}
	}
	p, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	return p, f
}

func TestSelect(t *testing.T) {
	p, _ := newTest(t, Options{})
	l, err := p.ServerList(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		locs []string
		want int
		name string
	}{
		{[]string{"CH"}, 3, "Switzerland"},
		{[]string{"nl"}, 6, "Netherlands"},
		{[]string{"se", "ch1"}, 3, "Sweden, ch1"},
		{[]string{"ch2.wg.ivpn.net"}, 1, "ch2"},
	}
	for _, c := range cases {
		loc, err := Select(l, c.locs)
		if err != nil {
			t.Fatalf("%v: %v", c.locs, err)
		}
		if len(loc.Servers) != c.want || loc.Name != c.name {
			t.Errorf("%v: %d servers named %q, want %d named %q", c.locs, len(loc.Servers), loc.Name, c.want, c.name)
		}
	}
	if _, err := Select(l, []string{"zz"}); err == nil {
		t.Error("unknown location accepted")
	}
}

func TestStaticKey(t *testing.T) {
	k, _ := wgtypes.GeneratePrivateKey()
	p, f := newTest(t, Options{PrivateKey: k.String(), Address: "172.21.9.9/32"})
	loc, err := p.Location(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	peer, err := p.Connect(context.Background(), loc.Servers[0])
	if err != nil {
		t.Fatal(err)
	}
	if peer.Address.String() != "172.21.9.9" || peer.Endpoint.Port != WireGuardPort || f.news != 0 {
		t.Fatalf("peer = %+v, sessions opened = %d", peer, f.news)
	}
}

func TestSessionOpenedOnceAndReused(t *testing.T) {
	dir := t.TempDir()
	p, f := newTest(t, Options{Account: "i-AAAA-BBBB-CCCC", StateDir: dir})
	loc, _ := p.Location(context.Background())
	peer, err := p.Connect(context.Background(), loc.Servers[0])
	if err != nil {
		t.Fatal(err)
	}
	if peer.Address.String() != "172.21.4.5" || f.news != 1 {
		t.Fatalf("peer = %+v news = %d", peer, f.news)
	}
	p2, _ := New(Options{Account: "i-AAAA-BBBB-CCCC", StateDir: dir, APIURL: p.opts.APIURL})
	peer2, err := p2.Connect(context.Background(), loc.Servers[1])
	if err != nil || peer2.PrivateKey != peer.PrivateKey || f.news != 1 || f.statuses != 1 {
		t.Fatalf("restart: err %v news %d statuses %d", err, f.news, f.statuses)
	}
	// Logged out on the website: a new session with a new key.
	clear(f.sessions)
	p3, _ := New(Options{Account: "i-AAAA-BBBB-CCCC", StateDir: dir, APIURL: p.opts.APIURL})
	peer3, err := p3.Connect(context.Background(), loc.Servers[0])
	if err != nil || peer3.PrivateKey == peer.PrivateKey || f.news != 2 {
		t.Fatalf("after logout: err %v news %d", err, f.news)
	}
}

func TestSessionErrors(t *testing.T) {
	cases := map[string]struct {
		reply map[string]any
		auth  bool
		want  string
	}{
		"limit":  {map[string]any{"status": 602, "message": "limit", "data": map[string]any{"limit": 2, "device_management_url": "https://www.ivpn.net/account/devices"}}, true, "limit 2"},
		"2fa":    {map[string]any{"status": 70011}, true, "two-factor"},
		"captch": {map[string]any{"status": 70001}, true, "captcha"},
		"paid":   {map[string]any{"status": 702}, true, "not active"},
		"server": {map[string]any{"status": 500, "message": "oops"}, false, "oops"},
		"no ip":  {map[string]any{"status": 200, "token": "t", "wireguard": map[string]any{"status": 500, "message": "bad key"}}, false, "bad key"},
	}
	for name, c := range cases {
		p, f := newTest(t, Options{Account: "i-AAAA-BBBB-CCCC", StateDir: t.TempDir()})
		f.newReply = func() map[string]any { return c.reply }
		loc, _ := p.Location(context.Background())
		_, err := p.Connect(context.Background(), loc.Servers[0])
		if err == nil || errors.Is(err, provider.ErrAuth) != c.auth || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v (auth %v)", name, err, errors.Is(err, provider.ErrAuth))
		}
		if !c.auth && !errors.Is(err, provider.ErrRetry) {
			t.Errorf("%s: account API failure must not blame the server: %v", name, err)
		}
	}
}

func TestBadAccount(t *testing.T) {
	p, _ := newTest(t, Options{Account: "i-XXXX-XXXX-XXXX", StateDir: t.TempDir()})
	loc, _ := p.Location(context.Background())
	if _, err := p.Connect(context.Background(), loc.Servers[0]); !errors.Is(err, provider.ErrAuth) || strings.Contains(err.Error(), "XXXX") {
		t.Fatalf("err = %v", err)
	}
}

func TestNoStateDir(t *testing.T) {
	p, f := newTest(t, Options{Account: "i-AAAA-BBBB-CCCC"})
	loc, _ := p.Location(context.Background())
	if _, err := p.Connect(context.Background(), loc.Servers[0]); err == nil || !strings.Contains(err.Error(), "cannot be saved") || f.news != 0 {
		t.Fatalf("err = %v, news = %d", err, f.news)
	}
}

func TestLocations(t *testing.T) {
	p, _ := newTest(t, Options{})
	got, err := p.Locations(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[0].ID != "ch" || got[0].Name != "Zurich" || got[0].Servers != 3 {
		t.Fatalf("got %+v", got)
	}
}

func TestResetRechecksSession(t *testing.T) {
	p, f := newTest(t, Options{Account: "i-AAAA-BBBB-CCCC", StateDir: t.TempDir()})
	loc, _ := p.Location(context.Background())
	if _, err := p.Connect(context.Background(), loc.Servers[0]); err != nil {
		t.Fatal(err)
	}
	p.Reset()
	if _, err := p.Connect(context.Background(), loc.Servers[0]); err != nil || f.statuses != 1 || f.news != 1 {
		t.Fatalf("err %v statuses %d news %d", err, f.statuses, f.news)
	}
}
