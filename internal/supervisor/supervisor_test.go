package supervisor

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lludlow/netbird-pia-exit/internal/config"
	"github.com/lludlow/netbird-pia-exit/internal/firewall"
	"github.com/lludlow/netbird-pia-exit/internal/health"
	"github.com/lludlow/netbird-pia-exit/internal/provider/pia"
	"github.com/lludlow/netbird-pia-exit/internal/tunnel"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type fakeAPI struct {
	mu        sync.Mutex
	tokens    int
	tokenErr  error
	addKeyErr map[string]error // by server CN, consumed once
	addKeys   []string
	servers   []pia.Server
}

func (f *fakeAPI) ServerList(context.Context) (*pia.ServerList, error) {
	r := pia.Region{ID: "uk_2", Name: "UK Streaming Optimized"}
	r.Servers.WG = []pia.Server{{IP: "203.0.113.1", CN: "fast"}, {IP: "203.0.113.2", CN: "slow"}}
	if f.servers != nil {
		r.Servers.WG = f.servers
	}
	return &pia.ServerList{Regions: []pia.Region{r}}, nil
}

func (f *fakeAPI) Token(context.Context, string, string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tokens++
	if f.tokenErr != nil {
		return "", f.tokenErr
	}
	return "tok", nil
}

func (f *fakeAPI) AddKey(_ context.Context, s pia.Server, _, pub string) (*pia.AddKeyResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.addKeys = append(f.addKeys, s.CN)
	if err, ok := f.addKeyErr[s.CN]; ok {
		delete(f.addKeyErr, s.CN)
		return nil, err
	}
	k, _ := wgtypes.GeneratePrivateKey()
	return &pia.AddKeyResponse{Status: "OK", ServerKey: k.PublicKey().String(), ServerPort: 1337, ServerIP: s.IP, PeerIP: "10.1.2.3", PeerPubkey: pub}, nil
}

func (f *fakeAPI) Rank(_ context.Context, s []pia.Server, _ time.Duration) []pia.Server { return s }

type fakeTunnel struct {
	ups       []tunnel.Params
	downs     int
	handshake func(n int) time.Time // by status call number
	calls     int
}

func (f *fakeTunnel) Up(p tunnel.Params) error { f.ups = append(f.ups, p); return nil }
func (f *fakeTunnel) Down(string) error        { f.downs++; return nil }
func (f *fakeTunnel) Status(string) (tunnel.Status, error) {
	f.calls++
	return tunnel.Status{Up: true, LastHandshake: f.handshake(f.calls)}, nil
}

type harness struct {
	sup    *Supervisor
	api    *fakeAPI
	tun    *fakeTunnel
	order  []string
	now    time.Time
	slept  []time.Duration
	cancel context.CancelFunc
}

func newHarness(t *testing.T, maxSleeps int) (*harness, context.Context) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	h := &harness{api: &fakeAPI{addKeyErr: map[string]error{}}, tun: &fakeTunnel{}, now: time.Now(), cancel: cancel}
	h.tun.handshake = func(int) time.Time { return h.now.Add(-time.Second) }
	cfg := &config.Config{
		Username: "u", Password: "p", Region: "uk_2",
		Interface: "pia0", ForwardInterfaces: []string{"wt0"},
		RouteTable: 20553, RulePriority: 2000, MTU: 1420,
		CheckInterval: 15 * time.Second, HandshakeTimeout: 3 * time.Minute, TokenLifetime: 20 * time.Hour,
	}
	h.sup = New(cfg, piaProvider(h.api), h.tun, health.NewState(3*time.Minute, time.Minute), slog.New(slog.NewTextHandler(io.Discard, nil)))
	h.sup.now = func() time.Time { return h.now }
	h.sup.sleep = func(ctx context.Context, d time.Duration) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		h.slept = append(h.slept, d)
		h.now = h.now.Add(d)
		if len(h.slept) >= maxSleeps {
			cancel()
			return context.Canceled
		}
		return nil
	}
	h.sup.firewall = func(_ context.Context, s firewall.Spec) error {
		h.order = append(h.order, "firewall:"+strings.Join(s.Forward, ","))
		return nil
	}
	h.sup.sysctls = func(string) error { return nil }
	return h, ctx
}

func piaProvider(api pia.API) *pia.Provider {
	return pia.NewProvider(api, pia.Options{Username: "u", Password: "p", Region: "uk_2", TokenLifetime: 20 * time.Hour})
}

func TestConnectsToFastestServerAfterKillSwitch(t *testing.T) {
	h, ctx := newHarness(t, 3)
	if err := h.sup.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if len(h.order) != 1 || h.order[0] != "firewall:wt0" {
		t.Fatalf("firewall order = %v", h.order)
	}
	if len(h.tun.ups) != 1 {
		t.Fatalf("ups = %d", len(h.tun.ups))
	}
	p := h.tun.ups[0]
	if p.Endpoint.IP.String() != "203.0.113.1" || p.Address.String() != "10.1.2.3" || p.Table != 20553 {
		t.Errorf("params = %+v", p)
	}
	if ok, _ := h.sup.state.Ready(); !ok {
		t.Error("state not ready while handshakes are fresh")
	}
}

func TestStaleHandshakeMovesToAnotherServer(t *testing.T) {
	h, ctx := newHarness(t, 30)
	// The first tunnel goes stale after one healthy check; the second stays fresh.
	h.tun.handshake = func(n int) time.Time {
		if len(h.tun.ups) == 1 && n >= 2 {
			return h.now.Add(-10 * time.Minute)
		}
		return h.now.Add(-time.Second)
	}
	if err := h.sup.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if len(h.tun.ups) < 2 {
		t.Fatalf("expected a rebuild, ups = %d", len(h.tun.ups))
	}
	if h.tun.downs < 1 {
		t.Error("old peer was not removed before rebuilding")
	}
	if got := h.tun.ups[1].Endpoint.IP.String(); got != "203.0.113.2" {
		t.Errorf("rebuild used %s, want the other server", got)
	}
	if h.api.tokens != 1 {
		t.Errorf("token fetched %d times, want it reused", h.api.tokens)
	}
}

func TestFailedServerFallsThrough(t *testing.T) {
	h, ctx := newHarness(t, 2)
	h.api.addKeyErr["fast"] = errors.New("connection refused")
	if err := h.sup.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if len(h.tun.ups) != 1 || h.tun.ups[0].Endpoint.IP.String() != "203.0.113.2" {
		t.Fatalf("ups = %+v", h.tun.ups)
	}
}

func TestExpiredTokenIsRefreshed(t *testing.T) {
	h, ctx := newHarness(t, 3)
	h.api.addKeyErr["fast"] = errors.New("addKey fast: Login failed!")
	if err := h.sup.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if h.api.tokens != 2 {
		t.Errorf("tokens = %d, want a fresh token after the rejection", h.api.tokens)
	}
	if len(h.tun.ups) != 1 {
		t.Errorf("ups = %d", len(h.tun.ups))
	}
}

func TestBadCredentialsBackOffLong(t *testing.T) {
	h, ctx := newHarness(t, 2)
	h.api.tokenErr = pia.ErrAuth
	if err := h.sup.Run(ctx); err != nil {
		t.Fatal(err)
	}
	var total time.Duration
	for _, d := range h.slept {
		total += d
	}
	if total < 15*time.Second || h.api.tokens != 1 {
		t.Errorf("slept %v after an auth failure with %d token calls; want a long, ticking backoff", h.slept, h.api.tokens)
	}
	if ok, why := h.sup.state.Ready(); ok || !strings.Contains(why, "rejected") {
		t.Errorf("ready = %v, %q", ok, why)
	}
}

func TestNoHandshakeTriggersRebuild(t *testing.T) {
	h, ctx := newHarness(t, 8)
	h.tun.handshake = func(int) time.Time { return time.Time{} }
	if err := h.sup.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if len(h.tun.ups) < 2 {
		t.Errorf("ups = %d, want a rebuild after the first-handshake grace period", len(h.tun.ups))
	}
}

func TestRecoveryTriesEveryServer(t *testing.T) {
	h, ctx := newHarness(t, 20)
	h.api.servers = []pia.Server{
		{IP: "203.0.113.1", CN: "fast"},
		{IP: "203.0.113.2", CN: "slow"},
		{IP: "203.0.113.3", CN: "working"},
	}
	h.tun.handshake = func(int) time.Time {
		if len(h.tun.ups) > 0 && h.tun.ups[len(h.tun.ups)-1].Endpoint.IP.String() == "203.0.113.3" {
			return h.now.Add(-time.Second)
		}
		return time.Time{}
	}
	if err := h.sup.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if want := []string{"fast", "slow", "working"}; !slices.Equal(h.api.addKeys, want) {
		t.Fatalf("servers tried = %v, want %v", h.api.addKeys, want)
	}
	if ok, why := h.sup.state.Ready(); !ok {
		t.Fatalf("not ready after reaching working server: %s", why)
	}
}

func TestRecoveryRetriesAfterAllServersFail(t *testing.T) {
	h, ctx := newHarness(t, 17)
	h.api.servers = []pia.Server{
		{IP: "203.0.113.1", CN: "fast"},
		{IP: "203.0.113.2", CN: "slow"},
		{IP: "203.0.113.3", CN: "third"},
	}
	h.tun.handshake = func(int) time.Time { return time.Time{} }
	if err := h.sup.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if want := []string{"fast", "slow", "third", "fast", "slow"}; !slices.Equal(h.api.addKeys, want) {
		t.Fatalf("servers tried = %v, want %v", h.api.addKeys, want)
	}
}

func TestHealthyHandshakeResetsServerFailures(t *testing.T) {
	h, ctx := newHarness(t, 20)
	h.api.servers = []pia.Server{
		{IP: "203.0.113.1", CN: "fast"},
		{IP: "203.0.113.2", CN: "slow"},
		{IP: "203.0.113.3", CN: "third"},
	}
	observedHealthy := false
	h.tun.handshake = func(int) time.Time {
		switch len(h.tun.ups) {
		case 1, 2:
			return time.Time{}
		case 3:
			if observedHealthy {
				return h.now.Add(-10 * time.Minute)
			}
			observedHealthy = true
		}
		return h.now.Add(-time.Second)
	}
	if err := h.sup.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if want := []string{"fast", "slow", "third", "fast"}; !slices.Equal(h.api.addKeys, want) {
		t.Fatalf("servers tried = %v, want %v", h.api.addKeys, want)
	}
}

func TestRecoveryCountsKeyRegistrationFailures(t *testing.T) {
	h, ctx := newHarness(t, 12)
	h.api.servers = []pia.Server{
		{IP: "203.0.113.1", CN: "fast"},
		{IP: "203.0.113.2", CN: "slow"},
		{IP: "203.0.113.3", CN: "third"},
	}
	h.api.addKeyErr["fast"] = errors.New("connection refused")
	h.tun.handshake = func(int) time.Time {
		if len(h.tun.ups) > 0 && h.tun.ups[len(h.tun.ups)-1].Endpoint.IP.String() == "203.0.113.1" {
			return h.now.Add(-time.Second)
		}
		return time.Time{}
	}
	if err := h.sup.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if want := []string{"fast", "slow", "third", "fast"}; !slices.Equal(h.api.addKeys, want) {
		t.Fatalf("servers tried = %v, want %v", h.api.addKeys, want)
	}
}
