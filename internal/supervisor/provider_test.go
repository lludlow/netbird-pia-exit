package supervisor

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/lludlow/netbird-pia-exit/internal/provider"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// fakeProvider is a provider with a static key, like Mullvad or a config file.
type fakeProvider struct {
	locErr     error
	connectErr map[string]error // by server ID, consumed once
	connects   []string
	locations  int
	resets     int
}

func (f *fakeProvider) Reset() { f.resets++ }

func (f *fakeProvider) Name() string { return "fake" }

func (f *fakeProvider) Location(context.Context) (*provider.Location, error) {
	f.locations++
	if f.locErr != nil {
		return nil, f.locErr
	}
	return &provider.Location{ID: "se", Name: "Sweden", Servers: []provider.Server{
		{ID: "se-1", IP: "198.51.100.1"}, {ID: "se-2", IP: "198.51.100.2"},
	}}, nil
}

func (f *fakeProvider) Rank(_ context.Context, s []provider.Server) []provider.Server { return s }

func (f *fakeProvider) Connect(_ context.Context, s provider.Server) (*provider.Peer, error) {
	f.connects = append(f.connects, s.ID)
	if err, ok := f.connectErr[s.ID]; ok {
		delete(f.connectErr, s.ID)
		return nil, err
	}
	k, _ := wgtypes.GeneratePrivateKey()
	return &provider.Peer{
		PrivateKey: k, PublicKey: k.PublicKey(),
		Endpoint: &net.UDPAddr{IP: net.ParseIP(s.IP), Port: 51820},
		Address:  net.ParseIP("10.64.0.2"),
	}, nil
}

func TestGenericProviderConnects(t *testing.T) {
	h, ctx := newHarness(t, 3)
	fp := &fakeProvider{connectErr: map[string]error{"se-1": errors.New("timeout")}}
	h.sup.prov = fp
	if err := h.sup.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if len(h.tun.ups) != 1 || h.tun.ups[0].Endpoint.String() != "198.51.100.2:51820" {
		t.Fatalf("ups = %+v", h.tun.ups)
	}
	if ok, why := h.sup.state.Ready(); !ok {
		t.Fatal(why)
	}
}

func TestRetryErrorDoesNotBlameServer(t *testing.T) {
	h, ctx := newHarness(t, 3)
	fp := &fakeProvider{connectErr: map[string]error{"se-1": provider.Retry(errors.New("session expired"))}}
	h.sup.prov = fp
	if err := h.sup.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if want := []string{"se-1", "se-1"}; len(fp.connects) < 2 || fp.connects[0] != want[0] || fp.connects[1] != want[1] {
		t.Fatalf("connects = %v, want se-1 retried", fp.connects)
	}
}

func TestAuthErrorFromConnectBacksOffLong(t *testing.T) {
	h, ctx := newHarness(t, 2)
	fp := &fakeProvider{connectErr: map[string]error{"se-1": provider.AuthError("account expired")}}
	h.sup.prov = fp
	if err := h.sup.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if len(fp.connects) != 1 || h.slept[0] != 15*time.Second {
		t.Fatalf("connects = %v, slept = %v; want one attempt then a long ticking backoff", fp.connects, h.slept)
	}
}

func TestCachedLocationSurvivesListFailure(t *testing.T) {
	h, ctx := newHarness(t, 2)
	fp := &fakeProvider{}
	h.sup.prov = fp
	if _, err := h.sup.location(ctx); err != nil {
		t.Fatal(err)
	}
	fp.locErr = errors.New("api down")
	h.now = h.now.Add(2 * time.Hour)
	loc, err := h.sup.location(ctx)
	if err != nil || loc.ID != "se" || fp.locations != 2 {
		t.Fatalf("loc = %v, err = %v, fetches = %d", loc, err, fp.locations)
	}
}

func TestResetAfterEveryServerFailed(t *testing.T) {
	h, ctx := newHarness(t, 12)
	fp := &fakeProvider{}
	h.sup.prov = fp
	h.tun.handshake = func(int) time.Time { return time.Time{} }
	if err := h.sup.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if len(fp.connects) < 3 || fp.resets != 1 {
		t.Fatalf("connects = %v, resets = %d; want one reset when both servers had failed", fp.connects, fp.resets)
	}
}
