package ivpn

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/lludlow/netbird-pia-exit/internal/provider"
)

// TestLive checks the real server list and that a made-up account ID is
// reported as an auth error. No account is needed. Run with IVPN_LIVE=1.
func TestLive(t *testing.T) {
	if os.Getenv("IVPN_LIVE") == "" {
		t.Skip("set IVPN_LIVE=1 to run against the real IVPN API")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	p, err := New(Options{Account: "i-ZZZZ-ZZZZ-ZZZZ", StateDir: t.TempDir(), Locations: []string{"ch"}})
	if err != nil {
		t.Fatal(err)
	}
	loc, err := p.Location(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%s: %d servers", loc.Name, len(loc.Servers))
	_, err = p.Connect(ctx, loc.Servers[0])
	t.Logf("made-up account: %v", err)
	if !errors.Is(err, provider.ErrAuth) {
		t.Fatalf("made-up account: err = %v, want an auth error", err)
	}
}
