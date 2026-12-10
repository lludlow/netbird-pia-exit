package mullvad

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/lludlow/netbird-pia-exit/internal/provider"
)

// TestLive checks the real relay list and that a made-up account number is
// reported as an auth error. No account is needed. Run with MULLVAD_LIVE=1.
func TestLive(t *testing.T) {
	if os.Getenv("MULLVAD_LIVE") == "" {
		t.Skip("set MULLVAD_LIVE=1 to run against the real Mullvad API")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	p, err := New(Options{Account: "1111222233334444", StateDir: t.TempDir(), Locations: []string{"se"}})
	if err != nil {
		t.Fatal(err)
	}
	loc, err := p.Location(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%s: %d relays", loc.Name, len(loc.Servers))
	_, err = p.Connect(ctx, loc.Servers[0])
	t.Logf("made-up account: %v", err)
	if !errors.Is(err, provider.ErrAuth) {
		t.Fatalf("made-up account: err = %v, want an auth error", err)
	}
}
