// Package supervisor keeps the VPN tunnel up: it picks a server, gets
// WireGuard parameters for it from the provider, configures the tunnel,
// watches handshakes and rebuilds the tunnel on another server when it goes
// stale.
package supervisor

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/lludlow/netbird-pia-exit/internal/config"
	"github.com/lludlow/netbird-pia-exit/internal/firewall"
	"github.com/lludlow/netbird-pia-exit/internal/health"
	"github.com/lludlow/netbird-pia-exit/internal/provider"
	"github.com/lludlow/netbird-pia-exit/internal/tunnel"
)

// Tunnel is the subset of the tunnel manager the supervisor needs.
type Tunnel interface {
	Up(p tunnel.Params) error
	Status(iface string) (tunnel.Status, error)
	Down(iface string) error
}

// Supervisor runs the connect and monitor loop.
type Supervisor struct {
	cfg      *config.Config
	prov     provider.Provider
	tun      Tunnel
	state    *health.State
	log      *slog.Logger
	firewall func(context.Context, firewall.Spec) error
	sysctls  func(string) error
	now      func() time.Time
	sleep    func(context.Context, time.Duration) error

	loc         *provider.Location
	locAt       time.Time
	failed      map[string]bool
	firstWait   time.Duration
	listMaxAge  time.Duration
	maxBackoff  time.Duration
	authBackoff time.Duration
}

// New returns a supervisor wired to real dependencies.
func New(cfg *config.Config, prov provider.Provider, tun Tunnel, state *health.State, log *slog.Logger) *Supervisor {
	state.SetProvider(prov.Name())
	return &Supervisor{
		cfg:         cfg,
		prov:        prov,
		tun:         tun,
		state:       state,
		log:         log,
		firewall:    firewall.Apply,
		sysctls:     tunnel.EnsureSysctls,
		now:         time.Now,
		sleep:       sleepCtx,
		failed:      make(map[string]bool),
		firstWait:   45 * time.Second,
		listMaxAge:  time.Hour,
		maxBackoff:  2 * time.Minute,
		authBackoff: 10 * time.Minute,
	}
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// Run blocks until ctx is cancelled. The kill switch goes in before anything
// else so forwarded traffic is never routed outside the tunnel.
func (s *Supervisor) Run(ctx context.Context) error {
	spec := firewall.Spec{Tunnel: s.cfg.Interface, Forward: s.cfg.ForwardInterfaces, AllowLAN: s.cfg.AllowLAN}
	if err := s.firewall(ctx, spec); err != nil {
		return fmt.Errorf("install kill switch: %w", err)
	}
	s.log.Info("kill switch installed", "table", firewall.TableName, "forward", s.cfg.ForwardInterfaces, "tunnel", s.cfg.Interface, "allow_lan", s.cfg.AllowLAN)
	if err := s.sysctls(""); err != nil {
		return fmt.Errorf("sysctls: %w", err)
	}

	backoff := time.Second
	for {
		s.state.Tick()
		server, err := s.connect(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			wait := backoff
			if errors.Is(err, provider.ErrAuth) {
				wait = s.authBackoff
			}
			s.state.Disconnected(err.Error())
			s.log.Error("connect failed", "err", err, "retry_in", wait)
			if err := s.sleepTicking(ctx, wait); err != nil {
				return nil
			}
			backoff = min(backoff*2, s.maxBackoff)
			continue
		}
		backoff = time.Second

		reason := s.monitor(ctx, server)
		if ctx.Err() != nil {
			return nil
		}
		s.failed[server.ID] = true
		s.log.Warn("tunnel unhealthy, rebuilding", "server", server.ID, "reason", reason)
		if err := s.tun.Down(s.cfg.Interface); err != nil {
			s.log.Warn("remove old peer", "err", err)
		}
		s.state.Disconnected(reason)
	}
}

// sleepTicking waits while keeping the liveness tick fresh.
func (s *Supervisor) sleepTicking(ctx context.Context, d time.Duration) error {
	for d > 0 {
		step := min(d, s.cfg.CheckInterval)
		if err := s.sleep(ctx, step); err != nil {
			return err
		}
		s.state.Tick()
		d -= step
	}
	return nil
}

func (s *Supervisor) connect(ctx context.Context) (provider.Server, error) {
	loc, err := s.location(ctx)
	if err != nil {
		return provider.Server{}, err
	}

	servers := s.prov.Rank(ctx, loc.Servers)
	// Give every endpoint a turn before retrying failed servers. Remember
	// failures across reconnects, since accepting a key is not a handshake.
	hasCandidate := false
	for _, srv := range servers {
		if !s.failed[srv.ID] {
			hasCandidate = true
			break
		}
	}
	if !hasCandidate {
		clear(s.failed)
		if r, ok := s.prov.(provider.Resetter); ok {
			r.Reset()
		}
	}

	var errs []error
	for _, srv := range servers {
		if s.failed[srv.ID] {
			continue
		}
		if err := s.tryServer(ctx, loc, srv); err != nil {
			if errors.Is(err, provider.ErrRetry) || errors.Is(err, provider.ErrAuth) {
				return provider.Server{}, err
			}
			s.failed[srv.ID] = true
			errs = append(errs, err)
			s.log.Warn("server failed", "server", srv.ID, "ip", srv.IP, "err", err)
			continue
		}
		return srv, nil
	}
	return provider.Server{}, fmt.Errorf("no server in %s accepted a connection: %w", loc.ID, errors.Join(errs...))
}

func (s *Supervisor) tryServer(ctx context.Context, loc *provider.Location, srv provider.Server) error {
	peer, err := s.prov.Connect(ctx, srv)
	if err != nil {
		return err
	}
	if peer.Address.To4() == nil || peer.Endpoint == nil {
		return fmt.Errorf("provider returned an unusable peer: address %v endpoint %v", peer.Address, peer.Endpoint)
	}
	if err := s.tun.Up(tunnel.Params{
		Interface:    s.cfg.Interface,
		MTU:          s.cfg.MTU,
		PrivateKey:   peer.PrivateKey,
		PeerKey:      peer.PublicKey,
		PresharedKey: peer.PresharedKey,
		Endpoint:     peer.Endpoint,
		Address:      peer.Address,
		Table:        s.cfg.RouteTable,
		RulePriority: s.cfg.RulePriority,
		Forward:      s.cfg.ForwardInterfaces,
	}); err != nil {
		return fmt.Errorf("configure tunnel: %w", err)
	}
	s.state.Connected(loc.ID, loc.Name, srv.ID)
	s.log.Info("tunnel configured", "provider", s.prov.Name(), "location", loc.ID, "name", loc.Name, "server", srv.ID, "endpoint", peer.Endpoint.String(), "address", peer.Address)
	return nil
}

func (s *Supervisor) location(ctx context.Context) (*provider.Location, error) {
	if s.loc != nil && s.now().Sub(s.locAt) <= s.listMaxAge {
		return s.loc, nil
	}
	l, err := s.prov.Location(ctx)
	if err == nil && len(l.Servers) == 0 {
		err = fmt.Errorf("location %q has no servers", l.ID)
	}
	if err != nil {
		if s.loc == nil {
			return nil, err
		}
		s.log.Warn("server list refresh failed, using cached copy", "err", err)
		return s.loc, nil
	}
	s.loc, s.locAt = l, s.now()
	clear(s.failed)
	return s.loc, nil
}

// monitor watches the tunnel and returns why it should be rebuilt.
func (s *Supervisor) monitor(ctx context.Context, server provider.Server) string {
	started := s.now()
	for {
		if err := s.sleep(ctx, s.cfg.CheckInterval); err != nil {
			return "shutdown"
		}
		s.state.Tick()
		st, err := s.tun.Status(s.cfg.Interface)
		if err != nil {
			return "read status: " + err.Error()
		}
		if !st.Up {
			return "peer missing"
		}
		s.state.Observe(st.LastHandshake, st.RxBytes, st.TxBytes)
		if st.LastHandshake.IsZero() {
			if s.now().Sub(started) > s.firstWait {
				return fmt.Sprintf("no handshake with %s after %s", server.ID, s.firstWait)
			}
			continue
		}
		if age := s.now().Sub(st.LastHandshake); age > s.cfg.HandshakeTimeout {
			return fmt.Sprintf("last handshake %s ago", age.Round(time.Second))
		}
		clear(s.failed)
	}
}
