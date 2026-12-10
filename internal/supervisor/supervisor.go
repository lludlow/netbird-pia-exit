// Package supervisor keeps the PIA tunnel up: it picks a server, registers a
// fresh key, configures WireGuard, watches handshakes and rebuilds the tunnel
// on another server when it goes stale.
package supervisor

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"time"

	"github.com/lludlow/netbird-pia-exit/internal/config"
	"github.com/lludlow/netbird-pia-exit/internal/firewall"
	"github.com/lludlow/netbird-pia-exit/internal/health"
	"github.com/lludlow/netbird-pia-exit/internal/pia"
	"github.com/lludlow/netbird-pia-exit/internal/tunnel"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// API is the subset of the PIA client the supervisor needs.
type API interface {
	ServerList(ctx context.Context) (*pia.ServerList, error)
	Token(ctx context.Context, username, password string) (string, error)
	AddKey(ctx context.Context, server pia.Server, token, publicKey string) (*pia.AddKeyResponse, error)
	Rank(ctx context.Context, servers []pia.Server, timeout time.Duration) []pia.Server
}

// Tunnel is the subset of the tunnel manager the supervisor needs.
type Tunnel interface {
	Up(p tunnel.Params) error
	Status(iface string) (tunnel.Status, error)
	Down(iface string) error
}

// Supervisor runs the connect and monitor loop.
type Supervisor struct {
	cfg      *config.Config
	api      API
	tun      Tunnel
	state    *health.State
	log      *slog.Logger
	firewall func(context.Context, firewall.Spec) error
	sysctls  func(string) error
	now      func() time.Time
	sleep    func(context.Context, time.Duration) error
	genKey   func() (wgtypes.Key, error)

	token       string
	tokenAt     time.Time
	list        *pia.ServerList
	listAt      time.Time
	failed      map[pia.Server]bool
	firstWait   time.Duration
	listMaxAge  time.Duration
	maxBackoff  time.Duration
	authBackoff time.Duration
}

// New returns a supervisor wired to real dependencies.
func New(cfg *config.Config, api API, tun Tunnel, state *health.State, log *slog.Logger) *Supervisor {
	return &Supervisor{
		cfg:         cfg,
		api:         api,
		tun:         tun,
		state:       state,
		log:         log,
		firewall:    firewall.Apply,
		sysctls:     tunnel.EnsureSysctls,
		now:         time.Now,
		sleep:       sleepCtx,
		genKey:      tunnel.GenerateKey,
		failed:      make(map[pia.Server]bool),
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
			if errors.Is(err, pia.ErrAuth) {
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
		s.failed[server] = true
		s.log.Warn("tunnel unhealthy, rebuilding", "server", server.CN, "reason", reason)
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

func (s *Supervisor) connect(ctx context.Context) (pia.Server, error) {
	region, err := s.region(ctx)
	if err != nil {
		return pia.Server{}, err
	}
	token, err := s.tokenFor(ctx)
	if err != nil {
		return pia.Server{}, err
	}

	servers := s.api.Rank(ctx, region.Servers.WG, 3*time.Second)
	// Give every endpoint a turn before retrying failed servers. Remember
	// failures across reconnects, since accepting a key is not a handshake.
	hasCandidate := false
	for _, srv := range servers {
		if !s.failed[srv] {
			hasCandidate = true
			break
		}
	}
	if !hasCandidate {
		clear(s.failed)
	}

	var errs []error
	for _, srv := range servers {
		if s.failed[srv] {
			continue
		}
		if err := s.tryServer(ctx, region, srv, token); err != nil {
			if errors.Is(err, errBadToken) {
				s.token = ""
				return pia.Server{}, err
			}
			s.failed[srv] = true
			errs = append(errs, err)
			s.log.Warn("server failed", "server", srv.CN, "ip", srv.IP, "err", err)
			continue
		}
		return srv, nil
	}
	return pia.Server{}, fmt.Errorf("no server in %s accepted a key: %w", region.ID, errors.Join(errs...))
}

var errBadToken = errors.New("PIA rejected the token")

func (s *Supervisor) tryServer(ctx context.Context, region *pia.Region, srv pia.Server, token string) error {
	priv, err := s.genKey()
	if err != nil {
		return err
	}
	res, err := s.api.AddKey(ctx, srv, token, priv.PublicKey().String())
	if err != nil {
		if isTokenError(err) {
			return fmt.Errorf("%w: %v", errBadToken, err)
		}
		return err
	}
	peerKey, err := wgtypes.ParseKey(res.ServerKey)
	if err != nil {
		return fmt.Errorf("server key: %w", err)
	}
	ip := net.ParseIP(res.ServerIP)
	addr := net.ParseIP(res.PeerIP)
	if ip == nil || addr == nil || addr.To4() == nil {
		return fmt.Errorf("bad addresses in response: server %q peer %q", res.ServerIP, res.PeerIP)
	}
	if err := s.tun.Up(tunnel.Params{
		Interface:    s.cfg.Interface,
		MTU:          s.cfg.MTU,
		PrivateKey:   priv,
		PeerKey:      peerKey,
		Endpoint:     &net.UDPAddr{IP: ip, Port: res.ServerPort},
		Address:      addr,
		Table:        s.cfg.RouteTable,
		RulePriority: s.cfg.RulePriority,
		Forward:      s.cfg.ForwardInterfaces,
	}); err != nil {
		return fmt.Errorf("configure tunnel: %w", err)
	}
	s.state.Connected(region.ID, region.Name, srv.CN)
	s.log.Info("tunnel configured", "region", region.ID, "name", region.Name, "server", srv.CN, "endpoint", fmt.Sprintf("%s:%d", ip, res.ServerPort), "address", addr)
	return nil
}

// isTokenError recognises the addKey reply for an expired or invalid token.
func isTokenError(err error) bool {
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "login failed") || strings.Contains(msg, "invalid token")
}

func (s *Supervisor) region(ctx context.Context) (*pia.Region, error) {
	if s.list == nil || s.now().Sub(s.listAt) > s.listMaxAge {
		l, err := s.api.ServerList(ctx)
		switch {
		case err == nil:
			s.list, s.listAt = l, s.now()
			clear(s.failed)
		case s.list != nil:
			s.log.Warn("server list refresh failed, using cached copy", "err", err)
		default:
			return nil, err
		}
	}
	return s.list.Region(s.cfg.Region)
}

func (s *Supervisor) tokenFor(ctx context.Context) (string, error) {
	if s.token != "" && s.now().Sub(s.tokenAt) < s.cfg.TokenLifetime {
		return s.token, nil
	}
	t, err := s.api.Token(ctx, s.cfg.Username, s.cfg.Password)
	if err != nil {
		return "", err
	}
	s.token, s.tokenAt = t, s.now()
	return t, nil
}

// monitor watches the tunnel and returns why it should be rebuilt.
func (s *Supervisor) monitor(ctx context.Context, server pia.Server) string {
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
				return fmt.Sprintf("no handshake with %s after %s", server.CN, s.firstWait)
			}
			continue
		}
		if age := s.now().Sub(st.LastHandshake); age > s.cfg.HandshakeTimeout {
			return fmt.Sprintf("last handshake %s ago", age.Round(time.Second))
		}
		clear(s.failed)
	}
}
