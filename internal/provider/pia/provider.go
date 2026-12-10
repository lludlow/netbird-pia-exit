package pia

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/lludlow/netbird-pia-exit/internal/provider"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// API is the subset of Client the provider uses. Tests replace it.
type API interface {
	ServerList(ctx context.Context) (*ServerList, error)
	Token(ctx context.Context, username, password string) (string, error)
	AddKey(ctx context.Context, server Server, token, publicKey string) (*AddKeyResponse, error)
	Rank(ctx context.Context, servers []Server, timeout time.Duration) []Server
}

// Options configures the PIA provider.
type Options struct {
	Username      string
	Password      string
	Region        string
	TokenLifetime time.Duration
}

// Provider registers a fresh WireGuard key with a PIA server on every
// connect, as PIA's own clients do.
type Provider struct {
	api  API
	opts Options
	now  func() time.Time

	// GenKey creates the per-connection key. Tests replace it.
	GenKey func() (wgtypes.Key, error)

	token   string
	tokenAt time.Time
}

// NewProvider returns a PIA provider using api.
func NewProvider(api API, opts Options) *Provider {
	return &Provider{api: api, opts: opts, now: time.Now, GenKey: wgtypes.GeneratePrivateKey}
}

// Name implements provider.Provider.
func (p *Provider) Name() string { return "pia" }

// Location implements provider.Provider.
func (p *Provider) Location(ctx context.Context) (*provider.Location, error) {
	l, err := p.api.ServerList(ctx)
	if err != nil {
		return nil, err
	}
	r, err := l.Region(p.opts.Region)
	if err != nil {
		return nil, err
	}
	loc := &provider.Location{ID: r.ID, Name: r.Name}
	for _, s := range r.Servers.WG {
		loc.Servers = append(loc.Servers, provider.Server{ID: s.CN, IP: s.IP, Data: s})
	}
	return loc, nil
}

// Rank implements provider.Provider by timing TCP connects to each
// server's key API.
func (p *Provider) Rank(ctx context.Context, servers []provider.Server) []provider.Server {
	byCN := make(map[string]provider.Server, len(servers))
	in := make([]Server, len(servers))
	for i, s := range servers {
		in[i] = s.Data.(Server)
		byCN[s.ID] = s
	}
	ranked := p.api.Rank(ctx, in, 3*time.Second)
	out := make([]provider.Server, len(ranked))
	for i, s := range ranked {
		out[i] = byCN[s.CN]
	}
	return out
}

// Connect implements provider.Provider.
func (p *Provider) Connect(ctx context.Context, server provider.Server) (*provider.Peer, error) {
	srv := server.Data.(Server)
	token, err := p.tokenFor(ctx)
	if err != nil {
		return nil, err
	}
	priv, err := p.GenKey()
	if err != nil {
		return nil, err
	}
	res, err := p.api.AddKey(ctx, srv, token, priv.PublicKey().String())
	if err != nil {
		if isTokenError(err) {
			// Fetch a new token and start the round again; the server
			// itself is fine.
			p.token = ""
			return nil, provider.Retry(fmt.Errorf("PIA rejected the token: %w", err))
		}
		return nil, err
	}
	peerKey, err := wgtypes.ParseKey(res.ServerKey)
	if err != nil {
		return nil, fmt.Errorf("server key: %w", err)
	}
	ip := net.ParseIP(res.ServerIP)
	addr := net.ParseIP(res.PeerIP)
	if ip == nil || addr == nil || addr.To4() == nil {
		return nil, fmt.Errorf("bad addresses in response: server %q peer %q", res.ServerIP, res.PeerIP)
	}
	return &provider.Peer{
		PrivateKey: priv,
		PublicKey:  peerKey,
		Endpoint:   &net.UDPAddr{IP: ip, Port: res.ServerPort},
		Address:    addr,
	}, nil
}

// isTokenError recognises the addKey reply for an expired or invalid token.
func isTokenError(err error) bool {
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "login failed") || strings.Contains(msg, "invalid token")
}

func (p *Provider) tokenFor(ctx context.Context) (string, error) {
	if p.token != "" && p.now().Sub(p.tokenAt) < p.opts.TokenLifetime {
		return p.token, nil
	}
	t, err := p.api.Token(ctx, p.opts.Username, p.opts.Password)
	if err != nil {
		return "", err
	}
	p.token, p.tokenAt = t, p.now()
	return t, nil
}

// Locations implements provider.Lister.
func (p *Provider) Locations(ctx context.Context) ([]provider.LocationInfo, error) {
	l, err := p.api.ServerList(ctx)
	if err != nil {
		return nil, err
	}
	var out []provider.LocationInfo
	for _, r := range l.Regions {
		if r.Offline || len(r.Servers.WG) == 0 {
			continue
		}
		out = append(out, provider.LocationInfo{ID: r.ID, Name: r.Name, Country: r.Country, Servers: len(r.Servers.WG)})
	}
	return out, nil
}
