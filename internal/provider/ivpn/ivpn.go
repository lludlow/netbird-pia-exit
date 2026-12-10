// Package ivpn is the IVPN provider.
//
// Like Mullvad, IVPN ties one long-lived WireGuard key to a session, and an
// account may have only a few sessions. The key comes from one of two
// places:
//
//   - a private key and tunnel address from IVPN's WireGuard config
//     generator, or
//   - the account ID. The first start opens a session and saves its token
//     and key in the state directory; later starts reuse it. The provider
//     refuses to open a session it cannot save.
//
// Accounts with two-factor authentication cannot open a session without a
// person typing a code, so they need the config generator.
//
// The server list is public and needs no credentials.
package ivpn

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/lludlow/netbird-pia-exit/internal/provider"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// Defaults for IVPN's API.
const (
	DefaultAPIURL = "https://api.ivpn.net"
	// WireGuardPort is one of the UDP ports every server accepts.
	WireGuardPort = 58237
	stateFile     = "ivpn-session.json"
	hostSuffix    = ".wg.ivpn.net"
)

// IVPN API status codes, from the "status" field of every reply.
const (
	statusOK              = 200
	statusUnauthorized    = 401
	statusSessionNotFound = 601
	statusSessionLimit    = 602
	statusNotActive       = 702
	statusCaptcha         = 70001
	statusCaptchaInvalid  = 70002
	status2FA             = 70011
	status2FAInvalid      = 70012
)

// Options configures the provider.
type Options struct {
	// Account is the account ID, such as i-XXXX-XXXX-XXXX. Needed unless
	// PrivateKey is set.
	Account string
	// PrivateKey and Address come from IVPN's config generator.
	PrivateKey string
	Address    string
	// Locations are country codes ("ch"), gateway ids ("us-ny") or server
	// hostnames ("ch1").
	Locations []string
	// StateDir holds the session token and key.
	StateDir string
	APIURL   string
}

// Host is one WireGuard server.
type Host struct {
	Hostname  string `json:"hostname"`
	Host      string `json:"host"`
	PublicKey string `json:"public_key"`
}

// Gateway is one location in the server list.
type Gateway struct {
	Gateway     string `json:"gateway"`
	CountryCode string `json:"country_code"`
	Country     string `json:"country"`
	City        string `json:"city"`
	Hosts       []Host `json:"hosts"`
}

// ID is the gateway without its domain, e.g. "us-ny".
func (g Gateway) ID() string { return strings.TrimSuffix(g.Gateway, hostSuffix) }

// ServerList is the part of servers.json the provider uses.
type ServerList struct {
	WireGuard []Gateway `json:"wireguard"`
}

type session struct {
	Token      string `json:"token"`
	PrivateKey string `json:"private_key"`
	Address    string `json:"ip_address"`
}

// Provider implements provider.Provider for IVPN.
type Provider struct {
	opts Options
	http *http.Client

	mu       sync.Mutex
	key      wgtypes.Key
	address  netip.Addr
	verified bool
}

// New returns an IVPN provider.
func New(opts Options) (*Provider, error) {
	if opts.APIURL == "" {
		opts.APIURL = DefaultAPIURL
	}
	opts.Account = strings.TrimSpace(opts.Account)
	p := &Provider{opts: opts, http: &http.Client{Timeout: 30 * time.Second}}
	if opts.PrivateKey != "" {
		k, err := wgtypes.ParseKey(opts.PrivateKey)
		if err != nil {
			return nil, errors.New("IVPN_PRIVATE_KEY is not a valid WireGuard key")
		}
		a, err := parseAddress(opts.Address)
		if err != nil {
			return nil, fmt.Errorf("IVPN_ADDRESS: %w", err)
		}
		p.key, p.address, p.verified = k, a, true
	}
	return p, nil
}

func parseAddress(s string) (netip.Addr, error) {
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if pfx, err := netip.ParsePrefix(part); err == nil {
			part = pfx.Addr().String()
		}
		if a, err := netip.ParseAddr(part); err == nil && a.Is4() {
			return a, nil
		}
	}
	return netip.Addr{}, fmt.Errorf("%q has no IPv4 address", s)
}

// Reset implements provider.Resetter. With an account, the next connect
// checks again that the session still exists. A generated key never changes.
func (p *Provider) Reset() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.opts.PrivateKey == "" {
		p.verified = false
	}
}

// Name implements provider.Provider.
func (p *Provider) Name() string { return "ivpn" }

// ServerList downloads the public server list.
func (p *Provider) ServerList(ctx context.Context) (*ServerList, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(p.opts.APIURL, "/")+"/v5/servers.json", nil)
	if err != nil {
		return nil, err
	}
	res, err := p.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("server list: %w", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("server list: HTTP %d", res.StatusCode)
	}
	var l ServerList
	if err := json.NewDecoder(io.LimitReader(res.Body, 16<<20)).Decode(&l); err != nil {
		return nil, fmt.Errorf("server list: %w", err)
	}
	if len(l.WireGuard) == 0 {
		return nil, errors.New("server list: no WireGuard servers")
	}
	return &l, nil
}

// Location implements provider.Provider.
func (p *Provider) Location(ctx context.Context) (*provider.Location, error) {
	l, err := p.ServerList(ctx)
	if err != nil {
		return nil, err
	}
	return Select(l, p.opts.Locations)
}

// Select returns the servers that match any of the locations.
func Select(l *ServerList, locations []string) (*provider.Location, error) {
	loc := &provider.Location{ID: strings.Join(locations, ",")}
	var names []string
	for _, want := range locations {
		want = strings.ToLower(strings.TrimSuffix(want, hostSuffix))
		var name string
		for _, g := range l.WireGuard {
			whole := want == strings.ToLower(g.CountryCode) || want == g.ID()
			for _, h := range g.Hosts {
				short := strings.TrimSuffix(h.Hostname, hostSuffix)
				if !whole && want != short {
					continue
				}
				if name == "" {
					switch {
					case want == strings.ToLower(g.CountryCode):
						name = g.Country
					case whole:
						name = g.City + ", " + g.Country
					default:
						name = short
					}
				}
				if h.Host == "" || h.PublicKey == "" {
					continue
				}
				loc.Servers = append(loc.Servers, provider.Server{ID: short, IP: h.Host, Data: h})
			}
		}
		if name == "" {
			return nil, fmt.Errorf("unknown IVPN location %q; run `pia-wg locations` with VPN_PROVIDER=ivpn to list them", want)
		}
		names = append(names, name)
	}
	loc.Name = strings.Join(names, ", ")
	if len(loc.Servers) == 0 {
		return nil, fmt.Errorf("no IVPN servers in %s", loc.ID)
	}
	return loc, nil
}

// Rank implements provider.Provider.
func (p *Provider) Rank(_ context.Context, servers []provider.Server) []provider.Server {
	return provider.Shuffle(servers)
}

// Connect implements provider.Provider.
func (p *Provider) Connect(ctx context.Context, server provider.Server) (*provider.Peer, error) {
	h := server.Data.(Host)
	pub, err := wgtypes.ParseKey(h.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("server %s public key: %w", h.Hostname, err)
	}
	ip := net.ParseIP(h.Host).To4()
	if ip == nil {
		return nil, fmt.Errorf("server %s has no IPv4 address", h.Hostname)
	}
	key, addr, err := p.credentials(ctx)
	if err != nil {
		if errors.Is(err, provider.ErrAuth) {
			return nil, err
		}
		return nil, provider.Retry(err)
	}
	return &provider.Peer{
		PrivateKey: key,
		PublicKey:  pub,
		Endpoint:   &net.UDPAddr{IP: ip, Port: WireGuardPort},
		Address:    net.IP(addr.AsSlice()),
	}, nil
}

func (p *Provider) credentials(ctx context.Context) (wgtypes.Key, netip.Addr, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.verified {
		return p.key, p.address, nil
	}
	if p.opts.Account == "" {
		return wgtypes.Key{}, netip.Addr{}, errors.New("set IVPN_ACCOUNT, or IVPN_PRIVATE_KEY and IVPN_ADDRESS")
	}
	var saved session
	ok, err := provider.LoadState(p.opts.StateDir, stateFile, &saved)
	if err != nil {
		return wgtypes.Key{}, netip.Addr{}, err
	}
	if ok && saved.Token != "" {
		alive, err := p.sessionAlive(ctx, saved.Token)
		if err != nil {
			return wgtypes.Key{}, netip.Addr{}, err
		}
		if !alive {
			ok = false // logged out from the IVPN website; open a new one
		}
	}
	if !ok || saved.Token == "" {
		s, err := p.newSession(ctx)
		if err != nil {
			return wgtypes.Key{}, netip.Addr{}, err
		}
		saved = *s
	}
	k, err := wgtypes.ParseKey(saved.PrivateKey)
	if err != nil {
		return wgtypes.Key{}, netip.Addr{}, fmt.Errorf("saved session key: %w", err)
	}
	a, err := parseAddress(saved.Address)
	if err != nil {
		return wgtypes.Key{}, netip.Addr{}, fmt.Errorf("saved session address: %w", err)
	}
	p.key, p.address, p.verified = k, a, true
	return k, a, nil
}

func (p *Provider) newSession(ctx context.Context) (*session, error) {
	priv, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return nil, err
	}
	// Prove the state directory is writable before using up a session.
	if err := provider.SaveState(p.opts.StateDir, stateFile, &session{PrivateKey: priv.String()}); err != nil {
		return nil, fmt.Errorf("refusing to open an IVPN session that cannot be saved (mount a volume at %s): %w", p.opts.StateDir, err)
	}
	var res struct {
		reply
		Token         string `json:"token"`
		ServiceStatus struct {
			DeviceManagementURL string `json:"device_management_url"`
		} `json:"service_status"`
		Data struct {
			Limit               int    `json:"limit"`
			DeviceManagementURL string `json:"device_management_url"`
		} `json:"data"`
		WireGuard struct {
			Status    int    `json:"status"`
			Message   string `json:"message"`
			IPAddress string `json:"ip_address"`
		} `json:"wireguard"`
	}
	body := map[string]any{"username": p.opts.Account, "force": false, "wg_public_key": priv.PublicKey().String()}
	if err := p.post(ctx, "/v4/session/new", body, &res); err != nil {
		return nil, fmt.Errorf("open session: %w", err)
	}
	switch res.Status {
	case statusOK:
	case statusUnauthorized:
		return nil, provider.AuthError("IVPN rejected the account ID")
	case statusNotActive:
		return nil, provider.AuthError("the IVPN account is not active")
	case statusSessionLimit:
		where := res.Data.DeviceManagementURL
		if where == "" {
			where = "the IVPN client area"
		}
		return nil, provider.AuthError(fmt.Sprintf("the IVPN account has no free session slot (limit %d); log out a device in %s", res.Data.Limit, where))
	case statusCaptcha, statusCaptchaInvalid, status2FA, status2FAInvalid:
		return nil, provider.AuthError("IVPN asks for a captcha or a two-factor code, which an unattended exit cannot give; use IVPN_PRIVATE_KEY and IVPN_ADDRESS from the WireGuard config generator instead")
	default:
		return nil, fmt.Errorf("open session: IVPN status %d: %s", res.Status, res.Message)
	}
	if res.Token == "" {
		return nil, errors.New("open session: no token in reply")
	}
	if res.WireGuard.Status != statusOK || res.WireGuard.IPAddress == "" {
		return nil, fmt.Errorf("open session: key not accepted: status %d: %s", res.WireGuard.Status, res.WireGuard.Message)
	}
	s := &session{Token: res.Token, PrivateKey: priv.String(), Address: res.WireGuard.IPAddress}
	if err := provider.SaveState(p.opts.StateDir, stateFile, s); err != nil {
		return nil, fmt.Errorf("save session: %w", err)
	}
	return s, nil
}

func (p *Provider) sessionAlive(ctx context.Context, token string) (bool, error) {
	var res reply
	if err := p.post(ctx, "/v4/session/status", map[string]string{"session_token": token}, &res); err != nil {
		return false, fmt.Errorf("session status: %w", err)
	}
	switch res.Status {
	case statusOK:
		return true, nil
	case statusSessionNotFound, statusUnauthorized:
		return false, nil
	case statusNotActive:
		return false, provider.AuthError("the IVPN account is not active")
	}
	return false, fmt.Errorf("session status: IVPN status %d: %s", res.Status, res.Message)
}

type reply struct {
	Status  int    `json:"status"`
	Message string `json:"message"`
}

// post sends a JSON request. IVPN reports errors in the reply's status
// field, sometimes with a non-200 HTTP status, so the body is decoded
// either way. Errors never include the request body.
func (p *Provider) post(ctx context.Context, path string, in, out any) error {
	b, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(p.opts.APIURL, "/")+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := p.http.Do(req)
	if err != nil {
		var ue interface{ Unwrap() error }
		if errors.As(err, &ue) {
			err = ue.Unwrap()
		}
		return err
	}
	defer res.Body.Close()
	if err := json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(out); err != nil {
		return fmt.Errorf("HTTP %d: %w", res.StatusCode, err)
	}
	return nil
}

// Locations implements provider.Lister.
func (p *Provider) Locations(ctx context.Context) ([]provider.LocationInfo, error) {
	l, err := p.ServerList(ctx)
	if err != nil {
		return nil, err
	}
	var out []provider.LocationInfo
	for _, g := range l.WireGuard {
		out = append(out, provider.LocationInfo{ID: g.ID(), Name: g.City, Country: g.Country, Servers: len(g.Hosts)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}
