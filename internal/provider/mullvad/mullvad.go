// Package mullvad is the Mullvad VPN provider.
//
// Unlike PIA, Mullvad registers one long-lived WireGuard key per device, and
// an account may have only a few devices. So the key is not changed on each
// connect. It comes from one of two places:
//
//   - a private key and tunnel address the user copied from Mullvad's
//     WireGuard config generator, or
//   - the account number. The first start registers a device and saves its
//     key in the state directory; later starts reuse it. Without a
//     persistent state directory every restart would use up another device,
//     so the provider refuses to register one it cannot save.
//
// The relay list is public and needs no credentials.
package mullvad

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
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/lludlow/netbird-pia-exit/internal/provider"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// Defaults for Mullvad's API.
const (
	DefaultAPIURL = "https://api.mullvad.net"
	// WireGuardPort is the standard port every relay listens on.
	WireGuardPort = 51820
	stateFile     = "mullvad-device.json"
)

// Options configures the provider.
type Options struct {
	// Account is the account number. Needed unless PrivateKey is set.
	Account string
	// PrivateKey and Address come from Mullvad's config generator.
	PrivateKey string
	Address    string
	// Locations are country codes ("se"), city codes ("se-got") or relay
	// hostnames ("se-got-wg-001").
	Locations []string
	// OwnedOnly keeps only relays on servers Mullvad owns, not rents.
	OwnedOnly bool
	// StateDir holds the registered device key.
	StateDir string
	APIURL   string
}

// Relay is one WireGuard relay from the relay list.
type Relay struct {
	Hostname   string `json:"hostname"`
	Location   string `json:"location"`
	Active     bool   `json:"active"`
	Owned      bool   `json:"owned"`
	Provider   string `json:"provider"`
	IPv4AddrIn string `json:"ipv4_addr_in"`
	PublicKey  string `json:"public_key"`
}

// City is one entry of the relay list's locations map.
type City struct {
	Country string `json:"country"`
	City    string `json:"city"`
}

// RelayList is the part of the public relay list the provider uses.
type RelayList struct {
	Locations map[string]City `json:"locations"`
	WireGuard struct {
		Relays []Relay `json:"relays"`
	} `json:"wireguard"`
}

// device is what is saved in the state directory.
type device struct {
	ID         string `json:"id"`
	PrivateKey string `json:"private_key"`
	Address    string `json:"ipv4_address"`
}

// Provider implements provider.Provider for Mullvad.
type Provider struct {
	opts Options
	http *http.Client

	mu       sync.Mutex
	key      wgtypes.Key
	address  netip.Addr
	verified bool
}

// New returns a Mullvad provider.
func New(opts Options) (*Provider, error) {
	if opts.APIURL == "" {
		opts.APIURL = DefaultAPIURL
	}
	// The website shows account numbers in groups of four.
	opts.Account = strings.ReplaceAll(opts.Account, " ", "")
	p := &Provider{opts: opts, http: &http.Client{Timeout: 30 * time.Second}}
	if opts.PrivateKey != "" {
		k, err := wgtypes.ParseKey(opts.PrivateKey)
		if err != nil {
			return nil, errors.New("MULLVAD_PRIVATE_KEY is not a valid WireGuard key")
		}
		a, err := parseAddress(opts.Address)
		if err != nil {
			return nil, fmt.Errorf("MULLVAD_ADDRESS: %w", err)
		}
		p.key, p.address, p.verified = k, a, true
	}
	return p, nil
}

// parseAddress accepts "10.64.1.2", "10.64.1.2/32" or a wg-quick style
// list with an IPv6 address as well, and returns the IPv4 address.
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

// Name implements provider.Provider.
func (p *Provider) Name() string { return "mullvad" }

// RelayList downloads the public relay list.
func (p *Provider) RelayList(ctx context.Context) (*RelayList, error) {
	var l RelayList
	if err := p.do(ctx, http.MethodGet, "/public/relays/wireguard/v2", "", nil, &l); err != nil {
		return nil, fmt.Errorf("relay list: %w", err)
	}
	if len(l.WireGuard.Relays) == 0 {
		return nil, errors.New("relay list: no WireGuard relays")
	}
	return &l, nil
}

// Location implements provider.Provider.
func (p *Provider) Location(ctx context.Context) (*provider.Location, error) {
	l, err := p.RelayList(ctx)
	if err != nil {
		return nil, err
	}
	return Select(l, p.opts.Locations, p.opts.OwnedOnly)
}

// Select returns the active relays that match any of the locations.
func Select(l *RelayList, locations []string, ownedOnly bool) (*provider.Location, error) {
	loc := &provider.Location{ID: strings.Join(locations, ",")}
	var names []string
	for _, want := range locations {
		want = strings.ToLower(want)
		matched := false
		for _, r := range l.WireGuard.Relays {
			country, _, _ := strings.Cut(r.Location, "-")
			if want != country && want != r.Location && want != r.Hostname {
				continue
			}
			matched = true
			if !r.Active || (ownedOnly && !r.Owned) || r.IPv4AddrIn == "" {
				continue
			}
			loc.Servers = append(loc.Servers, provider.Server{ID: r.Hostname, IP: r.IPv4AddrIn, Data: r})
		}
		if !matched {
			return nil, fmt.Errorf("unknown Mullvad location %q; run `pia-wg locations` with VPN_PROVIDER=mullvad to list them", want)
		}
		names = append(names, describe(l, want))
	}
	loc.Name = strings.Join(names, ", ")
	if len(loc.Servers) == 0 {
		what := "active"
		if ownedOnly {
			what = "active Mullvad-owned"
		}
		return nil, fmt.Errorf("no %s relays in %s", what, loc.ID)
	}
	return loc, nil
}

func describe(l *RelayList, id string) string {
	if c, ok := l.Locations[id]; ok {
		return c.City + ", " + c.Country
	}
	for code, c := range l.Locations {
		if country, _, _ := strings.Cut(code, "-"); country == id {
			return c.Country
		}
	}
	return id
}

// Rank implements provider.Provider. Relays in a location are equivalent,
// so they are shuffled to spread load.
func (p *Provider) Rank(_ context.Context, servers []provider.Server) []provider.Server {
	return provider.Shuffle(servers)
}

// Connect implements provider.Provider.
func (p *Provider) Connect(ctx context.Context, server provider.Server) (*provider.Peer, error) {
	r := server.Data.(Relay)
	pub, err := wgtypes.ParseKey(r.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("relay %s public key: %w", r.Hostname, err)
	}
	ip := net.ParseIP(r.IPv4AddrIn).To4()
	if ip == nil {
		return nil, fmt.Errorf("relay %s has no IPv4 address", r.Hostname)
	}
	key, addr, err := p.credentials(ctx)
	if err != nil {
		if errors.Is(err, provider.ErrAuth) {
			return nil, err
		}
		// An account API problem, not a relay problem.
		return nil, provider.Retry(err)
	}
	return &provider.Peer{
		PrivateKey: key,
		PublicKey:  pub,
		Endpoint:   &net.UDPAddr{IP: ip, Port: WireGuardPort},
		Address:    net.IP(addr.AsSlice()),
	}, nil
}

// credentials returns the device key, registering or re-registering the
// device when the account number is configured.
func (p *Provider) credentials(ctx context.Context) (wgtypes.Key, netip.Addr, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.verified {
		return p.key, p.address, nil
	}
	if p.opts.Account == "" {
		return wgtypes.Key{}, netip.Addr{}, errors.New("set MULLVAD_ACCOUNT, or MULLVAD_PRIVATE_KEY and MULLVAD_ADDRESS")
	}
	token, err := p.login(ctx)
	if err != nil {
		return wgtypes.Key{}, netip.Addr{}, err
	}
	saved, err := p.load()
	if err != nil {
		return wgtypes.Key{}, netip.Addr{}, err
	}
	if saved != nil {
		// The device may have been removed on the Mullvad website. A saved
		// key without an id means registration was interrupted; the device
		// may still exist, so adopt it rather than use up another one.
		if saved, err = p.findDevice(ctx, token, saved); err != nil {
			return wgtypes.Key{}, netip.Addr{}, err
		}
	}
	if saved == nil {
		if saved, err = p.register(ctx, token); err != nil {
			return wgtypes.Key{}, netip.Addr{}, err
		}
	}
	k, err := wgtypes.ParseKey(saved.PrivateKey)
	if err != nil {
		return wgtypes.Key{}, netip.Addr{}, fmt.Errorf("saved device key: %w", err)
	}
	a, err := parseAddress(saved.Address)
	if err != nil {
		return wgtypes.Key{}, netip.Addr{}, fmt.Errorf("saved device address: %w", err)
	}
	p.key, p.address, p.verified = k, a, true
	return k, a, nil
}

func (p *Provider) statePath() string { return filepath.Join(p.opts.StateDir, stateFile) }

func (p *Provider) load() (*device, error) {
	b, err := os.ReadFile(p.statePath())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read saved device: %w", err)
	}
	var d device
	if err := json.Unmarshal(b, &d); err != nil {
		return nil, fmt.Errorf("read saved device %s: %w", p.statePath(), err)
	}
	return &d, nil
}

// register creates a device. The state file is written (and so proven
// writable) before the device exists, then updated with its details.
func (p *Provider) register(ctx context.Context, token string) (*device, error) {
	priv, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return nil, err
	}
	pending := &device{PrivateKey: priv.String()}
	if err := p.save(pending); err != nil {
		return nil, fmt.Errorf("refusing to register a Mullvad device that cannot be saved (mount a volume at %s): %w", p.opts.StateDir, err)
	}
	var res struct {
		ID          string `json:"id"`
		Name        string `json:"name"`
		IPv4Address string `json:"ipv4_address"`
	}
	body := map[string]any{"pubkey": priv.PublicKey().String(), "hijack_dns": false}
	if err := p.do(ctx, http.MethodPost, "/accounts/v1/devices", token, body, &res); err != nil {
		var he *httpError
		if errors.As(err, &he) && he.code == "MAX_DEVICES_REACHED" {
			// Not a credentials problem, but retrying soon will not help either.
			return nil, provider.AuthError("the Mullvad account has no free device slot; remove a device at https://mullvad.net/account/devices")
		}
		return nil, fmt.Errorf("register device: %w", err)
	}
	d := &device{ID: res.ID, PrivateKey: priv.String(), Address: res.IPv4Address}
	if err := p.save(d); err != nil {
		return nil, fmt.Errorf("save device %s: %w", res.Name, err)
	}
	return d, nil
}

func (p *Provider) save(d *device) error {
	if p.opts.StateDir == "" {
		return errors.New("no state directory configured")
	}
	if err := os.MkdirAll(p.opts.StateDir, 0o700); err != nil {
		return err
	}
	b, err := json.Marshal(d)
	if err != nil {
		return err
	}
	tmp := p.statePath() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p.statePath())
}

// findDevice returns saved, updated from the account's device list, or nil
// if the account no longer has it.
func (p *Provider) findDevice(ctx context.Context, token string, saved *device) (*device, error) {
	priv, err := wgtypes.ParseKey(saved.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("saved device key: %w", err)
	}
	pub := priv.PublicKey().String()
	var devices []struct {
		ID          string `json:"id"`
		Pubkey      string `json:"pubkey"`
		IPv4Address string `json:"ipv4_address"`
	}
	if err := p.do(ctx, http.MethodGet, "/accounts/v1/devices", token, nil, &devices); err != nil {
		return nil, fmt.Errorf("list devices: %w", err)
	}
	for _, d := range devices {
		if (saved.ID != "" && d.ID == saved.ID) || d.Pubkey == pub {
			if d.Pubkey != pub {
				// Rotated elsewhere; this key no longer works.
				return nil, nil
			}
			found := &device{ID: d.ID, PrivateKey: saved.PrivateKey, Address: d.IPv4Address}
			if *found != *saved {
				if err := p.save(found); err != nil {
					return nil, fmt.Errorf("save device: %w", err)
				}
			}
			return found, nil
		}
	}
	return nil, nil
}

func (p *Provider) login(ctx context.Context) (string, error) {
	var res struct {
		AccessToken string `json:"access_token"`
	}
	err := p.do(ctx, http.MethodPost, "/auth/v1/token", "", map[string]string{"account_number": p.opts.Account}, &res)
	var he *httpError
	if errors.As(err, &he) && (he.code == "INVALID_ACCOUNT" || he.status == http.StatusUnauthorized || he.status == http.StatusForbidden) {
		return "", provider.AuthError("Mullvad rejected the account number")
	}
	if err != nil {
		return "", fmt.Errorf("login: %w", err)
	}
	if res.AccessToken == "" {
		return "", errors.New("login: no access token in reply")
	}
	return res.AccessToken, nil
}

type httpError struct {
	status int
	code   string
}

func (e *httpError) Error() string {
	if e.code != "" {
		return fmt.Sprintf("HTTP %d: %s", e.status, e.code)
	}
	return fmt.Sprintf("HTTP %d", e.status)
}

// do sends a JSON request. Errors never include the request body or token.
func (p *Provider) do(ctx context.Context, method, path, token string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(p.opts.APIURL, "/")+path, body)
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := p.http.Do(req)
	if err != nil {
		var ue interface{ Unwrap() error }
		if errors.As(err, &ue) {
			err = ue.Unwrap()
		}
		return err
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode > 299 {
		var e struct {
			Code string `json:"code"`
		}
		_ = json.NewDecoder(io.LimitReader(res.Body, 64<<10)).Decode(&e)
		return &httpError{status: res.StatusCode, code: e.Code}
	}
	if out == nil {
		return nil
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 16<<20)).Decode(out); err != nil {
		return fmt.Errorf("decode reply: %w", err)
	}
	return nil
}

// Locations implements provider.Lister.
func (p *Provider) Locations(ctx context.Context) ([]provider.LocationInfo, error) {
	l, err := p.RelayList(ctx)
	if err != nil {
		return nil, err
	}
	counts := map[string]int{}
	for _, r := range l.WireGuard.Relays {
		if r.Active && (!p.opts.OwnedOnly || r.Owned) {
			counts[r.Location]++
		}
	}
	var out []provider.LocationInfo
	for code, n := range counts {
		c := l.Locations[code]
		out = append(out, provider.LocationInfo{ID: code, Name: c.City, Country: c.Country, Servers: n})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}
