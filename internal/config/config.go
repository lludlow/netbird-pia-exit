// Package config loads settings from environment variables.
//
// VPN_PROVIDER picks the provider; its settings use that provider's prefix
// (PIA_*, MULLVAD_*, ...). Every secret can be given directly (PIA_PASSWORD)
// or as a path to a file that holds it (PIA_PASSWORD_FILE), so it works with
// Docker secrets and Kubernetes Secret volumes alike.
package config

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// Providers lists the VPN_PROVIDER values.
var Providers = []string{"pia", "mullvad", "ivpn", "wireguard", "proton", "airvpn"}

// Config is the runtime configuration.
type Config struct {
	// Provider is the VPN_PROVIDER value.
	Provider string

	PIA       PIA
	Mullvad   Mullvad
	IVPN      IVPN
	WireGuard WireGuard

	// StateDir holds keys that must survive restarts (Mullvad devices).
	StateDir string

	Interface         string
	ForwardInterfaces []string
	RouteTable        int
	RulePriority      int
	MTU               int

	HealthAddr       string
	CheckInterval    time.Duration
	HandshakeTimeout time.Duration

	// AllowLAN lets peers that use this exit reach the networks the host can
	// reach directly. Off by default: an exit node should only reach the
	// internet, through the VPN.
	AllowLAN bool

	LogLevel string
}

// PIA holds the Private Internet Access settings.
type PIA struct {
	Username      string
	Password      string
	Region        string
	ServerListURL string
	TokenURL      string
	TokenLifetime time.Duration
}

// Mullvad holds the Mullvad settings. Either Account, or PrivateKey and
// Address, are set.
type Mullvad struct {
	Account    string
	PrivateKey string
	Address    string
	Locations  []string
	OwnedOnly  bool
}

// IVPN holds the IVPN settings. Either Account, or PrivateKey and Address,
// are set.
type IVPN struct {
	Account    string
	PrivateKey string
	Address    string
	Locations  []string
}

// WireGuard holds the settings for providers configured with standard
// WireGuard config files (wireguard, proton, airvpn).
type WireGuard struct {
	// Configs is a .conf file, or a directory whose .conf files are each
	// one server to fail over between.
	Configs string
}

// Defaults that callers rarely need to change.
const (
	DefaultServerListURL = "https://serverlist.piaservers.net/vpninfo/servers/v6"
	DefaultTokenURL      = "https://www.privateinternetaccess.com/api/client/v2/token"
)

// Load reads the configuration from the environment.
func Load() (*Config, error) {
	return load(os.Getenv, os.ReadFile)
}

func load(getenv func(string) string, readFile func(string) ([]byte, error)) (*Config, error) {
	var errs []error

	secret := func(name string, required bool) string {
		v := getenv(name)
		if path := getenv(name + "_FILE"); path != "" {
			if v != "" {
				errs = append(errs, fmt.Errorf("set %s or %s_FILE, not both", name, name))
				return ""
			}
			b, err := readFile(path)
			if err != nil {
				errs = append(errs, fmt.Errorf("%s_FILE: %w", name, err))
				return ""
			}
			v = strings.TrimSpace(string(b))
		}
		if v == "" && required {
			errs = append(errs, fmt.Errorf("%s (or %s_FILE) is required", name, name))
		}
		return v
	}
	str := func(name, def string) string {
		if v := strings.TrimSpace(getenv(name)); v != "" {
			return v
		}
		return def
	}
	num := func(name string, def, min, max int) int {
		v := getenv(name)
		if v == "" {
			return def
		}
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil || n < min || n > max {
			errs = append(errs, fmt.Errorf("%s must be an integer between %d and %d", name, min, max))
			return def
		}
		return n
	}
	dur := func(name string, def time.Duration) time.Duration {
		v := getenv(name)
		if v == "" {
			return def
		}
		d, err := time.ParseDuration(strings.TrimSpace(v))
		if err != nil || d <= 0 {
			errs = append(errs, fmt.Errorf("%s must be a positive duration such as 30s or 5m", name))
			return def
		}
		return d
	}
	boolean := func(name string, def bool) bool {
		v := getenv(name)
		if v == "" {
			return def
		}
		b, err := strconv.ParseBool(strings.TrimSpace(v))
		if err != nil {
			errs = append(errs, fmt.Errorf("%s must be true or false", name))
			return def
		}
		return b
	}

	c := &Config{
		Provider:         strings.ToLower(str("VPN_PROVIDER", "pia")),
		RouteTable:       num("ROUTE_TABLE", 20553, 1, 0x7FFFFFFF),
		RulePriority:     num("RULE_PRIORITY", 2000, 1, 32765),
		MTU:              num("WG_MTU", 1420, 1280, 1500),
		HealthAddr:       str("HEALTH_ADDR", ":9586"),
		CheckInterval:    dur("CHECK_INTERVAL", 15*time.Second),
		HandshakeTimeout: dur("HANDSHAKE_TIMEOUT", 3*time.Minute),
		AllowLAN:         boolean("ALLOW_LAN", false),
		LogLevel:         strings.ToLower(str("LOG_LEVEL", "info")),
		StateDir:         str("STATE_DIR", "/var/lib/pia-wg"),
	}
	list := func(name string) []string {
		var out []string
		for _, f := range strings.Split(getenv(name), ",") {
			if f = strings.TrimSpace(f); f != "" {
				out = append(out, f)
			}
		}
		return out
	}

	// Only the selected provider's settings are read, so a missing PIA
	// password is not an error when running Mullvad.
	defaultIface := "vpn0"
	switch c.Provider {
	case "pia":
		defaultIface = "pia0" // kept for existing deployments
		c.PIA = PIA{
			Username:      secret("PIA_USERNAME", true),
			Password:      secret("PIA_PASSWORD", true),
			Region:        str("PIA_REGION", ""),
			ServerListURL: str("PIA_SERVERLIST_URL", DefaultServerListURL),
			TokenURL:      str("PIA_TOKEN_URL", DefaultTokenURL),
			TokenLifetime: dur("TOKEN_LIFETIME", 20*time.Hour),
		}
		if c.PIA.Region == "" {
			errs = append(errs, errors.New("PIA_REGION is required (a region id such as us_michigan-pf; run `pia-wg regions` to list them)"))
		}
	case "mullvad":
		c.Mullvad = Mullvad{
			Account:    secret("MULLVAD_ACCOUNT", false),
			PrivateKey: secret("MULLVAD_PRIVATE_KEY", false),
			Address:    str("MULLVAD_ADDRESS", ""),
			Locations:  list("MULLVAD_LOCATION"),
			OwnedOnly:  boolean("MULLVAD_OWNED_ONLY", false),
		}
		m := c.Mullvad
		switch {
		case m.Account != "" && m.PrivateKey != "":
			errs = append(errs, errors.New("set MULLVAD_ACCOUNT or MULLVAD_PRIVATE_KEY, not both"))
		case m.Account == "" && m.PrivateKey == "":
			errs = append(errs, errors.New("MULLVAD_ACCOUNT (or MULLVAD_PRIVATE_KEY and MULLVAD_ADDRESS) is required"))
		case m.PrivateKey != "" && m.Address == "":
			errs = append(errs, errors.New("MULLVAD_ADDRESS is required with MULLVAD_PRIVATE_KEY"))
		}
		if len(m.Locations) == 0 {
			errs = append(errs, errors.New("MULLVAD_LOCATION is required (a country such as se, a city such as se-got, or a relay such as se-got-wg-001; run `pia-wg locations` to list them)"))
		}
	case "ivpn":
		c.IVPN = IVPN{
			Account:    secret("IVPN_ACCOUNT", false),
			PrivateKey: secret("IVPN_PRIVATE_KEY", false),
			Address:    str("IVPN_ADDRESS", ""),
			Locations:  list("IVPN_LOCATION"),
		}
		v := c.IVPN
		switch {
		case v.Account != "" && v.PrivateKey != "":
			errs = append(errs, errors.New("set IVPN_ACCOUNT or IVPN_PRIVATE_KEY, not both"))
		case v.Account == "" && v.PrivateKey == "":
			errs = append(errs, errors.New("IVPN_ACCOUNT (or IVPN_PRIVATE_KEY and IVPN_ADDRESS) is required"))
		case v.PrivateKey != "" && v.Address == "":
			errs = append(errs, errors.New("IVPN_ADDRESS is required with IVPN_PRIVATE_KEY"))
		}
		if len(v.Locations) == 0 {
			errs = append(errs, errors.New("IVPN_LOCATION is required (a country such as ch, a gateway such as us-ny, or a server such as ch1; run `pia-wg locations` to list them)"))
		}
	case "wireguard", "proton", "airvpn":
		c.WireGuard.Configs = str("WG_CONFIG", "/config/wireguard")
	default:
		errs = append(errs, fmt.Errorf("VPN_PROVIDER %q is not supported (want one of %s)", c.Provider, strings.Join(Providers, ", ")))
	}
	c.Interface = str("WG_INTERFACE", defaultIface)

	c.ForwardInterfaces = list("FORWARD_INTERFACES")
	if getenv("FORWARD_INTERFACES") == "" {
		c.ForwardInterfaces = []string{"wt0"}
	}

	if len(c.ForwardInterfaces) == 0 {
		errs = append(errs, errors.New("FORWARD_INTERFACES must name at least one interface"))
	}
	for _, f := range c.ForwardInterfaces {
		if f == c.Interface {
			errs = append(errs, fmt.Errorf("FORWARD_INTERFACES must not include the tunnel interface %q", c.Interface))
		}
	}
	if !validIfName(c.Interface) {
		errs = append(errs, fmt.Errorf("WG_INTERFACE %q is not a valid interface name", c.Interface))
	}
	for _, f := range c.ForwardInterfaces {
		if !validIfName(f) {
			errs = append(errs, fmt.Errorf("FORWARD_INTERFACES entry %q is not a valid interface name", f))
		}
	}
	if c.HandshakeTimeout < 2*c.CheckInterval {
		errs = append(errs, errors.New("HANDSHAKE_TIMEOUT must be at least twice CHECK_INTERVAL"))
	}
	switch c.LogLevel {
	case "debug", "info", "warn", "error":
	default:
		errs = append(errs, errors.New("LOG_LEVEL must be debug, info, warn or error"))
	}

	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return c, nil
}

// validIfName accepts Linux interface names: 1-15 characters, no slash,
// whitespace or quotes. The names are written into an nftables ruleset, so
// this also keeps that safe.
func validIfName(s string) bool {
	if len(s) == 0 || len(s) > 15 {
		return false
	}
	for _, r := range s {
		ok := r == '-' || r == '_' || r == '.' ||
			(r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
		if !ok {
			return false
		}
	}
	return true
}
