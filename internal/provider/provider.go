// Package provider defines what the supervisor needs from a VPN provider:
// a list of candidate servers for the configured location, and the
// WireGuard parameters for one of them.
//
// Everything else (the kill switch, routing, health checks, failover) is the
// same for every provider and lives outside this package.
package provider

import (
	"context"
	"errors"
	"math/rand/v2"
	"net"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// Server is one candidate WireGuard endpoint.
type Server struct {
	// ID uniquely identifies the server within the provider, such as a
	// hostname. The supervisor tracks failures by ID.
	ID string
	// IP is the server's public IPv4 address.
	IP string
	// Data carries provider-specific details back to Connect.
	Data any
}

// Location is the set of servers the configuration selects.
type Location struct {
	ID      string // what the user configured, e.g. "uk_2" or "se-got"
	Name    string // human-readable, e.g. "Gothenburg, Sweden"
	Servers []Server
}

// Peer is everything needed to bring the tunnel up to one server.
type Peer struct {
	PrivateKey   wgtypes.Key
	PublicKey    wgtypes.Key  // the server's key
	PresharedKey *wgtypes.Key // optional
	Endpoint     *net.UDPAddr
	Address      net.IP // tunnel IPv4 address, used as /32
}

// Provider is one VPN service.
type Provider interface {
	// Name is the provider id, e.g. "pia".
	Name() string
	// Location fetches the server list and returns the servers that match
	// the configured location. The supervisor caches the result.
	Location(ctx context.Context) (*Location, error)
	// Rank orders servers best first. It may probe them.
	Rank(ctx context.Context, servers []Server) []Server
	// Connect returns the tunnel parameters for one server, registering a
	// key with the provider if it needs to.
	Connect(ctx context.Context, server Server) (*Peer, error)
}

// LocationInfo describes one location a user can configure.
type LocationInfo struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Country string `json:"country"`
	Servers int    `json:"servers"`
}

// Lister is implemented by providers that can list their locations without
// credentials, for the `locations` command.
type Lister interface {
	Locations(ctx context.Context) ([]LocationInfo, error)
}

// Resetter is implemented by providers that cache account state, such as a
// registered device. The supervisor calls Reset after every server in the
// location has failed, so the provider checks that state again: the device
// may have been removed on the provider's website.
type Resetter interface {
	Reset()
}

// ErrAuth means the provider rejected the account credentials. Retrying
// quickly will not help and may get the account locked, so the supervisor
// backs off for a long time.
var ErrAuth = errors.New("the provider rejected the account credentials")

// AuthError returns an error with the given message that matches ErrAuth.
func AuthError(msg string) error { return authError(msg) }

type authError string

func (e authError) Error() string        { return string(e) }
func (e authError) Is(target error) bool { return target == ErrAuth }

// ErrRetry means an attempt failed for a reason that has nothing to do with
// the server, such as an expired session the provider has now dropped. The
// supervisor abandons the current round without blaming the server and
// tries again shortly. Wrap errors with Retry rather than returning it bare.
var ErrRetry = errors.New("retry")

// Retry marks err as ErrRetry while keeping its message.
func Retry(err error) error { return retryError{err} }

type retryError struct{ error }

func (e retryError) Unwrap() []error { return []error{e.error, ErrRetry} }

// Shuffle returns servers in random order, so that many exits configured
// the same way spread across a location instead of piling onto one server.
func Shuffle(servers []Server) []Server {
	out := append([]Server(nil), servers...)
	rand.Shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })
	return out
}
