//go:build !linux

// Package tunnel manages the kernel WireGuard interface. It only works on
// Linux; this file lets the rest of the project build and test elsewhere.
package tunnel

import (
	"errors"
	"net"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

var errUnsupported = errors.New("tunnel: only supported on Linux")

// Params describes one tunnel configuration.
type Params struct {
	Interface    string
	MTU          int
	PrivateKey   wgtypes.Key
	PeerKey      wgtypes.Key
	PresharedKey *wgtypes.Key // optional
	Endpoint     *net.UDPAddr
	Address      net.IP
	Table        int
	RulePriority int
	Forward      []string
}

// Status is the live state of the tunnel peer.
type Status struct {
	Up            bool
	LastHandshake time.Time
	RxBytes       int64
	TxBytes       int64
	Endpoint      string
}

// Manager owns the interface.
type Manager struct{}

// New always fails outside Linux.
func New() (*Manager, error) { return nil, errUnsupported }

// Close is a no-op.
func (m *Manager) Close() error { return nil }

// GenerateKey returns a new private key.
func GenerateKey() (wgtypes.Key, error) { return wgtypes.GeneratePrivateKey() }

// ParseKey parses a base64 WireGuard key.
func ParseKey(s string) (wgtypes.Key, error) { return wgtypes.ParseKey(s) }

// EnsureSysctls fails outside Linux.
func EnsureSysctls(string) error { return errUnsupported }

// Up fails outside Linux.
func (m *Manager) Up(Params) error { return errUnsupported }

// Status fails outside Linux.
func (m *Manager) Status(string) (Status, error) { return Status{}, errUnsupported }

// Down fails outside Linux.
func (m *Manager) Down(string) error { return errUnsupported }

// Delete fails outside Linux.
func Delete(string) error { return errUnsupported }
