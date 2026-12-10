// Package pia talks to Private Internet Access: the public server list, the
// login token API and the per-server WireGuard key registration API.
//
// It follows the flow of PIA's official manual-connections scripts
// (github.com/pia-foss/manual-connections).
package pia

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"time"

	"github.com/lludlow/netbird-pia-exit/internal/provider"
)

// caPEM is PIA's root CA for the WireGuard key API (ca.rsa.4096.crt from
// pia-foss/manual-connections). SHA-256 fingerprint:
// 1F:D2:56:58:45:6E:AB:30:41:FB:A7:7C:CD:39:8A:B8:12:4E:DC:C1:B8:B2:FC:1D:55:FD:F6:B1:BB:FC:9D:70
//
//go:embed ca.rsa.4096.crt
var caPEM []byte

// WireGuardPort is where every PIA WireGuard server serves its key API.
const WireGuardPort = 1337

// Server is one PIA server endpoint.
type Server struct {
	IP string `json:"ip"`
	CN string `json:"cn"`
}

// Region is a PIA region from the server list.
type Region struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Country     string `json:"country"`
	PortForward bool   `json:"port_forward"`
	Geo         bool   `json:"geo"`
	Offline     bool   `json:"offline"`
	Servers     struct {
		WG []Server `json:"wg"`
	} `json:"servers"`
}

// ServerList is the parsed v6 server list.
type ServerList struct {
	Regions []Region `json:"regions"`
}

// Region returns the region with the given id.
func (l *ServerList) Region(id string) (*Region, error) {
	for i := range l.Regions {
		if l.Regions[i].ID == id {
			r := &l.Regions[i]
			if r.Offline {
				return nil, fmt.Errorf("region %q (%s) is marked offline by PIA", id, r.Name)
			}
			if len(r.Servers.WG) == 0 {
				return nil, fmt.Errorf("region %q (%s) has no WireGuard servers", id, r.Name)
			}
			return r, nil
		}
	}
	return nil, fmt.Errorf("unknown region %q; run `pia-wg regions` to list valid ids", id)
}

// AddKeyResponse is the reply from a server's /addKey endpoint.
type AddKeyResponse struct {
	Status     string   `json:"status"`
	Message    string   `json:"message"`
	ServerKey  string   `json:"server_key"`
	ServerPort int      `json:"server_port"`
	ServerIP   string   `json:"server_ip"`
	ServerVIP  string   `json:"server_vip"`
	PeerIP     string   `json:"peer_ip"`
	PeerPubkey string   `json:"peer_pubkey"`
	DNSServers []string `json:"dns_servers"`
}

// Client is a PIA API client.
type Client struct {
	ServerListURL string
	TokenURL      string
	HTTP          *http.Client

	// Dial opens TCP connections to WireGuard servers. Tests replace it.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// Roots verifies WireGuard server certificates. Defaults to PIA's CA.
	Roots *x509.CertPool
}

// NewClient returns a client with PIA's CA pinned for the key API.
func NewClient(serverListURL, tokenURL string) (*Client, error) {
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("embedded PIA CA certificate is invalid")
	}
	d := &net.Dialer{Timeout: 10 * time.Second}
	return &Client{
		ServerListURL: serverListURL,
		TokenURL:      tokenURL,
		HTTP:          &http.Client{Timeout: 30 * time.Second},
		Dial:          d.DialContext,
		Roots:         roots,
	}, nil
}

// ServerList downloads the server list. The response is one line of JSON
// followed by a signature; only the JSON line is used.
func (c *Client) ServerList(ctx context.Context) (*ServerList, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.ServerListURL, nil)
	if err != nil {
		return nil, err
	}
	res, err := c.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("server list: %w", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("server list: HTTP %d", res.StatusCode)
	}
	r := bufio.NewReaderSize(io.LimitReader(res.Body, 16<<20), 1<<20)
	line, err := r.ReadBytes('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("server list: %w", err)
	}
	var l ServerList
	if err := json.Unmarshal(bytes.TrimSpace(line), &l); err != nil {
		return nil, fmt.Errorf("server list: %w", err)
	}
	if len(l.Regions) == 0 {
		return nil, errors.New("server list: no regions")
	}
	return &l, nil
}

// ErrAuth means PIA rejected the username or password. It matches
// provider.ErrAuth.
var ErrAuth = provider.AuthError("PIA rejected the username or password")

// Token logs in and returns an API token. Tokens are valid for 24 hours.
func (c *Client) Token(ctx context.Context, username, password string) (string, error) {
	var body bytes.Buffer
	w := multipart.NewWriter(&body)
	_ = w.WriteField("username", username)
	_ = w.WriteField("password", password)
	_ = w.Close()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.TokenURL, &body)
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", w.FormDataContentType())
	res, err := c.HTTP.Do(req)
	if err != nil {
		return "", fmt.Errorf("token: %w", err)
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusUnauthorized || res.StatusCode == http.StatusForbidden {
		return "", ErrAuth
	}
	if res.StatusCode != http.StatusOK {
		return "", fmt.Errorf("token: HTTP %d", res.StatusCode)
	}
	var out struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&out); err != nil {
		return "", fmt.Errorf("token: %w", err)
	}
	if out.Token == "" {
		return "", ErrAuth
	}
	return out.Token, nil
}

// AddKey registers a WireGuard public key with one server and returns the
// tunnel parameters. The connection goes to server.IP while the certificate
// must chain to PIA's CA and carry server.CN as its common name.
func (c *Client) AddKey(ctx context.Context, server Server, token, publicKey string) (*AddKeyResponse, error) {
	addr := net.JoinHostPort(server.IP, strconv.Itoa(WireGuardPort))
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return c.Dial(ctx, network, addr)
		},
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			// PIA certificates name the server only in the subject CN, which
			// Go no longer uses for hostname checks. Verification is done in
			// VerifyConnection instead: full chain to PIA's CA, then the CN.
			InsecureSkipVerify: true, //nolint:gosec // verified below
			VerifyConnection:   verifyCN(c.Roots, server.CN),
		},
		ForceAttemptHTTP2:     false,
		ResponseHeaderTimeout: 15 * time.Second,
	}
	defer tr.CloseIdleConnections()

	q := url.Values{"pt": {token}, "pubkey": {publicKey}}
	u := url.URL{Scheme: "https", Host: net.JoinHostPort(server.CN, strconv.Itoa(WireGuardPort)), Path: "/addKey", RawQuery: q.Encode()}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("addKey %s (%s): %w", server.CN, server.IP, withoutRequestURL(err))
	}
	res, err := (&http.Client{Transport: tr, Timeout: 20 * time.Second}).Do(req)
	if err != nil {
		return nil, fmt.Errorf("addKey %s (%s): %w", server.CN, server.IP, withoutRequestURL(err))
	}
	defer res.Body.Close()
	var out AddKeyResponse
	if err := json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&out); err != nil {
		return nil, fmt.Errorf("addKey %s: HTTP %d: %w", server.CN, res.StatusCode, err)
	}
	if out.Status != "OK" {
		msg := out.Message
		if msg == "" {
			msg = out.Status
		}
		return nil, fmt.Errorf("addKey %s: %s", server.CN, msg)
	}
	if out.ServerKey == "" || out.PeerIP == "" || out.ServerPort == 0 {
		return nil, fmt.Errorf("addKey %s: incomplete response", server.CN)
	}
	if out.ServerIP == "" {
		out.ServerIP = server.IP
	}
	return &out, nil
}

// withoutRequestURL preserves the failure cause without exposing the token
// in the request URL through logs or health responses.
func withoutRequestURL(err error) error {
	for {
		var requestErr *url.Error
		if !errors.As(err, &requestErr) {
			return err
		}
		err = requestErr.Err
	}
}

func verifyCN(roots *x509.CertPool, cn string) func(tls.ConnectionState) error {
	return func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) == 0 {
			return errors.New("server sent no certificate")
		}
		inter := x509.NewCertPool()
		for _, c := range cs.PeerCertificates[1:] {
			inter.AddCert(c)
		}
		leaf := cs.PeerCertificates[0]
		if _, err := leaf.Verify(x509.VerifyOptions{
			Roots:         roots,
			Intermediates: inter,
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		}); err != nil {
			return fmt.Errorf("certificate does not chain to the PIA CA: %w", err)
		}
		if leaf.Subject.CommonName != cn {
			return fmt.Errorf("certificate is for %q, expected %q", leaf.Subject.CommonName, cn)
		}
		return nil
	}
}

// Rank orders a region's WireGuard servers by TCP connect time to the key
// API, fastest first. Servers that do not answer within timeout go last, in
// their original order, so they can still be tried.
func (c *Client) Rank(ctx context.Context, servers []Server, timeout time.Duration) []Server {
	type result struct {
		s   Server
		rtt time.Duration
		ok  bool
		idx int
	}
	results := make([]result, len(servers))
	done := make(chan struct{})
	for i, s := range servers {
		go func(i int, s Server) {
			defer func() { done <- struct{}{} }()
			cctx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			start := time.Now()
			conn, err := c.Dial(cctx, "tcp", net.JoinHostPort(s.IP, strconv.Itoa(WireGuardPort)))
			if err != nil {
				results[i] = result{s: s, idx: i}
				return
			}
			rtt := time.Since(start)
			_ = conn.Close()
			results[i] = result{s: s, rtt: rtt, ok: true, idx: i}
		}(i, s)
	}
	for range servers {
		<-done
	}
	sort.SliceStable(results, func(a, b int) bool {
		ra, rb := results[a], results[b]
		if ra.ok != rb.ok {
			return ra.ok
		}
		if ra.ok {
			return ra.rtt < rb.rtt
		}
		return ra.idx < rb.idx
	})
	out := make([]Server, len(results))
	for i, r := range results {
		out[i] = r.s
	}
	return out
}
