package pia

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestServerList(t *testing.T) {
	fixture, err := os.ReadFile("testdata/serverlist.json")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The real list is one JSON line followed by a signature.
		_, _ = w.Write(append(stripNewlines(fixture), []byte("\n\nc2lnbmF0dXJl\n")...))
	}))
	defer srv.Close()

	c, _ := NewClient(srv.URL, "")
	l, err := c.ServerList(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	r, err := l.Region("uk_2")
	if err != nil {
		t.Fatal(err)
	}
	if r.Name != "UK Streaming Optimized" || len(r.Servers.WG) == 0 {
		t.Errorf("unexpected region: %+v", r)
	}
	if _, err := l.Region("nope"); err == nil || !strings.Contains(err.Error(), "unknown region") {
		t.Errorf("err = %v", err)
	}
}

func stripNewlines(b []byte) []byte {
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		panic(err)
	}
	out, _ := json.Marshal(v)
	return out
}

func TestToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseMultipartForm(1 << 16); err != nil {
			t.Errorf("parse form: %v", err)
		}
		if r.FormValue("username") == "good" && r.FormValue("password") == "pw" {
			_, _ = w.Write([]byte(`{"token":"abc123"}`))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()

	c, _ := NewClient("", srv.URL)
	tok, err := c.Token(context.Background(), "good", "pw")
	if err != nil || tok != "abc123" {
		t.Fatalf("token = %q, %v", tok, err)
	}
	if _, err := c.Token(context.Background(), "bad", "pw"); !errors.Is(err, ErrAuth) {
		t.Fatalf("err = %v, want ErrAuth", err)
	}
}

// testPKI builds a CA and a leaf certificate whose only name is a CN, the
// way PIA's server certificates are issued.
func testPKI(t *testing.T, cn string) (*x509.CertPool, tls.Certificate) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test PIA CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	ca, _ := x509.ParseCertificate(caDER)

	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, _ := x509.CreateCertificate(rand.Reader, leafTmpl, ca, &leafKey.PublicKey, caKey)

	pool := x509.NewCertPool()
	pool.AddCert(ca)
	return pool, tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}
}

func addKeyServer(t *testing.T, cert tls.Certificate) *httptest.Server {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/addKey" {
			http.NotFound(w, r)
			return
		}
		q := r.URL.Query()
		if q.Get("pt") != "tok" {
			_, _ = w.Write([]byte(`{"status":"ERROR","message":"Login failed!"}`))
			return
		}
		_, _ = w.Write([]byte(`{"status":"OK","server_key":"c2VydmVya2V5c2VydmVya2V5c2VydmVya2V5c2U=","server_port":1337,"server_ip":"203.0.113.10","server_vip":"10.0.0.1","peer_ip":"10.20.30.40","peer_pubkey":"` + q.Get("pubkey") + `","dns_servers":["10.0.0.243"]}`))
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	return srv
}

func clientFor(srv *httptest.Server, roots *x509.CertPool) *Client {
	c, _ := NewClient("", "")
	c.Roots = roots
	target := srv.Listener.Addr().String()
	c.Dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, target)
	}
	return c
}

func TestAddKey(t *testing.T) {
	roots, cert := testPKI(t, "Server-1234-0a")
	srv := addKeyServer(t, cert)
	defer srv.Close()
	c := clientFor(srv, roots)

	res, err := c.AddKey(context.Background(), Server{IP: "203.0.113.10", CN: "Server-1234-0a"}, "tok", "pubkey=")
	if err != nil {
		t.Fatal(err)
	}
	if res.PeerIP != "10.20.30.40" || res.ServerPort != 1337 || res.PeerPubkey != "pubkey=" {
		t.Errorf("unexpected response: %+v", res)
	}

	if _, err := c.AddKey(context.Background(), Server{IP: "203.0.113.10", CN: "Server-1234-0a"}, "wrong", "k"); err == nil || !strings.Contains(err.Error(), "Login failed") {
		t.Errorf("err = %v", err)
	}
}

func TestAddKeyTransportErrorsDoNotExposeToken(t *testing.T) {
	const token = "private-token+/="
	for _, cause := range []error{errors.New("connection refused"), context.DeadlineExceeded, context.Canceled} {
		t.Run(cause.Error(), func(t *testing.T) {
			c, _ := NewClient("", "")
			c.Dial = func(context.Context, string, string) (net.Conn, error) {
				return nil, cause
			}
			_, err := c.AddKey(context.Background(), Server{IP: "203.0.113.10", CN: "Server-1234-0a"}, token, "public-key")
			if !errors.Is(err, cause) {
				t.Fatalf("err = %v, want underlying cause %v", err, cause)
			}
			if strings.Contains(err.Error(), token) || strings.Contains(err.Error(), "pt=") {
				t.Fatalf("request credentials exposed in error: %v", err)
			}
		})
	}
}

func TestAddKeyInvalidRequestDoesNotExposeToken(t *testing.T) {
	c, _ := NewClient("", "")
	_, err := c.AddKey(context.Background(), Server{IP: "203.0.113.10", CN: "bad\nhost"}, "private-token", "public-key")
	if err == nil {
		t.Fatal("expected an invalid request error")
	}
	if strings.Contains(err.Error(), "private-token") || strings.Contains(err.Error(), "pt=") {
		t.Fatalf("request credentials exposed in error: %v", err)
	}
}

func TestAddKeyRejectsWrongCN(t *testing.T) {
	roots, cert := testPKI(t, "Server-9999-0a")
	srv := addKeyServer(t, cert)
	defer srv.Close()
	c := clientFor(srv, roots)

	_, err := c.AddKey(context.Background(), Server{IP: "203.0.113.10", CN: "Server-1234-0a"}, "tok", "k")
	if err == nil || !strings.Contains(err.Error(), "expected") {
		t.Fatalf("err = %v, want CN mismatch", err)
	}
}

func TestAddKeyRejectsUnknownCA(t *testing.T) {
	_, cert := testPKI(t, "Server-1234-0a")
	otherRoots, _ := testPKI(t, "irrelevant")
	srv := addKeyServer(t, cert)
	defer srv.Close()
	c := clientFor(srv, otherRoots)

	_, err := c.AddKey(context.Background(), Server{IP: "203.0.113.10", CN: "Server-1234-0a"}, "tok", "k")
	if err == nil || !strings.Contains(err.Error(), "PIA CA") {
		t.Fatalf("err = %v, want chain failure", err)
	}
}

func TestEmbeddedCA(t *testing.T) {
	c, err := NewClient("", "")
	if err != nil {
		t.Fatal(err)
	}
	if c.Roots == nil {
		t.Fatal("no roots")
	}
}

func TestRankPutsUnreachableLast(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	c, _ := NewClient("", "")
	c.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if strings.HasPrefix(addr, "192.0.2.") {
			return nil, errors.New("unreachable")
		}
		return (&net.Dialer{}).DialContext(ctx, network, ln.Addr().String())
	}
	got := c.Rank(context.Background(), []Server{
		{IP: "192.0.2.1", CN: "down-1"},
		{IP: "198.51.100.1", CN: "up"},
		{IP: "192.0.2.2", CN: "down-2"},
	}, time.Second)
	if got[0].CN != "up" || got[1].CN != "down-1" || got[2].CN != "down-2" {
		t.Errorf("order = %v", got)
	}
}
