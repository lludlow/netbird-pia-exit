package supervisor

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/lludlow/netbird-pia-exit/internal/provider/pia"
)

type transportFailureAPI struct {
	fakeAPI
	client *pia.Client
}

func (f *transportFailureAPI) Token(context.Context, string, string) (string, error) {
	return "private-token+/=", nil
}

func (f *transportFailureAPI) AddKey(ctx context.Context, server pia.Server, token, publicKey string) (*pia.AddKeyResponse, error) {
	return f.client.AddKey(ctx, server, token, publicKey)
}

func TestTransportFailureDoesNotExposeTokenInLogsOrReadiness(t *testing.T) {
	h, ctx := newHarness(t, 1)
	c, _ := pia.NewClient("", "")
	c.Dial = func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("connection refused")
	}
	h.sup.prov = piaProvider(&transportFailureAPI{client: c})
	var logs bytes.Buffer
	h.sup.log = slog.New(slog.NewJSONHandler(&logs, nil))
	if err := h.sup.Run(ctx); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	h.sup.state.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("readiness = %d, want 503", rec.Code)
	}
	for _, output := range []string{logs.String(), rec.Body.String()} {
		if strings.Contains(output, "private-token") || strings.Contains(output, "pt=") {
			t.Fatalf("request credentials exposed: %s", output)
		}
		if !strings.Contains(output, "connection refused") {
			t.Fatalf("failure cause missing: %s", output)
		}
	}
}
