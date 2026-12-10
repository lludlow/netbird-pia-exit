package health

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestReadiness(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	s := NewState(3*time.Minute, time.Minute)
	s.now = func() time.Time { return now }

	if ok, _ := s.Ready(); ok {
		t.Fatal("ready before connecting")
	}
	s.SetProvider("pia")
	s.Connected("uk_2", "UK Streaming Optimized", "Server-1")
	if ok, why := s.Ready(); ok || !strings.Contains(why, "first handshake") {
		t.Fatalf("ready = %v, %q", ok, why)
	}
	s.Observe(now.Add(-time.Minute), 10, 20)
	if ok, _ := s.Ready(); !ok {
		t.Fatal("not ready with a fresh handshake")
	}
	now = now.Add(5 * time.Minute)
	if ok, why := s.Ready(); ok || !strings.Contains(why, "last handshake") {
		t.Fatalf("ready = %v, %q", ok, why)
	}
	s.Disconnected("rekey")
	if ok, why := s.Ready(); ok || !strings.Contains(why, "rekey") {
		t.Fatalf("ready = %v, %q", ok, why)
	}
}

func TestEndpoints(t *testing.T) {
	s := NewState(time.Minute, time.Minute)
	s.SetProvider("pia")
	s.Connected("uk_2", "UK Streaming Optimized", "Server-1")
	s.Observe(time.Now(), 1, 2)
	h := s.Handler()

	for path, want := range map[string]int{"/healthz": 200, "/readyz": 200, "/metrics": 200} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != want {
			t.Errorf("%s = %d", path, rec.Code)
		}
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	for _, want := range []string{"pia_wg_up 1", `provider="pia"`, `region="uk_2"`, "pia_wg_reconnects_total 0"} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Errorf("metrics missing %q:\n%s", want, rec.Body.String())
		}
	}
}

func TestLiveness(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	s := NewState(time.Minute, 30*time.Second)
	s.now = func() time.Time { return now }
	s.Tick()
	if !s.Live() {
		t.Fatal("not live after tick")
	}
	now = now.Add(time.Minute)
	if s.Live() {
		t.Fatal("live after the loop stalled")
	}
}
