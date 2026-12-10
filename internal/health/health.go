// Package health serves liveness, readiness and Prometheus metrics.
//
//	/healthz  200 while the supervisor loop is running (liveness)
//	/readyz   200 while the tunnel has a recent handshake (readiness)
//	/metrics  Prometheus text format
package health

import (
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

// State is shared between the supervisor and the HTTP handlers.
type State struct {
	mu            sync.RWMutex
	now           func() time.Time
	staleAfter    time.Duration
	loopDeadline  time.Duration
	lastLoop      time.Time
	connected     bool
	lastHandshake time.Time
	rxBytes       int64
	txBytes       int64
	reconnects    int64
	provider      string
	region        string
	regionName    string
	server        string
	lastError     string
}

// NewState returns a state that reports ready while the last handshake is
// newer than staleAfter, and live while the loop ticked within loopDeadline.
func NewState(staleAfter, loopDeadline time.Duration) *State {
	return &State{now: time.Now, staleAfter: staleAfter, loopDeadline: loopDeadline, lastLoop: time.Now()}
}

// SetProvider records the VPN provider name for the info metric.
func (s *State) SetProvider(name string) {
	s.mu.Lock()
	s.provider = name
	s.mu.Unlock()
}

// Tick records that the supervisor loop is alive.
func (s *State) Tick() {
	s.mu.Lock()
	s.lastLoop = s.now()
	s.mu.Unlock()
}

// Connected records a new tunnel.
func (s *State) Connected(region, regionName, server string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.connected = true
	s.region, s.regionName, s.server = region, regionName, server
	s.lastError = ""
}

// Disconnected records that the tunnel is down.
func (s *State) Disconnected(reason string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.connected {
		s.reconnects++
	}
	s.connected = false
	s.lastHandshake = time.Time{}
	s.lastError = reason
}

// Observe records the latest peer statistics.
func (s *State) Observe(lastHandshake time.Time, rx, tx int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastHandshake, s.rxBytes, s.txBytes = lastHandshake, rx, tx
}

// Ready reports whether the tunnel is usable.
func (s *State) Ready() (bool, string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	switch {
	case !s.connected:
		if s.lastError != "" {
			return false, "tunnel down: " + s.lastError
		}
		return false, "tunnel down"
	case s.lastHandshake.IsZero():
		return false, "waiting for first handshake"
	case s.now().Sub(s.lastHandshake) > s.staleAfter:
		return false, fmt.Sprintf("last handshake %s ago", s.now().Sub(s.lastHandshake).Round(time.Second))
	}
	return true, "ok"
}

// Live reports whether the supervisor loop is still running.
func (s *State) Live() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.now().Sub(s.lastLoop) <= s.loopDeadline
}

// Handler returns the HTTP handler.
func (s *State) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		if !s.Live() {
			http.Error(w, "supervisor loop stalled", http.StatusServiceUnavailable)
			return
		}
		_, _ = fmt.Fprintln(w, "ok")
	})
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		ok, why := s.Ready()
		if !ok {
			http.Error(w, why, http.StatusServiceUnavailable)
			return
		}
		_, _ = fmt.Fprintln(w, why)
	})
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		_, _ = w.Write([]byte(s.metrics()))
	})
	return mux
}

func (s *State) metrics() string {
	ready, _ := s.Ready()
	s.mu.RLock()
	defer s.mu.RUnlock()
	var b strings.Builder
	gauge := func(name, help string, v float64) {
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s gauge\n%s %g\n", name, help, name, name, v)
	}
	counter := func(name, help string, v float64) {
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s counter\n%s %g\n", name, help, name, name, v)
	}
	gauge("pia_wg_up", "1 when the tunnel has a recent handshake.", b2f(ready))
	if !s.lastHandshake.IsZero() {
		gauge("pia_wg_last_handshake_timestamp_seconds", "Unix time of the last WireGuard handshake.", float64(s.lastHandshake.Unix()))
	}
	counter("pia_wg_receive_bytes_total", "Bytes received through the tunnel since it was last configured.", float64(s.rxBytes))
	counter("pia_wg_transmit_bytes_total", "Bytes sent through the tunnel since it was last configured.", float64(s.txBytes))
	counter("pia_wg_reconnects_total", "Times the tunnel was rebuilt after going down.", float64(s.reconnects))
	fmt.Fprintf(&b, "# HELP pia_wg_info Current provider, location and server.\n# TYPE pia_wg_info gauge\npia_wg_info{provider=%q,region=%q,region_name=%q,server=%q} 1\n", s.provider, s.region, s.regionName, s.server)
	return b.String()
}

func b2f(b bool) float64 {
	if b {
		return 1
	}
	return 0
}
