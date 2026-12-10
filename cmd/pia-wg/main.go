// Command pia-wg keeps a Private Internet Access WireGuard tunnel up and
// routes traffic arriving from a NetBird interface through it, fail closed.
//
//	pia-wg              run the tunnel (default)
//	pia-wg locations    list the provider's locations (alias: regions)
//	pia-wg healthcheck  exit 0 when the tunnel is ready (for Docker HEALTHCHECK)
//	pia-wg version      print the version
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/lludlow/netbird-pia-exit/internal/config"
	"github.com/lludlow/netbird-pia-exit/internal/health"
	"github.com/lludlow/netbird-pia-exit/internal/provider"
	"github.com/lludlow/netbird-pia-exit/internal/provider/ivpn"
	"github.com/lludlow/netbird-pia-exit/internal/provider/mullvad"
	"github.com/lludlow/netbird-pia-exit/internal/provider/pia"
	"github.com/lludlow/netbird-pia-exit/internal/provider/wgconf"
	"github.com/lludlow/netbird-pia-exit/internal/supervisor"
	"github.com/lludlow/netbird-pia-exit/internal/tunnel"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	cmd := "run"
	args := os.Args[1:]
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd, args = args[0], args[1:]
	}
	var err error
	switch cmd {
	case "run":
		err = run()
	case "locations", "regions":
		err = locations(args)
	case "healthcheck":
		err = healthcheck()
	case "version":
		fmt.Println(version)
	default:
		err = fmt.Errorf("unknown command %q (want run, locations, healthcheck or version)", cmd)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "pia-wg:", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: level(cfg.LogLevel)}))
	log.Info("starting", "version", version, "provider", cfg.Provider, "interface", cfg.Interface, "forward", cfg.ForwardInterfaces)

	prov, err := newProvider(cfg)
	if err != nil {
		return err
	}
	tun, err := tunnel.New()
	if err != nil {
		return err
	}
	defer tun.Close()

	state := health.NewState(cfg.HandshakeTimeout, 4*cfg.CheckInterval+time.Minute)
	srv := &http.Server{Addr: cfg.HealthAddr, Handler: state.Handler(), ReadHeaderTimeout: 5 * time.Second}
	go func() {
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("health server", "err", err)
		}
	}()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	err = supervisor.New(cfg, prov, tun, state, log).Run(ctx)

	shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdown)
	// The kill switch table stays in place on purpose: forwarded traffic is
	// dropped until pia-wg is running again.
	if derr := tun.Down(cfg.Interface); derr != nil {
		log.Warn("remove peer on shutdown", "err", derr)
	}
	log.Info("stopped")
	return err
}

func newProvider(cfg *config.Config) (provider.Provider, error) {
	switch cfg.Provider {
	case "pia":
		api, err := pia.NewClient(cfg.PIA.ServerListURL, cfg.PIA.TokenURL)
		if err != nil {
			return nil, err
		}
		return pia.NewProvider(api, pia.Options{
			Username:      cfg.PIA.Username,
			Password:      cfg.PIA.Password,
			Region:        cfg.PIA.Region,
			TokenLifetime: cfg.PIA.TokenLifetime,
		}), nil
	case "mullvad":
		m := cfg.Mullvad
		return mullvad.New(mullvad.Options{
			Account:    m.Account,
			PrivateKey: m.PrivateKey,
			Address:    m.Address,
			Locations:  m.Locations,
			OwnedOnly:  m.OwnedOnly,
			StateDir:   cfg.StateDir,
		})
	case "ivpn":
		v := cfg.IVPN
		return ivpn.New(ivpn.Options{
			Account:    v.Account,
			PrivateKey: v.PrivateKey,
			Address:    v.Address,
			Locations:  v.Locations,
			StateDir:   cfg.StateDir,
		})
	case "wireguard", "proton", "airvpn":
		return wgconf.New(cfg.Provider, cfg.WireGuard.Configs), nil
	}
	return nil, fmt.Errorf("unsupported provider %q", cfg.Provider)
}

func locations(args []string) error {
	fs := flag.NewFlagSet("locations", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "print JSON")
	filter := fs.String("filter", "", "only locations whose id, name or country contains this text")
	if err := fs.Parse(args); err != nil {
		return err
	}
	name := strings.ToLower(os.Getenv("VPN_PROVIDER"))
	if name == "" {
		name = "pia"
	}
	var lister provider.Lister
	switch name {
	case "pia":
		url := os.Getenv("PIA_SERVERLIST_URL")
		if url == "" {
			url = config.DefaultServerListURL
		}
		api, err := pia.NewClient(url, "")
		if err != nil {
			return err
		}
		lister = pia.NewProvider(api, pia.Options{})
	case "mullvad":
		p, err := mullvad.New(mullvad.Options{OwnedOnly: os.Getenv("MULLVAD_OWNED_ONLY") == "true"})
		if err != nil {
			return err
		}
		lister = p
	case "ivpn":
		p, err := ivpn.New(ivpn.Options{})
		if err != nil {
			return err
		}
		lister = p
	default:
		return fmt.Errorf("VPN_PROVIDER %q has no location list; its servers come from its config files", name)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	all, err := lister.Locations(ctx)
	if err != nil {
		return err
	}
	var rows []provider.LocationInfo
	f := strings.ToLower(*filter)
	for _, r := range all {
		if f != "" && !strings.Contains(strings.ToLower(r.ID+" "+r.Name+" "+r.Country), f) {
			continue
		}
		rows = append(rows, r)
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Name < rows[j].Name })
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rows)
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "ID\tNAME\tCOUNTRY\tSERVERS")
	for _, r := range rows {
		fmt.Fprintf(w, "%s\t%s\t%s\t%d\n", r.ID, r.Name, r.Country, r.Servers)
	}
	return w.Flush()
}

func healthcheck() error {
	addr := os.Getenv("HEALTH_ADDR")
	if addr == "" {
		addr = ":9586"
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	c := &http.Client{Timeout: 3 * time.Second}
	res, err := c.Get("http://" + net.JoinHostPort(host, port) + "/readyz")
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("not ready: HTTP %d", res.StatusCode)
	}
	return nil
}

func level(s string) slog.Level {
	switch s {
	case "debug":
		return slog.LevelDebug
	case "warn":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	}
	return slog.LevelInfo
}
