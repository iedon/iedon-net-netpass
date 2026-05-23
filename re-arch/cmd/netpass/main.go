// Command netpass is the NetPass server entrypoint: it loads config, opens the
// database, wires OIDC auth and the HTTP router, and serves with graceful
// shutdown.
package main

import (
	"context"
	"flag"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/go-chi/chi/v5"
	chimw "github.com/go-chi/chi/v5/middleware"

	"github.com/iedon/netpass/internal/api/account"
	"github.com/iedon/netpass/internal/api/admin"
	"github.com/iedon/netpass/internal/api/usage"
	"github.com/iedon/netpass/internal/auth"
	"github.com/iedon/netpass/internal/authentik"
	"github.com/iedon/netpass/internal/config"
	"github.com/iedon/netpass/internal/db"
	"github.com/iedon/netpass/internal/httputil"
	"github.com/iedon/netpass/internal/usersync"
)

func main() {
	configPath := flag.String("config", "config.json", "path to config.json")
	flag.Parse()

	cfg, err := config.Load(*configPath)
	if err != nil {
		fatal("config", err)
	}
	logger := newLogger(cfg.Log)
	slog.SetDefault(logger)

	startCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	store, err := db.Open(startCtx, cfg.Database)
	if err != nil {
		fatal("database", err)
	}
	defer store.Close()
	slog.Info("database connected")

	ak := authentik.New(cfg.Authentik)
	if err := ak.Verify(startCtx); err != nil {
		fatal("authentik", err)
	}
	slog.Info("authentik verified")

	authn, err := auth.NewAuthenticator(startCtx, cfg, ak)
	if err != nil {
		fatal("oidc", err)
	}
	slog.Info("oidc provider discovered")

	// User-sync scheduler runs for the lifetime of the process.
	appCtx, appCancel := context.WithCancel(context.Background())
	defer appCancel()
	syncer := usersync.New(store, ak, cfg.Sync, cfg.Authentik.SyncGroups)
	stopSync := syncer.Start(appCtx)
	defer stopSync()

	r := buildRouter(cfg, authn, store, syncer)

	srv := &http.Server{
		Handler:           r,
		ReadHeaderTimeout: 10 * time.Second,
	}

	ln, err := listen(cfg.Server)
	if err != nil {
		fatal("listen", err)
	}

	go func() {
		slog.Info("server listening", "addr", ln.Addr().String())
		var serveErr error
		if cfg.Server.TLS.CertFile != "" {
			serveErr = srv.ServeTLS(ln, cfg.Server.TLS.CertFile, cfg.Server.TLS.KeyFile)
		} else {
			serveErr = srv.Serve(ln)
		}
		if serveErr != nil && serveErr != http.ErrServerClosed {
			fatal("serve", serveErr)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	<-stop
	slog.Info("shutting down")

	shutCtx, shutCancel := context.WithTimeout(context.Background(),
		time.Duration(cfg.Server.ShutdownTimeoutSec)*time.Second)
	defer shutCancel()
	if err := srv.Shutdown(shutCtx); err != nil {
		slog.Error("graceful shutdown failed", "err", err)
	}
}

func buildRouter(cfg *config.Config, authn *auth.Authenticator, store *db.Store, syncer *usersync.Syncer) http.Handler {
	accountH := account.New(store, cfg)
	usageH := usage.New(store)
	adminH := admin.New(store)
	syncH := admin.NewSync(syncer)
	r := chi.NewRouter()
	r.Use(chimw.RequestID)
	r.Use(httputil.RealIP(cfg.Server.TrustedProxyHeader))
	r.Use(chimw.Recoverer)
	r.Use(httputil.SecurityHeaders)
	r.Use(httputil.LocaleMiddleware(cfg.Branding.SupportedLocales, cfg.Branding.DefaultLocale))

	// Public OIDC endpoints.
	r.Get("/auth/login", authn.Login)
	r.Get("/auth/callback", authn.Callback)
	r.Get("/auth/logout", authn.Logout)

	// Authenticated API.
	r.Route("/api", func(r chi.Router) {
		r.Use(authn.RequireSession)
		r.Use(httputil.CSRF(cfg.Server.BaseURL))
		r.Get("/me", authn.Me)
		accountH.Register(r, authn)
		usageH.Register(r)
		r.Route("/admin", func(r chi.Router) {
			r.Use(authn.RequireAdmin)
			adminH.Register(r)
			syncH.Register(r)
		})
	})

	// Frontend: when webRoot is configured, host the built SPA with history
	// fallback; otherwise expose a minimal hint at root.
	if cfg.Server.WebRoot != "" {
		r.Handle("/*", httputil.SPAHandler(cfg.Server.WebRoot))
	} else {
		r.Get("/", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			_, _ = w.Write([]byte(cfg.Branding.NetworkName + " NetPass — sign in at /auth/login\n"))
		})
	}
	return r
}

func listen(s config.Server) (net.Listener, error) {
	if s.UnixSocket != "" {
		_ = os.Remove(s.UnixSocket)
		return net.Listen("unix", s.UnixSocket)
	}
	return net.Listen("tcp", s.Listen)
}

func newLogger(c config.Log) *slog.Logger {
	level := slog.LevelInfo
	switch c.Level {
	case "debug":
		level = slog.LevelDebug
	case "warn":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	}
	opts := &slog.HandlerOptions{Level: level}
	if c.Format == "text" {
		return slog.New(slog.NewTextHandler(os.Stderr, opts))
	}
	return slog.New(slog.NewJSONHandler(os.Stderr, opts))
}

func fatal(stage string, err error) {
	slog.Error("startup failed", "stage", stage, "err", err)
	os.Exit(1)
}
