// Command dfirlab runs the DFIR platform API server.
//
//	dfirlab            start the server
//	dfirlab seed DIR   download every built-in source into DIR (offline bundle)
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/hbriffaux/dfir-orc/backend/internal/active"
	"github.com/hbriffaux/dfir-orc/backend/internal/analysis"
	"github.com/hbriffaux/dfir-orc/backend/internal/api"
	"github.com/hbriffaux/dfir-orc/backend/internal/auth"
	"github.com/hbriffaux/dfir-orc/backend/internal/cases"
	"github.com/hbriffaux/dfir-orc/backend/internal/config"
	"github.com/hbriffaux/dfir-orc/backend/internal/db"
	"github.com/hbriffaux/dfir-orc/backend/internal/jobs"
	"github.com/hbriffaux/dfir-orc/backend/internal/orc"
	"github.com/hbriffaux/dfir-orc/backend/internal/purge"
	"github.com/hbriffaux/dfir-orc/backend/internal/settings"
	"github.com/hbriffaux/dfir-orc/backend/internal/sources"
	"github.com/hbriffaux/dfir-orc/backend/internal/sso"
	"github.com/hbriffaux/dfir-orc/backend/internal/transfer"
	"github.com/hbriffaux/dfir-orc/backend/internal/uac"
	"github.com/hbriffaux/dfir-orc/backend/internal/velo"
)

func main() {
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo})))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var err error
	switch {
	case len(os.Args) > 1 && os.Args[1] == "seed":
		err = seed(ctx, os.Args[2:])
	case len(os.Args) > 1 && os.Args[1] == "healthcheck":
		err = healthcheck()
	default:
		err = serve(ctx)
	}
	if err != nil {
		slog.Error("fatal", "err", err)
		os.Exit(1)
	}
}

// healthcheck is used by the container HEALTHCHECK (no curl in the image).
func healthcheck() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	_, port, _ := strings.Cut(cfg.ListenAddr, ":")
	c := &http.Client{Timeout: 4 * time.Second}
	resp, err := c.Get("http://127.0.0.1:" + port + "/healthz")
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return nil
}

func seed(ctx context.Context, args []string) error {
	if len(args) != 1 {
		return errors.New("usage: dfirlab seed <dir>  (HOST_ARCH selects amd64/arm64 binaries)")
	}
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	return sources.Seed(ctx, sources.NewInstaller(cfg.GitHubToken, cfg.Arch), args[0])
}

func serve(ctx context.Context) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	for _, d := range []string{"sources", "cases", "velociraptor", "orc", "yara", "tmp"} {
		if err := os.MkdirAll(cfg.Path(d), 0o750); err != nil {
			return err
		}
	}
	pool, err := db.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer pool.Close()
	if err := db.Migrate(ctx, pool); err != nil {
		return err
	}

	authSvc := &auth.Service{DB: pool, TTL: cfg.SessionTTL, Secure: cfg.SecureCookies, LocalLogin: cfg.LocalLogin}
	if err := authSvc.EnsureRoles(ctx); err != nil {
		return err
	}
	if err := authSvc.EnsureAdmin(ctx, cfg.AdminUsername, cfg.AdminPassword); err != nil {
		return err
	}
	if err := authSvc.ApplyLocalLogin(ctx); err != nil {
		return err
	}
	cs := cases.New(pool, cfg.Path("cases"))
	defer cs.Close()
	if err := cs.Startup(ctx); err != nil {
		return err
	}
	queue := jobs.New(pool)
	reg := sources.NewRegistry(pool, sources.NewInstaller(cfg.GitHubToken, cfg.Arch), cfg.Path("sources"), cfg.SeedDir)
	if err := reg.SeedBuiltins(ctx); err != nil {
		return err
	}
	veloSvc := velo.New(reg, cfg.Path("velociraptor"))
	orcSvc := orc.New(reg, cfg.Path("orc"))
	orcSvc.WinToolsDir = cfg.WinToolsDir
	uacSvc := uac.New(reg)
	yara := analysis.NewYara(pool, reg, cfg.Path("yara"))
	an := &analysis.Service{DB: pool, Cases: cs, Reg: reg, Q: queue, Yara: yara, MinFreeBytes: cfg.MinFreeBytes,
		Vol: analysis.VolatilityConfig{CacheDir: cfg.Path("cache", "volatility3"), ISFURL: cfg.VolatilityISFURL, Offline: cfg.VolatilityOffline}}
	an.Active = active.New()
	del := purge.New(cs, an.Active, cfg.MinFreeBytes)
	mover := &transfer.Mover{Cases: cs, Analysis: an, Q: queue, Active: an.Active, MinFreeBytes: cfg.MinFreeBytes}
	st := &settings.Store{DB: pool, Defaults: settings.Settings{AutoUpdate: true, UpdateIntervalHours: int(cfg.UpdateInterval.Hours())}}

	srv := &api.Server{Cfg: cfg, DB: pool, Auth: authSvc, Q: queue, Reg: reg, Velo: veloSvc, Orc: orcSvc, UAC: uacSvc, Analysis: an, Settings: st, Purge: del,
		Cases: cs, Mover: mover}
	if cfg.OIDC.Enabled() {
		srv.SSO = &sso.Provider{Cfg: cfg.OIDC, DB: pool, Auth: authSvc, Secure: cfg.SecureCookies}
		if err := srv.SSO.Check(ctx); err != nil {
			return err
		}
		slog.Info("OIDC sign-in enabled", "issuer", cfg.OIDC.Issuer)
	}

	veloSvc.Custom = srv.CustomArtifacts

	// Dependent artefacts are rebuilt in the background whenever a source
	// they are derived from changes version (or is enabled/disabled).
	empty := map[string]any{}
	for _, role := range []string{sources.RoleVelociraptorBin, sources.RoleVelociraptorArtifacts} {
		reg.OnChange(role, func(ctx context.Context, _ sources.Source) {
			_, _ = queue.EnqueueUnique(context.WithoutCancel(ctx), jobs.KindVeloCatalog, empty)
		})
	}
	reg.OnChange(sources.RoleYaraRules, func(ctx context.Context, _ sources.Source) {
		_, _ = queue.EnqueueUnique(context.WithoutCancel(ctx), jobs.KindYaraCompile, empty)
	})

	queue.Handle(jobs.KindCollectorBuild, srv.BuildCollector)
	queue.Handle(jobs.KindCollectionIngest, an.Ingest)
	queue.Handle(jobs.KindCollectionUnlock, an.Unlock)
	queue.Handle(jobs.KindAnalysisRun, an.Run)
	queue.Handle(jobs.KindCollectionMove, mover.Run)
	queue.Handle(jobs.KindMemoryExtract, an.MemoryExtract)
	queue.OnAbandon(jobs.KindMemoryExtract, an.AbandonMemoryExtract)
	queue.OnAbandon(jobs.KindCollectorBuild, srv.AbandonCollector)
	queue.OnAbandon(jobs.KindCollectionIngest, an.AbandonIngest)
	queue.OnAbandon(jobs.KindCollectionUnlock, an.AbandonUnlock)
	queue.OnAbandon(jobs.KindCollectionMove, mover.Abandon)
	queue.OnAbandon(jobs.KindAnalysisRun, an.AbandonRun)
	queue.Handle(jobs.KindSourcesUpdate, srv.UpdateSources)
	queue.Handle(jobs.KindSourcesCheck, srv.CheckSources)
	queue.Handle(jobs.KindVeloCatalog, func(ctx context.Context, _ json.RawMessage) error { return veloSvc.RefreshCatalog(ctx) })
	queue.Handle(jobs.KindYaraCompile, func(ctx context.Context, _ json.RawMessage) error {
		_, err := yara.Ensure(ctx)
		return err
	})

	// Install anything missing from the offline seed, then fetch the rest.
	missing, err := reg.Bootstrap(ctx)
	if err != nil {
		return err
	}
	if len(missing) > 0 {
		slog.Warn("sources not installed yet, downloading", "sources", missing)
		_, _ = queue.EnqueueUnique(ctx, jobs.KindSourcesUpdate, map[string]any{"auto": true})
	}
	if veloSvc.Catalog() == nil {
		_, _ = queue.EnqueueUnique(ctx, jobs.KindVeloCatalog, empty)
	}
	_, _ = queue.EnqueueUnique(ctx, jobs.KindYaraCompile, empty)

	go func() {
		// Cases of an older version get their own database first. Meanwhile
		// the platform answers and shows which cases are ready.
		conv := &transfer.Conversion{Cases: cs, MinFreeBytes: cfg.MinFreeBytes}
		if err := conv.Run(ctx); err != nil && ctx.Err() == nil {
			slog.Error("conversion", "err", err)
		}
		del.Startup(ctx)
		go del.Run(ctx)
		queue.Run(ctx, cfg.Workers)
	}()
	go srv.Scheduler(ctx)

	httpSrv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(sctx)
	}()
	slog.Info("dfirlab listening", "addr", cfg.ListenAddr, "arch", cfg.Arch, "data", cfg.DataDir)
	if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("http: %w", err)
	}
	return nil
}
