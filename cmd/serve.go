package cmd

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/dalurness/secretgate/internal/acl"
	"github.com/dalurness/secretgate/internal/admin"
	"github.com/dalurness/secretgate/internal/config"
	"github.com/dalurness/secretgate/internal/logging"
	"github.com/dalurness/secretgate/internal/oauth"
	"github.com/dalurness/secretgate/internal/proxy"
	"github.com/dalurness/secretgate/internal/store"
	"github.com/spf13/cobra"
)

var serveCmd = &cobra.Command{
	Use:   "serve",
	Short: "Start the secretgate daemon",
	RunE:  runServe,
}

func init() {
	rootCmd.AddCommand(serveCmd)
}

func runServe(cmd *cobra.Command, args []string) error {
	cfg, err := config.Load(configPath)
	if err != nil {
		return err
	}

	// Setup logging
	logger, scrubHandler := logging.Setup(os.Stderr, cfg.Server.LogLevel)
	slog.SetDefault(logger)

	logger.Info("starting secretgate", slog.String("version", Version))

	// Build secret registry
	registry := store.NewRegistry()
	for _, sc := range cfg.Stores {
		var s store.SecretStore
		switch sc.Backend {
		case "local":
			s = store.NewLocalStore(sc.Name, sc.Path, sc.KeyPath)
		case "external":
			s = store.NewExternalBinaryStore(sc.Name, sc.ProviderBinary)
		case "http":
			s = store.NewExternalHTTPStore(sc.Name, sc.ProviderURL, sc.ProviderHeaders)
		default:
			logger.Warn("unknown store backend", slog.String("backend", sc.Backend), slog.String("store", sc.Name))
			continue
		}
		registry.AddStore(s)
		logger.Info("loaded store", slog.String("name", sc.Name), slog.String("backend", sc.Backend))
	}

	// Build OAuth store
	oauthStore := oauth.NewOAuthStore(cfg.Stores[0].KeyPath)
	for _, oc := range cfg.OAuth {
		p := &oauth.Provider{
			Name:         oc.Name,
			ProviderType: oc.Provider,
			TenantID:     oc.TenantID,
			ClientID:     oc.ClientID,
			ClientSecret: oc.ClientSecret,
			Scopes:       oc.Scopes,
			TokenURL:     oc.TokenURL,
			CachePath:    oc.TokenCache,
		}
		oauthStore.AddProvider(p)
		logger.Info("loaded oauth provider", slog.String("name", oc.Name))
	}

	// Load ACL
	agentsPath := filepath.Join(cfg.ConfigDir, "agents.toml")
	aclMgr := acl.New(agentsPath)
	if err := aclMgr.Load(); err != nil {
		logger.Warn("failed to load agents config", slog.String("error", err.Error()))
	}

	// Setup proxy handler
	proxyHandler := proxy.NewHandler(registry, aclMgr, oauthStore, logger, scrubHandler)
	proxyHandler.AllowedDestinations = cfg.Server.AllowedDestinations
	proxyHandler.ProxyAddr = cfg.Server.ProxyAddr
	proxyHandler.AdminAddr = cfg.Server.AdminAddr

	// Setup admin handler
	adminHandler := admin.NewHandler(registry, aclMgr, cfg.Server.AdminToken, cfg.Server.CLIGetEnabled, logger)

	// Start servers
	proxyServer := &http.Server{
		Addr:    cfg.Server.ProxyAddr,
		Handler: proxyHandler,
	}
	adminServer := &http.Server{
		Addr:    cfg.Server.AdminAddr,
		Handler: adminHandler,
	}

	errCh := make(chan error, 2)

	go func() {
		logger.Info("proxy server listening", slog.String("addr", cfg.Server.ProxyAddr))
		if err := proxyServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
	}()

	go func() {
		logger.Info("admin server listening", slog.String("addr", cfg.Server.AdminAddr))
		if err := adminServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
	}()

	// Wait for signal
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case sig := <-sigCh:
		logger.Info("received signal, shutting down", slog.String("signal", sig.String()))
	case err := <-errCh:
		logger.Error("server error", slog.String("error", err.Error()))
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	proxyServer.Shutdown(ctx)
	adminServer.Shutdown(ctx)

	logger.Info("secretgate stopped")
	return nil
}
