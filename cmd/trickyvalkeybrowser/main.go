// Command trickyvalkeybrowser serves a read-only web UI for browsing Valkey (or
// Redis) keys, with OpenID Connect sign-in and group-based access to key patterns.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/trickyearlobe/TrickyValkeyBrowser/internal/access"
	"github.com/trickyearlobe/TrickyValkeyBrowser/internal/auth"
	"github.com/trickyearlobe/TrickyValkeyBrowser/internal/store"
	"github.com/trickyearlobe/TrickyValkeyBrowser/internal/web"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: logLevel()}))
	if len(os.Args) > 1 && (os.Args[1] == "-version" || os.Args[1] == "--version") {
		fmt.Println(version)
		return
	}
	if err := run(log); err != nil {
		log.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	policy, err := access.Parse(env("TVB_ACCESS", ""))
	if err != nil {
		return err
	}
	if len(policy.Rules) == 0 {
		return errors.New("TVB_ACCESS is empty: nobody would be able to see anything (e.g. TVB_ACCESS='admins=*')")
	}

	password, err := secret("TVB_VALKEY_PASSWORD")
	if err != nil {
		return err
	}
	db, err := strconv.Atoi(env("TVB_VALKEY_DB", "0"))
	if err != nil {
		return fmt.Errorf("TVB_VALKEY_DB: %w", err)
	}
	limits := store.DefaultLimits
	if v := env("TVB_MAX_VALUE_BYTES", ""); v != "" {
		if limits.MaxValueBytes, err = strconv.Atoi(v); err != nil || limits.MaxValueBytes <= 0 {
			return fmt.Errorf("TVB_MAX_VALUE_BYTES: invalid %q", v)
		}
	}
	st, err := store.New(store.Options{
		Addr:          env("TVB_VALKEY_ADDR", "localhost:6379"),
		Username:      env("TVB_VALKEY_USERNAME", ""),
		Password:      password,
		DB:            db,
		TLS:           env("TVB_VALKEY_TLS", "false") == "true",
		TLSServerName: env("TVB_VALKEY_TLS_SERVER_NAME", ""),
	}, limits)
	if err != nil {
		return fmt.Errorf("connect to valkey: %w", err)
	}
	defer st.Close()

	var authn auth.Authenticator
	switch mode := env("TVB_AUTH", "oidc"); mode {
	case "none":
		log.Warn("authentication is DISABLED (TVB_AUTH=none): anyone who can reach this server gets the '*' group's access")
		authn = auth.None{}
	case "oidc":
		clientSecret, err := secret("TVB_OIDC_CLIENT_SECRET")
		if err != nil {
			return err
		}
		sessionKey, err := secret("TVB_SESSION_KEY")
		if err != nil {
			return err
		}
		ttl, err := time.ParseDuration(env("TVB_SESSION_TTL", "1h"))
		if err != nil {
			return fmt.Errorf("TVB_SESSION_TTL: %w", err)
		}
		var scopes []string
		if s := env("TVB_OIDC_SCOPES", ""); s != "" {
			scopes = strings.Fields(strings.ReplaceAll(s, ",", " "))
		}
		dctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		authn, err = auth.NewOIDC(dctx, auth.OIDCConfig{
			Issuer:       env("TVB_OIDC_ISSUER", ""),
			ClientID:     env("TVB_OIDC_CLIENT_ID", ""),
			ClientSecret: clientSecret,
			PublicURL:    env("TVB_PUBLIC_URL", ""),
			// Only for local testing: allow http, which makes cookies non-Secure.
			AllowInsecureHTTP: env("TVB_ALLOW_INSECURE_HTTP", "false") == "true",
			RelevantGroups:    policy.Relevant,
			Scopes:            scopes,
			GroupsClaim:       env("TVB_OIDC_GROUPS_CLAIM", "groups"),
			SessionTTL:        ttl,
			SessionKey:        []byte(sessionKey),
		}, log)
		if err != nil {
			return err
		}
	default:
		return fmt.Errorf("TVB_AUTH must be oidc or none, got %q", mode)
	}

	pageSize, err := strconv.Atoi(env("TVB_PAGE_SIZE", "100"))
	if err != nil {
		return fmt.Errorf("TVB_PAGE_SIZE: %w", err)
	}
	handler, err := web.New(web.Config{
		Title:    env("TVB_TITLE", "TrickyValkeyBrowser"),
		Auth:     authn,
		Policy:   policy,
		Store:    st,
		Log:      log,
		PageSize: pageSize,
	})
	if err != nil {
		return err
	}

	srv := &http.Server{
		Addr:              env("TVB_LISTEN", ":8080"),
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	errc := make(chan error, 1)
	go func() {
		log.Info("listening", "addr", srv.Addr, "version", version, "rules", len(policy.Rules))
		errc <- srv.ListenAndServe()
	}()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return srv.Shutdown(sctx)
}

func env(name, def string) string {
	if v, ok := os.LookupEnv(name); ok {
		return v
	}
	return def
}

// secret reads NAME, or the file named by NAME_FILE.
func secret(name string) (string, error) {
	if path := os.Getenv(name + "_FILE"); path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return "", fmt.Errorf("%s_FILE: %w", name, err)
		}
		return strings.TrimRight(string(b), "\r\n"), nil
	}
	return os.Getenv(name), nil
}

func logLevel() slog.Level {
	var l slog.Level
	if err := l.UnmarshalText([]byte(env("TVB_LOG_LEVEL", "info"))); err != nil {
		return slog.LevelInfo
	}
	return l
}
