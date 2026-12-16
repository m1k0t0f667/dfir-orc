// Package config loads runtime settings from environment variables.
package config

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	ListenAddr  string
	DatabaseURL string
	DataDir     string
	StaticDir   string
	SeedDir     string
	// WinToolsDir holds the Windows tools added to the collectors
	// (dfirlab-webconf.exe, ADR 0026).
	WinToolsDir    string
	AdminUsername  string
	AdminPassword  string
	GitHubToken    string
	UpdateInterval time.Duration
	// MinFreeBytes: extractions and analyses stop below this free space
	// (the database shares the disk and crashes when it fills up).
	MinFreeBytes   uint64
	Workers        int
	SecureCookies  bool
	SessionTTL     time.Duration
	MaxUploadBytes int64
	// Arch is the CPU architecture of the analysis host (container). It selects
	// which Linux builds of Velociraptor / Hayabusa / Chainsaw are downloaded.
	Arch string
	// VolatilityISFURL is the remote index of Linux/macOS kernel symbols
	// used by Volatility 3 ("off" disables it).
	VolatilityISFURL string
	// VolatilityOffline forbids Volatility from downloading symbols
	// (Microsoft symbol server, remote ISF).
	VolatilityOffline bool
	// OIDC: sign-in through an identity provider (Microsoft Entra ID), off
	// when OIDCIssuer is empty (ADR 0024).
	OIDC OIDC
	// LocalLogin: who signs in with a password. "on": everyone; "admin":
	// the accounts with every permission only (break-glass); "off": nobody.
	// Default: "admin" with OIDC, "on" without.
	LocalLogin string
	// APITokenMaxDays: longest life of an API token (ADR 0025).
	APITokenMaxDays int
}

type OIDC struct {
	Issuer       string // https://login.microsoftonline.com/<tenant>/v2.0
	ClientID     string
	ClientSecret string
	RedirectURL  string // https://<host>/api/auth/oidc/callback
	Scopes       []string
	Label        string // shown on the sign-in button
	// UsernameClaim names the account created at the first sign-in.
	UsernameClaim string
	// DefaultRole is given to the accounts it creates while no group is
	// mapped to a role.
	DefaultRole string
	// GroupsClaim carries the groups (or application roles) of the user.
	GroupsClaim string
}

func (o OIDC) Enabled() bool { return o.Issuer != "" }

func Load() (*Config, error) {
	c := &Config{
		ListenAddr:     env("LISTEN_ADDR", ":8080"),
		DatabaseURL:    env("DATABASE_URL", "postgres://dfirlab:dfirlab@localhost:5432/dfirlab?sslmode=disable"),
		DataDir:        env("DATA_DIR", "/data"),
		StaticDir:      env("STATIC_DIR", "/app/web"),
		SeedDir:        env("SEED_DIR", "/opt/dfirlab/seed"),
		WinToolsDir:    env("WINTOOLS_DIR", "/opt/dfirlab/wintools"),
		AdminUsername:  env("ADMIN_USERNAME", "admin"),
		AdminPassword:  os.Getenv("ADMIN_PASSWORD"),
		GitHubToken:    os.Getenv("GITHUB_TOKEN"),
		UpdateInterval: envDuration("UPDATE_INTERVAL", 24*time.Hour),
		Workers:        envInt("WORKERS", 2),
		SecureCookies:  envBool("SECURE_COOKIES", false),
		SessionTTL:     envDuration("SESSION_TTL", 12*time.Hour),
		MaxUploadBytes: int64(envInt("MAX_UPLOAD_GB", 50)) << 30,
		MinFreeBytes:   uint64(envInt("MIN_FREE_GB", 5)) << 30,
		Arch:           env("HOST_ARCH", runtime.GOARCH),
		VolatilityISFURL: env("VOLATILITY_ISF_URL",
			"https://github.com/Abyss-W4tcher/volatility3-symbols/raw/master/banners/banners.json"),
		VolatilityOffline: envBool("VOLATILITY_OFFLINE", false),
		OIDC: OIDC{
			Issuer:        strings.TrimRight(os.Getenv("OIDC_ISSUER"), "/"),
			ClientID:      os.Getenv("OIDC_CLIENT_ID"),
			ClientSecret:  os.Getenv("OIDC_CLIENT_SECRET"),
			RedirectURL:   os.Getenv("OIDC_REDIRECT_URL"),
			Scopes:        strings.Fields(env("OIDC_SCOPES", "openid profile email")),
			Label:         env("OIDC_LABEL", "Microsoft Entra ID"),
			UsernameClaim: env("OIDC_USERNAME_CLAIM", "preferred_username"),
			DefaultRole:   env("OIDC_DEFAULT_ROLE", "viewer"),
			GroupsClaim:   env("OIDC_GROUPS_CLAIM", "groups"),
		},
		LocalLogin:      os.Getenv("LOCAL_LOGIN"),
		APITokenMaxDays: envInt("API_TOKEN_MAX_DAYS", 90),
	}
	if c.APITokenMaxDays < 1 || c.APITokenMaxDays > 3650 {
		return nil, fmt.Errorf("API_TOKEN_MAX_DAYS must be between 1 and 3650")
	}
	if c.LocalLogin == "" {
		c.LocalLogin = "on"
		if c.OIDC.Enabled() {
			c.LocalLogin = "admin"
		}
	}
	if c.LocalLogin != "on" && c.LocalLogin != "admin" && c.LocalLogin != "off" {
		return nil, fmt.Errorf("LOCAL_LOGIN must be on, admin or off")
	}
	if c.LocalLogin == "off" && !c.OIDC.Enabled() {
		return nil, fmt.Errorf("LOCAL_LOGIN=off needs OIDC_ISSUER: nobody could sign in")
	}
	if c.OIDC.Enabled() {
		if c.OIDC.ClientID == "" || c.OIDC.RedirectURL == "" {
			return nil, fmt.Errorf("OIDC_ISSUER needs OIDC_CLIENT_ID and OIDC_REDIRECT_URL")
		}
		local := strings.HasPrefix(c.OIDC.RedirectURL, "http://localhost:") || strings.HasPrefix(c.OIDC.RedirectURL, "http://localhost/")
		if !strings.HasPrefix(c.OIDC.Issuer, "https://") || !(strings.HasPrefix(c.OIDC.RedirectURL, "https://") || local) {
			return nil, fmt.Errorf("OIDC_ISSUER and OIDC_REDIRECT_URL must use https (http only for localhost)")
		}
		if !slices.Contains(c.OIDC.Scopes, "openid") {
			c.OIDC.Scopes = append([]string{"openid"}, c.OIDC.Scopes...)
		}
	}
	if c.VolatilityISFURL == "off" {
		c.VolatilityISFURL = ""
	}
	if c.Workers < 1 {
		return nil, fmt.Errorf("WORKERS must be >= 1")
	}
	if c.Arch != "amd64" && c.Arch != "arm64" {
		return nil, fmt.Errorf("unsupported HOST_ARCH %q (amd64 or arm64)", c.Arch)
	}
	abs, err := filepath.Abs(c.DataDir)
	if err != nil {
		return nil, err
	}
	c.DataDir = abs
	return c, nil
}

func (c *Config) Path(parts ...string) string {
	return filepath.Join(append([]string{c.DataDir}, parts...)...)
}

func env(k, def string) string {
	if v, ok := os.LookupEnv(k); ok && v != "" {
		return v
	}
	return def
}

func envInt(k string, def int) int {
	if v := os.Getenv(k); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

func envBool(k string, def bool) bool {
	if v := os.Getenv(k); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			return b
		}
	}
	return def
}

func envDuration(k string, def time.Duration) time.Duration {
	if v := os.Getenv(k); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			return d
		}
	}
	return def
}
