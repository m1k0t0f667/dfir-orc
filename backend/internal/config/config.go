// Package config loads runtime settings from environment variables.
package config

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"time"
)

type Config struct {
	ListenAddr     string
	DatabaseURL    string
	DataDir        string
	StaticDir      string
	SeedDir        string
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
}

func Load() (*Config, error) {
	c := &Config{
		ListenAddr:     env("LISTEN_ADDR", ":8080"),
		DatabaseURL:    env("DATABASE_URL", "postgres://dfirlab:dfirlab@localhost:5432/dfirlab?sslmode=disable"),
		DataDir:        env("DATA_DIR", "/data"),
		StaticDir:      env("STATIC_DIR", "/app/web"),
		SeedDir:        env("SEED_DIR", "/opt/dfirlab/seed"),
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
