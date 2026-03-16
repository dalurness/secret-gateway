package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/BurntSushi/toml"
)

type Config struct {
	Server ServerConfig  `toml:"server"`
	Stores []StoreConfig `toml:"stores"`
	OAuth  []OAuthConfig `toml:"oauth"`

	// ConfigDir is the directory containing the config file (set at load time).
	ConfigDir string `toml:"-"`
}

type ServerConfig struct {
	ProxyAddr           string   `toml:"proxy_addr"`
	AdminAddr           string   `toml:"admin_addr"`
	AdminToken          string   `toml:"admin_token"`
	LogLevel            string   `toml:"log_level"`
	CLIGetEnabled       bool     `toml:"cli_get_enabled"`
	AllowedDestinations []string `toml:"allowed_destinations"`
}

type StoreConfig struct {
	Name            string            `toml:"name"`
	Backend         string            `toml:"backend"`
	Path            string            `toml:"path"`
	KeyPath         string            `toml:"key_path"`
	ProviderBinary  string            `toml:"provider_binary"`
	ProviderURL     string            `toml:"provider_url"`
	ProviderHeaders map[string]string `toml:"provider_headers"`
}

type OAuthConfig struct {
	Name         string   `toml:"name"`
	Provider     string   `toml:"provider"`
	TenantID     string   `toml:"tenant_id"`
	ClientID     string   `toml:"client_id"`
	ClientSecret string   `toml:"client_secret"`
	Scopes       []string `toml:"scopes"`
	TokenURL     string   `toml:"token_url"`
	TokenCache   string   `toml:"token_cache"`
}

func DefaultConfigDir() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return "/etc/secretgate"
	}
	return filepath.Join(home, ".config", "secretgate")
}

func DefaultConfigPath() string {
	return filepath.Join(DefaultConfigDir(), "config.toml")
}

func DefaultAgentsPath() string {
	return filepath.Join(DefaultConfigDir(), "agents.toml")
}

func ExpandPath(path string) string {
	if strings.HasPrefix(path, "~/") {
		home, err := os.UserHomeDir()
		if err == nil {
			return filepath.Join(home, path[2:])
		}
	}
	return path
}

func envSubst(s string) string {
	// Replace {{env:VAR}} with environment variable value
	for {
		start := strings.Index(s, "{{env:")
		if start == -1 {
			break
		}
		end := strings.Index(s[start:], "}}")
		if end == -1 {
			break
		}
		end += start
		varName := s[start+6 : end]
		val := os.Getenv(varName)
		s = s[:start] + val + s[end+2:]
	}
	return s
}

func DefaultConfig() *Config {
	dir := DefaultConfigDir()
	return &Config{
		ConfigDir: dir,
		Server: ServerConfig{
			ProxyAddr:  "127.0.0.1:8080",
			AdminAddr:  "127.0.0.1:8081",
			AdminToken: "",
			LogLevel:   "warn",
		},
		Stores: []StoreConfig{
			{
				Name:    "secrets",
				Backend: "local",
				Path:    filepath.Join(dir, "secrets.enc"),
				KeyPath: filepath.Join(dir, "key"),
			},
		},
	}
}

func Load(path string) (*Config, error) {
	if path == "" {
		path = os.Getenv("SECRETGATE_CONFIG")
	}
	if path == "" {
		path = DefaultConfigPath()
	}
	path = ExpandPath(path)

	cfg := DefaultConfig()
	cfg.ConfigDir = filepath.Dir(path)

	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			// Zero-config fallback: create default config
			if err := EnsureDefaults(cfg); err != nil {
				return nil, fmt.Errorf("creating default config: %w", err)
			}
			return cfg, nil
		}
		return nil, fmt.Errorf("reading config: %w", err)
	}

	if _, err := toml.Decode(string(data), cfg); err != nil {
		return nil, fmt.Errorf("parsing config: %w", err)
	}

	// Expand paths and env substitutions
	cfg.Server.AdminToken = envSubst(cfg.Server.AdminToken)
	for i := range cfg.Stores {
		cfg.Stores[i].Path = ExpandPath(cfg.Stores[i].Path)
		cfg.Stores[i].KeyPath = ExpandPath(cfg.Stores[i].KeyPath)
		cfg.Stores[i].ProviderBinary = ExpandPath(cfg.Stores[i].ProviderBinary)
		cfg.Stores[i].ProviderURL = envSubst(cfg.Stores[i].ProviderURL)
		for k, v := range cfg.Stores[i].ProviderHeaders {
			cfg.Stores[i].ProviderHeaders[k] = envSubst(v)
		}
	}
	for i := range cfg.OAuth {
		cfg.OAuth[i].TenantID = envSubst(cfg.OAuth[i].TenantID)
		cfg.OAuth[i].ClientID = envSubst(cfg.OAuth[i].ClientID)
		cfg.OAuth[i].ClientSecret = envSubst(cfg.OAuth[i].ClientSecret)
		cfg.OAuth[i].TokenCache = ExpandPath(cfg.OAuth[i].TokenCache)
		cfg.OAuth[i].TokenURL = envSubst(cfg.OAuth[i].TokenURL)
	}

	return cfg, nil
}

func EnsureDefaults(cfg *Config) error {
	dir := DefaultConfigDir()
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}

	configPath := DefaultConfigPath()
	if _, err := os.Stat(configPath); os.IsNotExist(err) {
		defaultTOML := fmt.Sprintf(`[server]
proxy_addr  = "127.0.0.1:8080"
admin_addr  = "127.0.0.1:8081"
admin_token = ""
log_level   = "warn"

[[stores]]
name     = "secrets"
backend  = "local"
path     = "%s/secrets.enc"
key_path = "%s/key"
`, dir, dir)
		if err := os.WriteFile(configPath, []byte(defaultTOML), 0600); err != nil {
			return err
		}
	}
	return nil
}

func FindStore(cfg *Config, name string) *StoreConfig {
	for i := range cfg.Stores {
		if cfg.Stores[i].Name == name {
			return &cfg.Stores[i]
		}
	}
	return nil
}
