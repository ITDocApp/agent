// Package config reads the local settings of the agent: where ITDoc is,
// the API key, where to keep the agent key. Everything else (networks,
// credentials, templates) comes from ITDoc.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/itdocapp/agent/internal/secure"
)

// Config is the local configuration file (agent.json), overridable by
// environment variables, which is how the container is configured.
type Config struct {
	// ServerURL is the API base of ITDoc, e.g. https://itdoc.acme.it/api/v1.
	ServerURL string `json:"server_url"`
	// LegacyTenantURL is the old name of server_url, still read from existing files.
	LegacyTenantURL string `json:"tenant_url,omitempty"`
	// APIKey is the itd_ak_ token of a credential of the data source, with the discovery:write scope.
	APIKey string `json:"api_key"`
	// DataDir keeps the agent key and the SSH known hosts.
	DataDir string `json:"data_dir"`
	// LogLevel: debug, info, warn, error.
	LogLevel string `json:"log_level"`
	// CABundle is an optional PEM file of extra certificate authorities (internal PKI).
	CABundle string `json:"ca_bundle"`
	// IntegrationSSH "on" lets this agent run the commands an ITDoc
	// administrator approved for SSH integrations. Off unless set here, on
	// the host: whoever controls ITDoc cannot turn it on.
	IntegrationSSH string `json:"integration_ssh"`
	// IntegrationSSHCommands, when not empty, are the only approved commands
	// this agent runs: an exact command, or a prefix ending with "*" (then
	// no ; | & $ < > or backtick may follow).
	IntegrationSSHCommands []string `json:"integration_ssh_commands,omitempty"`
}

// IntegrationSSHAllowed: off unless turned on.
func (c Config) IntegrationSSHAllowed() bool {
	switch strings.ToLower(strings.TrimSpace(c.IntegrationSSH)) {
	case "on", "true", "1", "yes":
		return true
	}
	return false
}

const (
	envURL       = "ITDOC_SERVER_URL"
	envLegacyURL = "ITDOC_TENANT_URL"
	envKey       = "ITDOC_API_KEY"
	envDataDir   = "ITDOC_DATA_DIR"
	envLogLevel  = "ITDOC_LOG_LEVEL"
	envCABundle  = "ITDOC_CA_BUNDLE"
	envSSH       = "ITDOC_INTEGRATION_SSH"
)

// DefaultPath is where the installer puts agent.json.
func DefaultPath() string {
	if runtime.GOOS == "windows" {
		return filepath.Join(programData(), "ITDoc Agent", "agent.json")
	}
	return "/etc/itdoc-agent/agent.json"
}

// DefaultDataDir keeps the key next to the configuration on Windows, under /var/lib on Linux.
func DefaultDataDir() string {
	if runtime.GOOS == "windows" {
		return filepath.Join(programData(), "ITDoc Agent")
	}
	return "/var/lib/itdoc-agent"
}

func programData() string {
	if dir := os.Getenv("ProgramData"); dir != "" {
		return dir
	}
	return `C:\ProgramData`
}

// Load reads the file when it exists, then applies the environment.
func Load(path string) (Config, error) {
	var cfg Config
	raw, err := os.ReadFile(path)
	switch {
	case err == nil:
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return cfg, fmt.Errorf("config %s: %w", path, err)
		}
	case errors.Is(err, os.ErrNotExist):
		// Containers configure everything through the environment.
	default:
		return cfg, fmt.Errorf("config %s: %w", path, err)
	}

	if cfg.ServerURL == "" {
		cfg.ServerURL = cfg.LegacyTenantURL
	}
	cfg.LegacyTenantURL = ""
	override(&cfg.ServerURL, envLegacyURL)
	override(&cfg.ServerURL, envURL)
	override(&cfg.APIKey, envKey)
	override(&cfg.DataDir, envDataDir)
	override(&cfg.LogLevel, envLogLevel)
	override(&cfg.CABundle, envCABundle)
	override(&cfg.IntegrationSSH, envSSH)
	if cfg.DataDir == "" {
		cfg.DataDir = DefaultDataDir()
	}
	if cfg.LogLevel == "" {
		cfg.LogLevel = "info"
	}
	cfg.ServerURL = strings.TrimRight(strings.TrimSpace(cfg.ServerURL), "/")

	return cfg, cfg.Validate()
}

// Validate refuses what would send the key in clear or to nowhere.
func (c Config) Validate() error {
	if c.ServerURL == "" {
		return errors.New("server_url is missing (or ITDOC_SERVER_URL)")
	}
	u, err := url.Parse(c.ServerURL)
	if err != nil || u.Host == "" {
		return fmt.Errorf("server_url %q is not a URL", c.ServerURL)
	}
	if u.Scheme != "https" && !isLoopback(u.Hostname()) {
		return errors.New("server_url must use https")
	}
	if !strings.HasPrefix(c.APIKey, "itd_ak_") {
		return errors.New("api_key is missing or is not an ITDoc API key (itd_ak_…)")
	}
	return nil
}

func isLoopback(host string) bool {
	return host == "localhost" || strings.HasSuffix(host, ".localhost") || host == "127.0.0.1" || host == "::1"
}

func override(target *string, env string) {
	if value, ok := os.LookupEnv(env); ok && value != "" {
		*target = value
	}
}

// Save writes the file readable only by its owner: it holds the API key.
func Save(path string, cfg Config) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		return err
	}
	// 0600 means nothing on Windows: the file would inherit "Users: read".
	return secure.File(path)
}
