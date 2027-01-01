// Package remote turns the configuration received from ITDoc into what
// the scanners use: opened credentials, compiled templates.
package remote

import (
	"encoding/json"
	"fmt"
	"strconv"

	"github.com/itdocapp/agent/internal/api"
)

// Opener decrypts sealed values (the agent key pair).
type Opener interface {
	Open(sealed string) ([]byte, error)
}

// Credential is a device credential in clear, kept only in memory.
type Credential struct {
	ID       string
	Kind     string // snmp_v2c, snmp_v3, ssh
	Username string
	Options  map[string]any
	Secret   map[string]string
	// Hosts and networks the credential may be sent to; empty: anywhere.
	AllowedTargets []string
}

// Option reads a non-secret option as text ("sha256", "161").
func (c Credential) Option(key string) string {
	switch value := c.Options[key].(type) {
	case string:
		return value
	case float64:
		return fmt.Sprintf("%.0f", value)
	default:
		return ""
	}
}

// Port is the configured port, or the protocol default.
func (c Credential) Port(fallback int) int {
	if port, err := strconv.Atoi(c.Option("port")); err == nil && port > 0 && port < 65536 {
		return port
	}
	return fallback
}

// OpenCredentials opens every sealed credential; one that cannot be opened is reported and skipped.
func OpenCredentials(opener Opener, sealed []api.SealedCredential) (map[string]Credential, []error) {
	credentials := make(map[string]Credential, len(sealed))
	var errs []error
	for _, entry := range sealed {
		plain, err := opener.Open(entry.Sealed)
		if err != nil {
			errs = append(errs, fmt.Errorf("credential %s: %w", entry.ID, err))
			continue
		}
		var payload struct {
			Kind     string          `json:"kind"`
			Username *string         `json:"username"`
			Options  json.RawMessage `json:"options"`
			Secret   json.RawMessage `json:"secret"`
			Targets  []string        `json:"allowed_targets"`
		}
		if err := json.Unmarshal(plain, &payload); err != nil {
			errs = append(errs, fmt.Errorf("credential %s: %w", entry.ID, err))
			continue
		}
		options := map[string]any{}
		// An empty PHP array arrives as [], not {}.
		_ = json.Unmarshal(payload.Options, &options)
		secret := map[string]string{}
		_ = json.Unmarshal(payload.Secret, &secret)
		credential := Credential{ID: entry.ID, Kind: payload.Kind, Options: options, Secret: secret, AllowedTargets: payload.Targets}
		if payload.Username != nil {
			credential.Username = *payload.Username
		}
		credentials[entry.ID] = credential
	}
	return credentials, errs
}
