// Package api talks to ITDoc's agent endpoints (/agent/...).
package api

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/itdocapp/agent/internal/version"
)

// ErrNotRegistered: ITDoc forgot this installation (key reset); register again.
var ErrNotRegistered = errors.New("agent not registered")

// ErrNotModified: the configuration did not change since the given version.
var ErrNotModified = errors.New("not modified")

// Error is an answer of the API that is not a success.
type Error struct {
	Status  int
	Code    string
	Message string
}

func (e *Error) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("ITDoc answered %d %s: %s", e.Status, e.Code, e.Message)
	}
	return fmt.Sprintf("ITDoc answered %d: %s", e.Status, e.Message)
}

// Client sends the API key as a Bearer token and the agent version on every call.
type Client struct {
	base string
	key  string
	http *http.Client
}

// New builds a client; roots are the certificate authorities to trust (nil: the system ones).
func New(base, key string, roots *x509.CertPool) *Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}
	return &Client{base: strings.TrimRight(base, "/"), key: key, http: &http.Client{Transport: transport, Timeout: 60 * time.Second}}
}

func (c *Client) Register(ctx context.Context, registration Registration) (Registered, error) {
	var out struct {
		Data Registered `json:"data"`
	}
	_, err := c.do(ctx, http.MethodPost, "/agent/register", registration, "", &out)
	return out.Data, err
}

// Config returns the configuration, or ErrNotModified when etag is still current.
func (c *Client) Config(ctx context.Context, etag string) (RemoteConfig, string, error) {
	var out struct {
		Data RemoteConfig `json:"data"`
	}
	header, err := c.do(ctx, http.MethodGet, "/agent/config", nil, etag, &out)
	if err != nil {
		return RemoteConfig{}, etag, err
	}
	return out.Data, header.Get("ETag"), nil
}

// Discoveries sends at most 500 observations of one scope.
func (c *Client) Discoveries(ctx context.Context, scopeID string, devices []Observation) ([]IngestResult, error) {
	var out struct {
		Data []IngestResult `json:"data"`
	}
	_, err := c.do(ctx, http.MethodPost, "/agent/discoveries", map[string]any{"scope_id": scopeID, "devices": devices}, "", &out)
	return out.Data, err
}

// Collections sends what was read on devices the agent reads directly.
func (c *Client) Collections(ctx context.Context, reports []CollectionReport) ([]IngestResult, error) {
	var out struct {
		Data []IngestResult `json:"data"`
	}
	_, err := c.do(ctx, http.MethodPost, "/agent/collections", map[string]any{"devices": reports}, "", &out)
	return out.Data, err
}

func (c *Client) Presence(ctx context.Context, checks []Check) (int, error) {
	var out struct {
		Data struct {
			Updated int `json:"updated"`
		} `json:"data"`
	}
	_, err := c.do(ctx, http.MethodPost, "/agent/presence", map[string]any{"checks": checks}, "", &out)
	return out.Data.Updated, err
}

// ConfigBackup reports one configuration read (or its failure).
func (c *Client) ConfigBackup(ctx context.Context, report ConfigBackupReport) (ConfigBackupResult, error) {
	var out struct {
		Data ConfigBackupResult `json:"data"`
	}
	_, err := c.do(ctx, http.MethodPost, "/agent/config-backups", report, "", &out)
	return out.Data, err
}

// StartIntegrationRun opens a reading; ITDoc refuses a second one in progress (409).
func (c *Client) StartIntegrationRun(ctx context.Context, integrationID string) (string, error) {
	var out struct {
		Data struct {
			RunID string `json:"run_id"`
		} `json:"data"`
	}
	_, err := c.do(ctx, http.MethodPost, "/agent/integrations/"+url.PathEscape(integrationID)+"/runs", nil, "", &out)
	return out.Data.RunID, err
}

// SendInventoryChunk sends one part of the inventory; a retry with the same sequence replaces it.
func (c *Client) SendInventoryChunk(ctx context.Context, runID string, sequence int, inventory Inventory) error {
	_, err := c.do(ctx, http.MethodPost, "/agent/integration-runs/"+url.PathEscape(runID)+"/chunks", map[string]any{"sequence": sequence, "inventory": inventory}, "", nil)
	return err
}

// CompleteIntegrationRun says the whole inventory was sent: ITDoc reconciles it.
func (c *Client) CompleteIntegrationRun(ctx context.Context, runID string) error {
	_, err := c.do(ctx, http.MethodPost, "/agent/integration-runs/"+url.PathEscape(runID)+"/complete", map[string]any{}, "", nil)
	return err
}

// FailIntegrationRun says why the system could not be read, with the certificate refused if any.
func (c *Client) FailIntegrationRun(ctx context.Context, runID, reason, presentedFingerprint string) error {
	body := map[string]any{"error": reason}
	if presentedFingerprint != "" {
		body["presented_fingerprint"] = presentedFingerprint
	}
	_, err := c.do(ctx, http.MethodPost, "/agent/integration-runs/"+url.PathEscape(runID)+"/fail", body, "", nil)
	return err
}

// PendingIntegrations is what people asked for since the configuration:
// readings to make now and template tests. reachable: the systems given by
// name whose address this agent found in its networks.
func (c *Client) PendingIntegrations(ctx context.Context, reachable []string) (PendingIntegrations, error) {
	var out struct {
		Data PendingIntegrations `json:"data"`
	}
	path := "/agent/integrations/pending"
	if len(reachable) > 0 {
		path += "?reachable=" + url.QueryEscape(strings.Join(reachable, ","))
	}
	_, err := c.do(ctx, http.MethodGet, path, nil, "", &out)
	return out.Data, err
}

// ReportIntegrationTest sends the result of a test: nothing of it is written in the documentation.
func (c *Client) ReportIntegrationTest(ctx context.Context, testID string, report IntegrationTestReport) error {
	_, err := c.do(ctx, http.MethodPost, "/agent/integration-tests/"+url.PathEscape(testID), report, "", nil)
	return err
}

func (c *Client) Update(ctx context.Context) (Release, error) {
	var out struct {
		Data Release `json:"data"`
	}
	query := url.Values{"version": {version.Version}, "os": {version.OS()}, "arch": {version.Arch()}}
	_, err := c.do(ctx, http.MethodGet, "/agent/update?"+query.Encode(), nil, "", &out)
	return out.Data, err
}

func (c *Client) do(ctx context.Context, method, path string, body any, etag string, out any) (http.Header, error) {
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		reader = bytes.NewReader(raw)
	}
	request, err := http.NewRequestWithContext(ctx, method, c.base+path, reader)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Authorization", "Bearer "+c.key)
	request.Header.Set("Accept", "application/json")
	request.Header.Set("X-Agent-Version", version.Version)
	request.Header.Set("User-Agent", "itdoc-agent/"+version.Version)
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	if etag != "" {
		request.Header.Set("If-None-Match", etag)
	}

	response, err := c.http.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, 32<<20))
	if err != nil {
		return nil, err
	}

	switch {
	case response.StatusCode == http.StatusNotModified:
		return response.Header, ErrNotModified
	case response.StatusCode >= 200 && response.StatusCode < 300:
		if out != nil && len(raw) > 0 {
			if err := json.Unmarshal(raw, out); err != nil {
				return nil, fmt.Errorf("%s %s: %w", method, path, err)
			}
		}
		return response.Header, nil
	}

	var problem struct {
		Message string `json:"message"`
		Code    string `json:"code"`
	}
	_ = json.Unmarshal(raw, &problem)
	if response.StatusCode == http.StatusConflict && problem.Code == "agent.not_registered" {
		return nil, ErrNotRegistered
	}
	return nil, &Error{Status: response.StatusCode, Code: problem.Code, Message: problem.Message}
}
