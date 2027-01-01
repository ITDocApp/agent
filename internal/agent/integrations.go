package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/itdocapp/agent/internal/api"
	"github.com/itdocapp/agent/internal/collect"
	"github.com/itdocapp/agent/internal/directory"
	"github.com/itdocapp/agent/internal/flow"
	"github.com/itdocapp/agent/internal/tlsutil"
)

const (
	integrationTick            = 20 * time.Second
	integrationTestTimeout     = 5 * time.Minute
	integrationTimeout         = 20 * time.Minute
	integrationRequestTimeout  = time.Minute
	integrationChunkSize       = 500
	defaultIntegrationInterval = time.Hour
	minIntegrationInterval     = 15 * time.Minute
)

// scheduleIntegrations reads the systems configured in ITDoc with their templates
// (Proxmox VE, vCenter, any HTTP API or SSH host), each on its interval or when someone asks for a reading,
// one at a time.
func (a *Agent) scheduleIntegrations(ctx context.Context) {
	ticker := time.NewTicker(integrationTick)
	defer ticker.Stop()
	for {
		a.checkAddresses(ctx)
		a.pendingIntegrations(ctx)
		for _, integration := range a.dueIntegrations(time.Now()) {
			if ctx.Err() != nil {
				return
			}
			if err := a.ReadIntegration(ctx, integration); err != nil && ctx.Err() == nil {
				a.Log.Warn("integration not read", "integration", integration.Name, "error", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// pendingIntegrations asks ITDoc what people asked for since the last
// configuration: a reading now (booked as requested) and template tests,
// run here and reported without writing anything.
func (a *Agent) pendingIntegrations(ctx context.Context) {
	pending, err := a.Client.PendingIntegrations(ctx, a.reachableIntegrations())
	if err != nil {
		if ctx.Err() == nil {
			a.Log.Debug("pending integrations not read", "error", err)
		}
		return
	}
	if len(pending.Runs) > 0 || pending.ConfigChanged {
		// A reading asked for now uses the configuration of now: a certificate
		// accepted or an address changed a moment ago must not fail it once more.
		if err := a.refresh(ctx); err != nil && ctx.Err() == nil {
			a.Log.Warn("configuration not refreshed before the requested reading", "error", err)
		}
		now := time.Now().UTC().Format(time.RFC3339)
		a.mu.Lock()
		for index, integration := range a.config.Integrations {
			for _, id := range pending.Runs {
				if integration.ID == id {
					requested := now
					a.config.Integrations[index].RunRequestedAt = &requested
				}
			}
		}
		a.mu.Unlock()
	}
	for _, test := range pending.Tests {
		if ctx.Err() != nil {
			return
		}
		a.TestIntegration(ctx, test)
	}
}

// TestIntegration reads the system with the template of the test and sends
// back what it did and what it found.
func (a *Agent) TestIntegration(ctx context.Context, test api.IntegrationTest) {
	a.mu.RLock()
	var integration *api.Integration
	for _, candidate := range a.config.Integrations {
		if candidate.ID == test.IntegrationID {
			copied := candidate
			integration = &copied
		}
	}
	a.mu.RUnlock()

	report := api.IntegrationTestReport{Status: "failed"}
	trace := flow.NewTrace()
	if integration == nil {
		report.Error = "the integration is not in the configuration of this agent yet: try again in a few minutes"
	} else {
		integration.Template = test.Template
		if test.Endpoint != "" {
			integration.Endpoint, integration.TLSFingerprint, integration.Options = test.Endpoint, test.TLSFingerprint, test.Options
		}
		testCtx, cancel := context.WithTimeout(ctx, integrationTestTimeout)
		inventory, err := a.collect(testCtx, *integration, trace)
		cancel()
		if err != nil {
			report.Error = err.Error()
			var untrusted *tlsutil.UntrustedCertificateError
			if errors.As(err, &untrusted) {
				report.PresentedFingerprint, report.Error = untrusted.Fingerprint, "certificate not trusted: "+untrusted.Reason.Error()
			}
		} else {
			report.Status, report.Inventory = "completed", &inventory
		}
	}
	report.Trace = trace
	if err := a.Client.ReportIntegrationTest(ctx, test.ID, report); err != nil && ctx.Err() == nil {
		a.Log.Warn("integration test not reported", "test", test.ID, "error", err)
	}
}

// dueIntegrations returns the integrations to read now and books the attempt.
func (a *Agent) dueIntegrations(now time.Time) []api.Integration {
	a.mu.Lock()
	defer a.mu.Unlock()
	var due []api.Integration
	known := map[string]bool{}
	for _, integration := range a.config.Integrations {
		known[integration.ID] = true
		if integration.CheckAddress && !a.reach[integration.ID].inside {
			continue
		}
		// A system given by name that another site found, or nobody yet: no credential, no reading.
		if integration.CredentialID == "" {
			continue
		}
		if integrationDue(integration, a.integrationAttempts[integration.ID], now) {
			a.integrationAttempts[integration.ID] = now
			due = append(due, integration)
		}
	}
	for id := range a.integrationAttempts {
		if !known[id] {
			delete(a.integrationAttempts, id)
		}
	}
	return due
}

// integrationDue: asked for after the last attempt, or the interval passed
// since the last attempt (since the last run known to ITDoc, after a restart).
func integrationDue(integration api.Integration, attempted, now time.Time) bool {
	interval := time.Duration(integration.IntervalMinutes) * time.Minute
	if interval < minIntegrationInterval {
		interval = defaultIntegrationInterval
	}
	if requested := parseTime(integration.RunRequestedAt); !requested.IsZero() && requested.After(attempted) {
		return true
	}
	last := attempted
	if last.IsZero() {
		last = parseTime(integration.LastRunAt)
	}
	return last.IsZero() || !now.Before(last.Add(interval))
}

func parseTime(value *string) time.Time {
	if value == nil {
		return time.Time{}
	}
	parsed, err := time.Parse(time.RFC3339, *value)
	if err != nil {
		return time.Time{}
	}
	return parsed
}

// ReadIntegration makes one reading: opens the run, reads the system, sends
// the inventory in chunks and completes, or tells ITDoc why it failed.
func (a *Agent) ReadIntegration(ctx context.Context, integration api.Integration) error {
	runID, err := a.Client.StartIntegrationRun(ctx, integration.ID)
	var apiErr *api.Error
	if errors.As(err, &apiErr) && apiErr.Status == http.StatusConflict {
		a.Log.Info("integration already being read", "integration", integration.Name)
		return nil
	}
	if err != nil {
		return fmt.Errorf("run not started: %w", err)
	}

	inventory, err := a.collectIntegration(ctx, integration)
	if err != nil {
		fingerprint, reason := "", err.Error()
		var untrusted *tlsutil.UntrustedCertificateError
		if errors.As(err, &untrusted) {
			// ITDoc shows the fingerprint to compare: the reason stays short.
			fingerprint, reason = untrusted.Fingerprint, "certificate not trusted: "+untrusted.Reason.Error()
		}
		a.Log.Warn("integration read failed", "integration", integration.Name, "error", err)
		if failErr := a.Client.FailIntegrationRun(ctx, runID, reason, fingerprint); failErr != nil {
			return fmt.Errorf("%w (failure not reported: %v)", err, failErr)
		}
		return nil
	}

	for sequence, chunk := range chunkInventory(inventory, integrationChunkSize) {
		if err := a.sendChunk(ctx, runID, sequence, chunk); err != nil {
			_ = a.Client.FailIntegrationRun(ctx, runID, "inventory not sent: "+err.Error(), "")
			return err
		}
	}
	if err := a.Client.CompleteIntegrationRun(ctx, runID); err != nil {
		return err
	}
	a.Log.Info("integration read", "integration", integration.Name, "clusters", len(inventory.Clusters), "hosts", len(inventory.Hosts), "virtual_machines", len(inventory.VirtualMachines), "network_devices", len(inventory.NetworkDevices), "people", len(inventory.People), "devices", len(inventory.Devices), "networks", len(inventory.Networks), "subnets", len(inventory.Subnets))
	return nil
}

func (a *Agent) collectIntegration(ctx context.Context, integration api.Integration) (api.Inventory, error) {
	ctx, cancel := context.WithTimeout(ctx, integrationTimeout)
	defer cancel()
	return a.collect(ctx, integration, nil)
}

func (a *Agent) collect(ctx context.Context, integration api.Integration, trace *flow.Trace) (api.Inventory, error) {
	a.mu.RLock()
	credential, ok := a.credentials[integration.CredentialID]
	a.mu.RUnlock()
	if !ok {
		return api.Inventory{}, errors.New("the credential of the integration cannot be opened by this agent")
	}
	if host := endpointHost(integration.Endpoint); !credential.AllowedAt(host) {
		return api.Inventory{}, fmt.Errorf("the credential of the integration may not be sent to %s: add it to the targets of the credential in ITDoc", host)
	}
	var template flow.Template
	if err := json.Unmarshal(integration.Template, &template); err != nil {
		return api.Inventory{}, fmt.Errorf("the template of the integration cannot be read: %w", err)
	}

	config := flow.Config{Name: integration.Name, Endpoint: integration.Endpoint, Credential: credential, Options: integration.Options, Trace: trace}
	pinned := ""
	if integration.TLSFingerprint != nil {
		pinned = *integration.TLSFingerprint
	}
	switch template.Protocol {
	case "http":
		client, err := tlsutil.ClientFor(integration.Endpoint, pinned, a.RootCAs, integrationRequestTimeout)
		if err != nil {
			return api.Inventory{}, err
		}
		config.HTTP = client
		// A declared host (a sign-in service of the cloud) needs a valid
		// certificate: the pin is the endpoint's only.
		config.HostClient = func(host string) (*http.Client, error) {
			return tlsutil.ClientFor("https://"+host, "", a.RootCAs, integrationRequestTimeout)
		}
	case "ldap":
		config.DialLDAP = func(ctx context.Context) (flow.LDAPSession, error) {
			return directory.Dial(ctx, integration.Endpoint, pinned, a.RootCAs, credential, integrationRequestTimeout)
		}
	case "ssh":
		if !a.IntegrationSSH {
			return api.Inventory{}, errors.New("SSH integrations are turned off on this agent (integration_ssh)")
		}
		address, err := sshAddress(integration.Endpoint)
		if err != nil {
			return api.Inventory{}, err
		}
		config.DialSSH = func(ctx context.Context) (flow.Shell, error) {
			shell, err := collect.DialSSHAddress(ctx, address, credential, a.KnownHosts, integrationRequestTimeout)
			if err != nil {
				return nil, err
			}
			return collect.LocallyAllowed(shell, a.IntegrationSSHCommands), nil
		}
	case "snmp":
		host, port, err := snmpAddress(integration.Endpoint)
		if err != nil {
			return api.Inventory{}, err
		}
		config.DialSNMP = func(ctx context.Context) (flow.SNMPSession, error) {
			session, _, err := collect.DialSNMPTarget(ctx, host, port, credential, 5*time.Second)
			if err != nil {
				return nil, err
			}
			return session, nil
		}
	}
	return flow.Read(ctx, template, config)
}

// sshAddress reads host:port from ssh://host:port, the only form ITDoc sends.
func sshAddress(endpoint string) (string, error) {
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed.Scheme != "ssh" || parsed.Hostname() == "" || parsed.User != nil || (parsed.Path != "" && parsed.Path != "/") {
		return "", fmt.Errorf("not an SSH address: %q", endpoint)
	}
	port := parsed.Port()
	if port == "" {
		port = "22"
	}
	return net.JoinHostPort(parsed.Hostname(), port), nil
}

// snmpAddress reads host and port from snmp://host:port.
func snmpAddress(endpoint string) (string, int, error) {
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed.Scheme != "snmp" || parsed.Hostname() == "" || parsed.User != nil || (parsed.Path != "" && parsed.Path != "/") {
		return "", 0, fmt.Errorf("not an SNMP address: %q", endpoint)
	}
	port := 161
	if parsed.Port() != "" {
		if port, err = strconv.Atoi(parsed.Port()); err != nil {
			return "", 0, fmt.Errorf("not an SNMP address: %q", endpoint)
		}
	}
	return parsed.Hostname(), port, nil
}

// sendChunk retries once: ITDoc replaces a chunk sent twice.
func (a *Agent) sendChunk(ctx context.Context, runID string, sequence int, chunk api.Inventory) error {
	err := a.Client.SendInventoryChunk(ctx, runID, sequence, chunk)
	var apiErr *api.Error
	if err == nil || (errors.As(err, &apiErr) && apiErr.Status < 500) {
		return err
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(5 * time.Second):
	}
	return a.Client.SendInventoryChunk(ctx, runID, sequence, chunk)
}

// chunkInventory splits the inventory in parts of at most size objects,
// clusters first, then hosts, then VMs, so the order of the system stays.
func chunkInventory(inventory api.Inventory, size int) []api.Inventory {
	var chunks []api.Inventory
	current := api.Inventory{}
	flush := func() {
		if current.Size() > 0 {
			chunks = append(chunks, current)
			current = api.Inventory{}
		}
	}
	for _, cluster := range inventory.Clusters {
		if current.Size() == size {
			flush()
		}
		current.Clusters = append(current.Clusters, cluster)
	}
	for _, host := range inventory.Hosts {
		if current.Size() == size {
			flush()
		}
		current.Hosts = append(current.Hosts, host)
	}
	for _, vm := range inventory.VirtualMachines {
		if current.Size() >= size {
			flush()
		}
		current.VirtualMachines = append(current.VirtualMachines, vm)
	}
	for _, person := range inventory.People {
		if current.Size() >= size {
			flush()
		}
		current.People = append(current.People, person)
	}
	for _, device := range inventory.Devices {
		if current.Size() >= size {
			flush()
		}
		current.Devices = append(current.Devices, device)
	}
	for _, network := range inventory.Networks {
		if current.Size() >= size {
			flush()
		}
		current.Networks = append(current.Networks, network)
	}
	for _, subnet := range inventory.Subnets {
		if current.Size() >= size {
			flush()
		}
		current.Subnets = append(current.Subnets, subnet)
	}
	for _, device := range inventory.NetworkDevices {
		if current.Size() > 0 && current.Size()+device.Size() > size {
			flush()
		}
		current.NetworkDevices = append(current.NetworkDevices, device)
	}
	// An empty system sends no chunk: the complete reading still says its objects are gone.
	flush()
	return chunks
}

// endpointHost is the host of an integration endpoint (https://, ldaps://,
// ssh://), or the endpoint itself when it is not a URL.
func endpointHost(endpoint string) string {
	if parsed, err := url.Parse(endpoint); err == nil && parsed.Hostname() != "" {
		return parsed.Hostname()
	}
	return endpoint
}
