package backup

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"testing"
	"time"

	"github.com/itdocapp/agent/internal/api"
	"github.com/itdocapp/agent/internal/remote"
)

type fakeReporter struct{ reports []api.ConfigBackupReport }

func (f *fakeReporter) ConfigBackup(_ context.Context, report api.ConfigBackupReport) (api.ConfigBackupResult, error) {
	f.reports = append(f.reports, report)
	return api.ConfigBackupResult{Changed: report.ContentBase64 != ""}, nil
}

func newRunner(read Reader) (*Runner, *fakeReporter) {
	reporter := &fakeReporter{}
	runner := &Runner{Reporter: reporter, Read: read, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	runner.Set(nil, nil)
	return runner, reporter
}

func TestBackupSendsMaskedContentThenOnlyTheHash(t *testing.T) {
	runner, reporter := newRunner(func(_ context.Context, addr netip.Addr, credential remote.Credential, driver string) (string, error) {
		if addr.String() != "192.168.10.2" || credential.Username != "backup" || driver != "cisco_ios" {
			t.Fatalf("unexpected read: %s %s %s", addr, credential.Username, driver)
		}
		return "Building configuration...\r\nhostname sw1\r\nenable secret 9 $9$x\r\nend\r\n", nil
	})
	target := api.ConfigBackup{TargetID: "t1", Host: "192.168.10.2", Driver: "cisco_ios", CredentialID: "c1", IntervalMinutes: 1440, MaskSecrets: true}
	runner.Set([]api.ConfigBackup{target}, map[string]remote.Credential{"c1": {ID: "c1", Kind: "ssh", Username: "backup"}})

	runner.Backup(context.Background(), target)
	first := reporter.reports[0]
	content, _ := base64.StdEncoding.DecodeString(first.ContentBase64)
	if first.Status != "ok" || string(content) != "hostname sw1\nenable secret 9 "+Masked+"\nend\n" {
		t.Fatalf("unexpected report: %+v %q", first, content)
	}
	sum := sha256.Sum256(content)
	if first.SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatal("hash does not match the content")
	}

	target.LastSHA256 = &first.SHA256
	runner.Backup(context.Background(), target)
	if second := reporter.reports[1]; second.ContentBase64 != "" || second.SHA256 != first.SHA256 {
		t.Fatalf("unchanged configuration sent again: %+v", second)
	}
}

func TestBackupReportsFailures(t *testing.T) {
	runner, reporter := newRunner(func(context.Context, netip.Addr, remote.Credential, string) (string, error) {
		return "", errors.New("ssh: handshake failed")
	})
	runner.Backup(context.Background(), api.ConfigBackup{TargetID: "t1", Host: "10.0.0.1", Driver: "cisco_ios", CredentialID: "missing"})
	runner.Set(nil, map[string]remote.Credential{"c1": {Kind: "ssh"}})
	runner.Backup(context.Background(), api.ConfigBackup{TargetID: "t2", Host: "10.0.0.1", Driver: "telnet_router", CredentialID: "c1"})
	runner.Backup(context.Background(), api.ConfigBackup{TargetID: "t3", Host: "10.0.0.1", Driver: "aruba", CredentialID: "c1"})

	want := []string{"credential not available to this agent", `driver "telnet_router" not supported by this agent version`, "ssh: handshake failed"}
	for i, report := range reporter.reports {
		if report.Status != "failed" || report.Error != want[i] || report.ContentBase64 != "" {
			t.Fatalf("report %d: %+v", i, report)
		}
	}
}

func TestDueFollowsIntervalAndRunRequests(t *testing.T) {
	runner, _ := newRunner(func(context.Context, netip.Addr, remote.Credential, string) (string, error) { return "x", nil })
	target := api.ConfigBackup{TargetID: "t1", Host: "10.0.0.1", Driver: "aruba", CredentialID: "c1", IntervalMinutes: 60}
	runner.Set([]api.ConfigBackup{target}, map[string]remote.Credential{"c1": {Kind: "ssh"}})

	now := time.Now()
	if len(runner.Due(now)) != 1 {
		t.Fatal("a new device must be read at once")
	}
	runner.Backup(context.Background(), target)
	if len(runner.Due(now.Add(time.Minute))) != 0 {
		t.Fatal("read again before the interval")
	}
	if len(runner.Due(now.Add(61*time.Minute))) != 1 {
		t.Fatal("not read after the interval")
	}

	requested := "2026-11-13T08:00:00+00:00"
	target.RunRequestedAt = &requested
	runner.Set([]api.ConfigBackup{target}, map[string]remote.Credential{"c1": {Kind: "ssh"}})
	if len(runner.Due(now.Add(time.Minute))) != 1 {
		t.Fatal("run now ignored")
	}
	runner.Backup(context.Background(), target)
	if len(runner.Due(now.Add(2*time.Minute))) != 0 {
		t.Fatal("the same run request served twice")
	}
}
