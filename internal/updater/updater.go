package updater

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/itdocapp/agent/internal/api"
	"github.com/itdocapp/agent/internal/version"
)

// ErrRestart: the new binary is in place; the process must exit so the
// service manager starts it.
var ErrRestart = errors.New("updated: restart required")

// maxBinary bounds the download.
const maxBinary = 200 << 20

// Source offers releases (the API client).
type Source interface {
	Update(ctx context.Context) (api.Release, error)
}

// Updater checks, downloads, verifies and swaps the executable.
type Updater struct {
	Source     Source
	PublicKey  string
	Executable string // path of the running binary
	HTTP       *http.Client
	Log        *slog.Logger
}

// Disabled says why updates are off, "" when they are on.
func Disabled(publicKey string) string {
	if publicKey == "" {
		return "this build has no release key"
	}
	if InContainer() {
		return "running in a container: update the image instead"
	}
	return ""
}

// InContainer recognizes Docker/Podman/Kubernetes.
func InContainer() bool {
	if os.Getenv("ITDOC_IN_CONTAINER") == "1" || os.Getenv("KUBERNETES_SERVICE_HOST") != "" {
		return true
	}
	for _, marker := range []string{"/.dockerenv", "/run/.containerenv"} {
		if _, err := os.Stat(marker); err == nil {
			return true
		}
	}
	return false
}

// Check installs the offered release, if any; ErrRestart means it did.
func (u *Updater) Check(ctx context.Context) error {
	release, err := u.Source.Update(ctx)
	if err != nil {
		return err
	}
	if !release.Available || !Newer(release.Version, version.Version) {
		return nil
	}
	if !strings.HasPrefix(release.URL, "https://") {
		return fmt.Errorf("release %s: download URL is not https", release.Version)
	}
	message := SignedMessage(release.Version, version.OS(), version.Arch(), release.SHA256)
	if err := Verify(u.PublicKey, release.Signature, message); err != nil {
		return fmt.Errorf("release %s refused: %w", release.Version, err)
	}

	u.log().Info("installing agent update", "from", version.Version, "to", release.Version)
	staged, err := u.download(ctx, release)
	if err != nil {
		return err
	}
	if err := swap(u.Executable, staged); err != nil {
		os.Remove(staged)
		return err
	}
	return ErrRestart
}

func (u *Updater) download(ctx context.Context, release api.Release) (string, error) {
	client := u.HTTP
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Minute}
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, release.URL, nil)
	if err != nil {
		return "", err
	}
	response, err := client.Do(request)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download %s: %s", release.URL, response.Status)
	}

	// Next to the executable, so the final rename stays on the same volume.
	file, err := os.CreateTemp(filepath.Dir(u.Executable), ".itdoc-agent-update-*")
	if err != nil {
		return "", err
	}
	hash := sha256.New()
	written, err := io.Copy(io.MultiWriter(file, hash), io.LimitReader(response.Body, maxBinary+1))
	closeErr := file.Close()
	if err == nil {
		err = closeErr
	}
	if err == nil && written > maxBinary {
		err = errors.New("download larger than allowed")
	}
	if err == nil && !strings.EqualFold(hex.EncodeToString(hash.Sum(nil)), release.SHA256) {
		err = errors.New("downloaded file does not match the signed hash")
	}
	if err != nil {
		os.Remove(file.Name())
		return "", err
	}
	if err := os.Chmod(file.Name(), 0o755); err != nil {
		os.Remove(file.Name())
		return "", err
	}
	return file.Name(), nil
}

// swap puts the new binary in place. Windows cannot overwrite a running
// executable but can rename it: the old one is kept as .old until the next start.
func swap(executable, staged string) error {
	if runtime.GOOS == "windows" {
		old := executable + ".old"
		_ = os.Remove(old)
		if err := os.Rename(executable, old); err != nil {
			return err
		}
		if err := os.Rename(staged, executable); err != nil {
			_ = os.Rename(old, executable)
			return err
		}
		return nil
	}
	return os.Rename(staged, executable)
}

// CleanUp removes what a previous update left behind.
func CleanUp(executable string) {
	_ = os.Remove(executable + ".old")
	matches, _ := filepath.Glob(filepath.Join(filepath.Dir(executable), ".itdoc-agent-update-*"))
	for _, match := range matches {
		_ = os.Remove(match)
	}
}

func (u *Updater) log() *slog.Logger {
	if u.Log != nil {
		return u.Log
	}
	return slog.Default()
}
