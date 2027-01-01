//go:build !windows

package secure

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPrepareClosesAnOpenFolderAndFile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "agent.json")
	if err := os.WriteFile(file, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := Prepare(dir, file); err != nil {
		t.Fatal(err)
	}
	if who := Exposed(dir); who != "" {
		t.Fatalf("folder: %s", who)
	}
	if who := Exposed(file); who != "" {
		t.Fatalf("file: %s", who)
	}
}
