// Package version holds the values stamped into the binary at build time.
package version

import "runtime"

// Set with -ldflags "-X github.com/itdocapp/agent/internal/version.Version=1.2.0 ...".
var (
	// Version of this build, semantic ("1.2.0"). "0.0.0-dev" for local builds.
	Version = "0.0.0-dev"
	// ReleasePublicKey is the base64 Ed25519 key that signs releases.
	// Empty: the agent never installs an update.
	ReleasePublicKey = ""
)

// OS and Arch as the platform expects them ("windows", "amd64").
func OS() string   { return runtime.GOOS }
func Arch() string { return runtime.GOARCH }
