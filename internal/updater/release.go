// Package updater installs new agent releases offered by ITDoc, only
// when they carry a valid Ed25519 signature of the ITDoc release key.
package updater

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// SignedMessage is what the release key signs for one binary: the version
// and platform are bound to the hash, so an old signed binary cannot be
// offered as a newer one or for another platform.
func SignedMessage(version, osName, arch, sha256Hex string) []byte {
	return []byte(fmt.Sprintf("itdoc-agent\n%s\n%s/%s\n%s", strings.TrimPrefix(version, "v"), osName, arch, strings.ToLower(sha256Hex)))
}

// Verify checks a base64 signature with the base64 public key.
func Verify(publicKey, signature string, message []byte) error {
	key, err := base64.StdEncoding.DecodeString(publicKey)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return errors.New("release public key is not valid")
	}
	sig, err := base64.StdEncoding.DecodeString(signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("release signature is not valid")
	}
	if !ed25519.Verify(ed25519.PublicKey(key), message, sig) {
		return errors.New("release signature does not match")
	}
	return nil
}

// Newer compares semantic versions ("1.10.0" > "1.9.3"); pre-releases sort before releases.
func Newer(candidate, current string) bool {
	a, aPre := parse(candidate)
	b, bPre := parse(current)
	for i := 0; i < 3; i++ {
		if a[i] != b[i] {
			return a[i] > b[i]
		}
	}
	if aPre == bPre {
		return false
	}
	if aPre == "" || bPre == "" {
		return aPre == ""
	}
	return aPre > bPre
}

func parse(version string) ([3]int, string) {
	version = strings.TrimPrefix(strings.TrimSpace(version), "v")
	version, _, _ = strings.Cut(version, "+")
	core, pre, _ := strings.Cut(version, "-")
	var out [3]int
	for i, part := range strings.SplitN(core, ".", 3) {
		out[i], _ = strconv.Atoi(part)
	}
	return out, pre
}
