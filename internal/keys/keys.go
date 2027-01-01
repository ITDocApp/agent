// Package keys holds the X25519 key pair of the installation. ITDoc
// seals device credentials to the public key; only this agent can open them.
package keys

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/nacl/box"

	"github.com/itdocapp/agent/internal/secure"
)

const fileName = "agent.key"

// Pair is the agent's key pair.
type Pair struct {
	public  [32]byte
	private [32]byte
}

// LoadOrCreate reads the key from the data directory, or creates it the first time.
// The private key never leaves this file (mode 0600).
func LoadOrCreate(dataDir string) (*Pair, bool, error) {
	path := filepath.Join(dataDir, fileName)
	raw, err := os.ReadFile(path)
	if err == nil {
		pair, err := decode(strings.TrimSpace(string(raw)))
		return pair, false, err
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, false, err
	}

	public, private, err := box.GenerateKey(rand.Reader)
	if err != nil {
		return nil, false, err
	}
	pair := &Pair{public: *public, private: *private}
	// Private before the key is written: on Windows the folder would
	// otherwise let every local user read it.
	if err := secure.Dir(dataDir); err != nil {
		return nil, false, err
	}
	encoded := base64.StdEncoding.EncodeToString(append(pair.private[:], pair.public[:]...))
	if err := os.WriteFile(path, []byte(encoded+"\n"), 0o600); err != nil {
		return nil, false, err
	}
	return pair, true, nil
}

func decode(encoded string) (*Pair, error) {
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(raw) != 64 {
		return nil, errors.New("agent key file is damaged: delete it and reset the key in ITDoc")
	}
	pair := &Pair{}
	copy(pair.private[:], raw[:32])
	copy(pair.public[:], raw[32:])
	return pair, nil
}

// PublicKey in base64, as the register endpoint wants it.
func (p *Pair) PublicKey() string {
	return base64.StdEncoding.EncodeToString(p.public[:])
}

// Fingerprint as ITDoc shows it ("ab12:cd34:…"), to compare the two sides.
func (p *Pair) Fingerprint() string {
	sum := sha256.Sum256(p.public[:])
	hexed := hex.EncodeToString(sum[:])[:32]
	parts := make([]string, 0, 8)
	for i := 0; i < len(hexed); i += 4 {
		parts = append(parts, hexed[i:i+4])
	}
	return strings.Join(parts, ":")
}

// Open decrypts a sealed box (libsodium crypto_box_seal) addressed to this agent.
func (p *Pair) Open(sealed string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(sealed)
	if err != nil {
		return nil, fmt.Errorf("sealed value: %w", err)
	}
	plain, ok := box.OpenAnonymous(nil, raw, &p.public, &p.private)
	if !ok {
		return nil, errors.New("sealed value cannot be opened with this agent's key")
	}
	return plain, nil
}
