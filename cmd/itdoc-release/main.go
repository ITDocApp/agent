// Command itdoc-release creates the release key and signs the release
// manifest that the platform relays to the agents (ITDOC_AGENT_RELEASE_MANIFEST_URL).
//
//	itdoc-release keygen -out release.key                     prints the public key to build with
//	itdoc-release sign -key release.key -version 1.2.0 \
//	    -base-url https://downloads.example.com/itdoc-agent/1.2.0/ \
//	    -manifest manifest.json -channel stable dist/itdoc-agent_*
//
// Binaries are named itdoc-agent_<os>_<arch>[.exe]. The private key never
// goes on the platform: only the signed manifest and the binaries are published.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/itdocapp/agent/internal/updater"
)

type artifact struct {
	URL       string `json:"url"`
	SHA256    string `json:"sha256"`
	Signature string `json:"signature"`
}

type channel struct {
	Version   string              `json:"version"`
	Artifacts map[string]artifact `json:"artifacts"`
}

type manifest struct {
	Channels map[string]channel `json:"channels"`
}

var binaryName = regexp.MustCompile(`^itdoc-agent_(linux|windows|darwin)_(amd64|arm64|arm|386)(\.exe)?$`)

func main() {
	if len(os.Args) < 2 {
		fail(errors.New("usage: itdoc-release keygen|sign …"))
	}
	var err error
	switch os.Args[1] {
	case "keygen":
		err = keygen(os.Args[2:])
	case "sign":
		err = sign(os.Args[2:])
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		fail(err)
	}
}

func keygen(args []string) error {
	set := flag.NewFlagSet("keygen", flag.ExitOnError)
	out := set.String("out", "release.key", "private key file to create")
	_ = set.Parse(args)
	if _, err := os.Stat(*out); err == nil {
		return fmt.Errorf("%s exists: never overwrite a release key", *out)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	if err := os.WriteFile(*out, []byte(base64.StdEncoding.EncodeToString(private)+"\n"), 0o600); err != nil {
		return err
	}
	fmt.Println("private key:", *out, "(keep it offline)")
	fmt.Println("public key (RELEASE_PUBLIC_KEY):", base64.StdEncoding.EncodeToString(public))
	return nil
}

func sign(args []string) error {
	set := flag.NewFlagSet("sign", flag.ExitOnError)
	keyFile := set.String("key", "release.key", "private key file")
	version := set.String("version", "", "version of the binaries (1.2.0)")
	baseURL := set.String("base-url", "", "https URL the binaries are published under")
	manifestFile := set.String("manifest", "manifest.json", "manifest to create or update")
	channelName := set.String("channel", "stable", "stable or beta")
	_ = set.Parse(args)

	if *version == "" || !strings.HasPrefix(*baseURL, "https://") {
		return errors.New("-version and an https -base-url are required")
	}
	raw, err := os.ReadFile(*keyFile)
	if err != nil {
		return err
	}
	keyBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(keyBytes) != ed25519.PrivateKeySize {
		return errors.New("not an Ed25519 private key")
	}
	private := ed25519.PrivateKey(keyBytes)

	current := manifest{Channels: map[string]channel{}}
	if existing, err := os.ReadFile(*manifestFile); err == nil {
		if err := json.Unmarshal(existing, &current); err != nil {
			return fmt.Errorf("%s: %w", *manifestFile, err)
		}
		if current.Channels == nil {
			current.Channels = map[string]channel{}
		}
	}
	entry := channel{Version: strings.TrimPrefix(*version, "v"), Artifacts: map[string]artifact{}}

	for _, path := range set.Args() {
		match := binaryName.FindStringSubmatch(filepath.Base(path))
		if match == nil {
			return fmt.Errorf("%s: name it itdoc-agent_<os>_<arch>[.exe]", path)
		}
		sum, err := hashFile(path)
		if err != nil {
			return err
		}
		message := updater.SignedMessage(entry.Version, match[1], match[2], sum)
		entry.Artifacts[match[1]+"/"+match[2]] = artifact{
			URL:       strings.TrimRight(*baseURL, "/") + "/" + filepath.Base(path),
			SHA256:    sum,
			Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(private, message)),
		}
		fmt.Println("signed", filepath.Base(path))
	}
	if len(entry.Artifacts) == 0 {
		return errors.New("no binaries given")
	}
	current.Channels[*channelName] = entry

	out, err := json.MarshalIndent(current, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(*manifestFile, append(out, '\n'), 0o644)
}

func hashFile(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "itdoc-release:", err)
	os.Exit(1)
}
