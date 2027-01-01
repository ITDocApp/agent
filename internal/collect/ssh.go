package collect

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/itdocapp/agent/internal/remote"
)

// maxOutput bounds what one command may return.
const maxOutput = 1 << 20

// ErrCommandNotAllowed: the template asked for something that is not a read command.
var ErrCommandNotAllowed = errors.New("command not allowed")

// readPrefixes are the only commands the agent runs, whatever ITDoc
// sends: a compromised ITDoc account cannot reconfigure a switch through it.
var readPrefixes = []string{"show ", "display ", "get ", "dis "}

// AllowedCommand checks a command against the local allowlist.
func AllowedCommand(command string) bool {
	command = strings.TrimSpace(command)
	if command == "" || len(command) > 200 || strings.ContainsAny(command, ";|&`$<>\r\n\\") {
		return false
	}
	lower := strings.ToLower(command)
	for _, prefix := range readPrefixes {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	// RouterOS: "/system routerboard print", optionally "print detail" or "print terse".
	fields := strings.Fields(lower)
	if strings.HasPrefix(lower, "/") && len(fields) >= 2 {
		last := fields[len(fields)-1]
		if last == "print" || (fields[len(fields)-2] == "print" && (last == "detail" || last == "terse")) {
			return true
		}
	}
	return false
}

// KnownHosts pins the host key of each device the first time (trust on first use).
type KnownHosts struct {
	path string
	mu   sync.Mutex
}

func NewKnownHosts(dataDir string) *KnownHosts {
	return &KnownHosts{path: filepath.Join(dataDir, "known_hosts")}
}

func (k *KnownHosts) callback(hostname string, remoteAddr net.Addr, key ssh.PublicKey) error {
	k.mu.Lock()
	defer k.mu.Unlock()

	if _, err := os.Stat(k.path); errors.Is(err, os.ErrNotExist) {
		if err := os.WriteFile(k.path, nil, 0o600); err != nil {
			return err
		}
	}
	check, err := knownhosts.New(k.path)
	if err != nil {
		return err
	}
	err = check(hostname, remoteAddr, key)
	var keyErr *knownhosts.KeyError
	if errors.As(err, &keyErr) && len(keyErr.Want) == 0 {
		file, err := os.OpenFile(k.path, os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		defer file.Close()
		_, err = fmt.Fprintln(file, knownhosts.Line([]string{knownhosts.Normalize(hostname)}, key))
		return err
	}
	if errors.As(err, &keyErr) {
		return fmt.Errorf("host key of %s changed: remove its line from %s if the device was replaced", hostname, k.path)
	}
	return err
}

// exportCommands are the commands that read a whole configuration, one per
// backup driver. They are fixed here; nothing received from ITDoc can
// add or change one.
var exportCommands = map[string]string{
	"cisco_ios": "show running-config",
	"aruba":     "show running-config",
	"routeros":  "/export hide-sensitive",
	"fortigate": "show",
	"opnsense":  "cat /conf/config.xml",
}

// maxExport bounds a configuration read.
const maxExport = 8 << 20

// ExportCommand returns the fixed command of a backup driver.
func ExportCommand(driver string) (string, bool) {
	command, ok := exportCommands[driver]
	return command, ok
}

// SSH is an open SSH connection to one device; outputs are cached per command.
type SSH struct {
	client  *ssh.Client
	timeout time.Duration
	outputs map[string]string
}

// DialSSH connects with password, keyboard-interactive or private key.
func DialSSH(ctx context.Context, addr netip.Addr, credential remote.Credential, known *KnownHosts, timeout time.Duration) (*SSH, error) {
	return DialSSHAddress(ctx, net.JoinHostPort(addr.String(), strconv.Itoa(credential.Port(22))), credential, known, timeout)
}

// DialSSHAddress connects to host:port, the host key pinned on first use
// like for devices.
func DialSSHAddress(ctx context.Context, address string, credential remote.Credential, known *KnownHosts, timeout time.Duration) (*SSH, error) {
	if credential.Kind != "ssh" {
		return nil, fmt.Errorf("not an SSH credential: %s", credential.Kind)
	}
	var methods []ssh.AuthMethod
	if key := credential.Secret["private_key"]; key != "" {
		var signer ssh.Signer
		var err error
		if passphrase := credential.Secret["passphrase"]; passphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(key), []byte(passphrase))
		} else {
			signer, err = ssh.ParsePrivateKey([]byte(key))
		}
		if err != nil {
			return nil, fmt.Errorf("ssh private key: %w", err)
		}
		methods = append(methods, ssh.PublicKeys(signer))
	}
	if password := credential.Secret["password"]; password != "" {
		methods = append(methods, ssh.Password(password), ssh.KeyboardInteractive(func(_, _ string, questions []string, _ []bool) ([]string, error) {
			answers := make([]string, len(questions))
			for i := range answers {
				answers[i] = password
			}
			return answers, nil
		}))
	}
	if len(methods) == 0 {
		return nil, errors.New("ssh: no password or key")
	}

	config := &ssh.ClientConfig{
		User:            credential.Username,
		Auth:            methods,
		HostKeyCallback: known.callback,
		Timeout:         timeout,
	}
	// Network devices often only speak older algorithms: allowed after the modern ones.
	config.SetDefaults()
	config.KeyExchanges = append(config.KeyExchanges, "diffie-hellman-group14-sha1", "diffie-hellman-group1-sha1", "diffie-hellman-group-exchange-sha1")
	config.Ciphers = append(config.Ciphers, "aes128-cbc", "3des-cbc")
	config.HostKeyAlgorithms = []string{
		ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521,
		ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA, ssh.KeyAlgoDSA, //nolint:staticcheck // old switches
	}

	dialer := net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	sshConn, channels, requests, err := ssh.NewClientConn(conn, address, config)
	if err != nil {
		conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return &SSH{client: ssh.NewClient(sshConn, channels, requests), timeout: timeout, outputs: map[string]string{}}, nil
}

func (s *SSH) Close() { _ = s.client.Close() }

// Run executes a read command (checked against the allowlist) and returns its output.
func (s *SSH) Run(ctx context.Context, command string) (string, error) {
	command = strings.TrimSpace(command)
	if !AllowedCommand(command) {
		return "", fmt.Errorf("%w: %q", ErrCommandNotAllowed, command)
	}
	if output, ok := s.outputs[command]; ok {
		return output, nil
	}
	text, _, err := s.exec(ctx, command, maxOutput)
	// Some devices end read commands with a non-zero status: the output counts.
	if err != nil && text == "" {
		return "", err
	}
	s.outputs[command] = text
	return text, nil
}

// RunApproved executes a command an ITDoc administrator approved
// for integration templates. It must succeed: an error message is not data.
func (s *SSH) RunApproved(ctx context.Context, command string) (string, error) {
	command = strings.TrimSpace(command)
	if command == "" || len(command) > 1000 || strings.ContainsAny(command, "\r\n\x00") {
		return "", fmt.Errorf("%w: %q", ErrCommandNotAllowed, command)
	}
	text, truncated, err := s.exec(ctx, command, maxOutput)
	if err == nil && truncated {
		err = fmt.Errorf("ssh %q: output larger than %d bytes", command, maxOutput)
	}
	if err != nil {
		return "", err
	}
	return text, nil
}

// Export reads the whole configuration with the driver's fixed command.
func (s *SSH) Export(ctx context.Context, driver string) (string, error) {
	command, ok := ExportCommand(driver)
	if !ok {
		return "", fmt.Errorf("%w: unknown backup driver %q", ErrCommandNotAllowed, driver)
	}
	// A configuration must come from a successful command: an error message is not a version.
	text, truncated, err := s.exec(ctx, command, maxExport)
	if err == nil && truncated {
		err = fmt.Errorf("ssh %q: configuration larger than %d bytes", command, maxExport)
	}
	if err != nil {
		return "", err
	}
	return text, nil
}

// exec runs one command; the output is cut at limit bytes (truncated = true).
func (s *SSH) exec(ctx context.Context, command string, limit int) (string, bool, error) {
	session, err := s.client.NewSession()
	if err != nil {
		return "", false, err
	}
	defer session.Close()

	output := limitedBuffer{max: limit}
	session.Stdout = &output
	session.Stderr = &output
	done := make(chan error, 1)
	go func() { done <- session.Run(command) }()

	timeout := s.timeout * 3
	select {
	case err = <-done:
	case <-time.After(timeout):
		err = fmt.Errorf("ssh %q: timed out", command)
	case <-ctx.Done():
		err = ctx.Err()
	}
	output.mu.Lock()
	truncated := output.truncated
	output.mu.Unlock()
	return output.String(), truncated, err
}

// limitedBuffer collects stdout and stderr up to a size. The buffer is a
// field, not embedded: an embedded bytes.Buffer would give io.Copy its
// ReadFrom, which skips the lock and the limit, and the two streams copied
// at once then lose output.
type limitedBuffer struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	max       int
	truncated bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	limit := b.max
	if limit <= 0 {
		limit = maxOutput
	}
	room := limit - b.buf.Len()
	switch {
	case room <= 0:
		b.truncated = b.truncated || len(p) > 0
	case len(p) > room:
		b.buf.Write(p[:room])
		b.truncated = true
	default:
		b.buf.Write(p)
	}
	return len(p), nil
}

func (b *limitedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// shellRunner is what an SSH integration step needs of a connection.
type shellRunner interface {
	RunApproved(ctx context.Context, command string) (string, error)
	Close()
}

// LocallyAllowed narrows a connection to the commands listed in the
// agent's own configuration; with an empty list it changes nothing.
func LocallyAllowed(shell shellRunner, commands []string) shellRunner {
	if len(commands) == 0 {
		return shell
	}
	return localAllowlist{shell: shell, commands: commands}
}

type localAllowlist struct {
	shell    shellRunner
	commands []string
}

func (l localAllowlist) RunApproved(ctx context.Context, command string) (string, error) {
	if !AllowedLocally(command, l.commands) {
		return "", fmt.Errorf("%w: %q is not in integration_ssh_commands of this agent", ErrCommandNotAllowed, strings.TrimSpace(command))
	}
	return l.shell.RunApproved(ctx, command)
}

func (l localAllowlist) Close() { l.shell.Close() }

// AllowedLocally: the command is one of the entries, or starts with an
// entry ending in "*" and chains nothing after it.
func AllowedLocally(command string, commands []string) bool {
	command = strings.TrimSpace(command)
	for _, entry := range commands {
		entry = strings.TrimSpace(entry)
		if prefix, ok := strings.CutSuffix(entry, "*"); ok {
			if prefix != "" && strings.HasPrefix(command, prefix) && !strings.ContainsAny(command[len(prefix):], ";|&`$<>\r\n") {
				return true
			}
			continue
		}
		if entry != "" && command == entry {
			return true
		}
	}
	return false
}
