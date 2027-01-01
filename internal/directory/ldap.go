// Package directory reads an LDAP directory (Active Directory) for the
// integrations: TLS only (LDAPS, or StartTLS on 389), a simple bind with
// the credential, paged searches.
package directory

import (
	"context"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-ldap/ldap/v3"

	"github.com/itdocapp/agent/internal/flow"
	"github.com/itdocapp/agent/internal/remote"
	"github.com/itdocapp/agent/internal/tlsutil"
)

const maxEntries = 100_000

// Session is a directory the agent signed in to.
type Session struct {
	conn    *ldap.Conn
	timeout time.Duration
}

// Address checks an LDAP endpoint: ldaps://host[:636] or ldap://host[:389].
// It gives the URL to dial and whether StartTLS must follow.
func Address(endpoint string) (address, hostname string, startTLS bool, err error) {
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed.Hostname() == "" || (parsed.Path != "" && parsed.Path != "/") || parsed.RawQuery != "" || parsed.User != nil {
		return "", "", false, fmt.Errorf("endpoint %q: ldaps://host or ldap://host", endpoint)
	}
	port := parsed.Port()
	switch parsed.Scheme {
	case "ldaps":
		if port == "" {
			port = "636"
		}
	case "ldap":
		if port == "" {
			port = "389"
		}
		startTLS = true
	default:
		return "", "", false, fmt.Errorf("endpoint %q: ldaps://host or ldap://host", endpoint)
	}
	return parsed.Scheme + "://" + net.JoinHostPort(parsed.Hostname(), port), parsed.Hostname(), startTLS, nil
}

// Dial opens the session: TLS first (the certificate valid or pinned),
// then the bind, so the password never travels in clear.
func Dial(ctx context.Context, endpoint, pinned string, roots *x509.CertPool, credential remote.Credential, timeout time.Duration) (*Session, error) {
	address, hostname, startTLS, err := Address(endpoint)
	if err != nil {
		return nil, err
	}
	password := credential.Secret["password"]
	if credential.Username == "" || password == "" {
		// An empty password would be an unauthenticated bind that succeeds.
		return nil, errors.New("the credential needs a user and a password")
	}
	config := tlsutil.ConfigFor(hostname, pinned, roots)
	dialer := &net.Dialer{Timeout: timeout}
	options := []ldap.DialOpt{ldap.DialWithDialer(dialer)}
	if !startTLS {
		options = append(options, ldap.DialWithTLSConfig(config))
	}
	conn, err := ldap.DialURL(address, options...)
	if err != nil {
		return nil, unwrapTLS(err)
	}
	conn.SetTimeout(timeout)
	if startTLS {
		if err := conn.StartTLS(config); err != nil {
			conn.Close()
			return nil, unwrapTLS(err)
		}
	}
	if err := conn.Bind(credential.Username, password); err != nil {
		conn.Close()
		if ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
			return nil, errors.New("access denied: check the user and the password of the credential")
		}
		return nil, fmt.Errorf("bind: %w", err)
	}
	go func() {
		<-ctx.Done()
		conn.Close()
	}()
	return &Session{conn: conn, timeout: timeout}, nil
}

// unwrapTLS keeps an untrusted certificate recognizable for ITDoc.
func unwrapTLS(err error) error {
	var untrusted *tlsutil.UntrustedCertificateError
	if errors.As(err, &untrusted) {
		return untrusted
	}
	return err
}

func (s *Session) Close() error {
	return s.conn.Close()
}

var scopes = map[string]int{"base": ldap.ScopeBaseObject, "one": ldap.ScopeSingleLevel, "sub": ldap.ScopeWholeSubtree}

// Search implements flow.LDAPSession.
func (s *Session) Search(ctx context.Context, search flow.Search) ([]map[string]any, error) {
	scope, ok := scopes[search.Scope]
	if !ok {
		return nil, fmt.Errorf("unknown scope %q", search.Scope)
	}
	if _, err := ldap.CompileFilter(search.Filter); err != nil {
		return nil, fmt.Errorf("filter: %w", err)
	}
	base := search.Base
	if base == "" {
		var err error
		if base, err = s.defaultNamingContext(); err != nil {
			return nil, err
		}
	}
	request := ldap.NewSearchRequest(base, scope, ldap.NeverDerefAliases, 0, int(s.timeout/time.Second), false,
		search.Filter, search.Attributes, nil)
	result, err := s.conn.SearchWithPaging(request, uint32(search.PageSize))
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("search: %w", err)
	}
	if len(result.Entries) > maxEntries {
		return nil, fmt.Errorf("more than %d entries", maxEntries)
	}
	entries := make([]map[string]any, 0, len(result.Entries))
	for _, entry := range result.Entries {
		entries = append(entries, Entry(entry))
	}
	return entries, nil
}

func (s *Session) defaultNamingContext() (string, error) {
	request := ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, int(s.timeout/time.Second), false,
		"(objectClass=*)", []string{"defaultNamingContext"}, nil)
	result, err := s.conn.Search(request)
	if err != nil || len(result.Entries) == 0 {
		return "", errors.New("the directory gives no default naming context: set the base DN")
	}
	base := result.Entries[0].GetAttributeValue("defaultNamingContext")
	if base == "" {
		return "", errors.New("the directory gives no default naming context: set the base DN")
	}
	return base, nil
}

// Entry is an entry as data: dn, then each attribute as a text, or a list
// of texts when it has more values. The identifiers come as text; other
// binary values (a photo) are left out.
func Entry(entry *ldap.Entry) map[string]any {
	object := map[string]any{"dn": entry.DN}
	for _, attribute := range entry.Attributes {
		var values []any
		for _, raw := range attribute.ByteValues {
			switch strings.ToLower(attribute.Name) {
			case "objectsid":
				if sid := SIDText(raw); sid != "" {
					values = append(values, sid)
				}
			case "objectguid":
				if guid := flow.GUIDText(raw); guid != "" {
					values = append(values, guid)
				}
			default:
				if utf8.Valid(raw) {
					values = append(values, string(raw))
				}
			}
		}
		switch len(values) {
		case 0:
		case 1:
			object[attribute.Name] = values[0]
		default:
			object[attribute.Name] = values
		}
	}
	return object
}

// SIDText is a security identifier as text: S-1-5-21-…-1104.
func SIDText(raw []byte) string {
	if len(raw) < 8 || int(raw[1])*4+8 != len(raw) {
		return ""
	}
	authority := uint64(0)
	for _, b := range raw[2:8] {
		authority = authority<<8 | uint64(b)
	}
	parts := []string{"S", strconv.Itoa(int(raw[0])), strconv.FormatUint(authority, 10)}
	for i := 0; i < int(raw[1]); i++ {
		parts = append(parts, strconv.FormatUint(uint64(binary.LittleEndian.Uint32(raw[8+i*4:])), 10))
	}
	return strings.Join(parts, "-")
}
