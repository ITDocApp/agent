package tlsutil

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// UntrustedCertificateError: the system showed a certificate no authority
// vouches for and no administrator trusted. The fingerprint goes to
// ITDoc, where an administrator compares it with the system's and accepts it.
type UntrustedCertificateError struct {
	Fingerprint string
	Reason      error
}

func (e *UntrustedCertificateError) Error() string {
	return fmt.Sprintf("certificate not trusted (SHA-256 %s): %v", e.Fingerprint, e.Reason)
}

// Fingerprint is the SHA-256 of a certificate, as uppercase pairs separated by colons.
func Fingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(parts, ":")
}

// ClientFor builds the HTTP client of one management system:
//
//   - the certificate is valid for the host under roots, or it is exactly
//     the one pinned (an administrator compared and accepted it);
//   - requests go only to the endpoint's host and port: no redirect is
//     followed, so a tampered answer cannot send the credential elsewhere.
func ClientFor(endpoint, pinned string, roots *x509.CertPool, timeout time.Duration) (*http.Client, error) {
	base, err := url.Parse(endpoint)
	if err != nil || base.Scheme != "https" || base.Hostname() == "" {
		return nil, fmt.Errorf("endpoint %q: only https addresses", endpoint)
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.TLSClientConfig = ConfigFor(base.Hostname(), pinned, roots)

	host := canonicalHost(base)
	return &http.Client{
		Timeout:   timeout,
		Transport: onlyHost{host: host, next: transport},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, nil
}

// ConfigFor is the TLS configuration of one system, for HTTPS and LDAPS
// alike: the certificate is valid for the host under roots, or it is
// exactly the one pinned. Without a pin only a valid certificate passes.
func ConfigFor(hostname, pinned string, roots *x509.CertPool) *tls.Config {
	pinned = strings.ToUpper(strings.TrimSpace(pinned))
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: hostname,
		// The standard verification is replaced, not dropped: VerifyConnection
		// verifies the chain itself, then accepts the pinned certificate only.
		InsecureSkipVerify: true, //nolint:gosec
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 {
				return errors.New("no certificate")
			}
			leaf := state.PeerCertificates[0]
			fingerprint := Fingerprint(leaf)
			if pinned != "" && fingerprint == pinned {
				return nil
			}
			intermediates := x509.NewCertPool()
			for _, cert := range state.PeerCertificates[1:] {
				intermediates.AddCert(cert)
			}
			_, verr := leaf.Verify(x509.VerifyOptions{DNSName: hostname, Roots: roots, Intermediates: intermediates})
			if verr == nil {
				return nil
			}
			return &UntrustedCertificateError{Fingerprint: fingerprint, Reason: verr}
		},
	}
}

// onlyHost refuses any request to another host than the configured one.
type onlyHost struct {
	host string
	next http.RoundTripper
}

func (o onlyHost) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.URL.Scheme != "https" || canonicalHost(request.URL) != o.host {
		return nil, fmt.Errorf("request to %s refused: only %s", request.URL.Host, o.host)
	}
	return o.next.RoundTrip(request)
}

func canonicalHost(u *url.URL) string {
	port := u.Port()
	if port == "" {
		port = "443"
	}
	return net.JoinHostPort(strings.ToLower(u.Hostname()), port)
}
