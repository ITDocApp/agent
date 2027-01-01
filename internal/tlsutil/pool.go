// Package tlsutil holds the certificate authorities the agent trusts and
// the TLS client used on management systems: verified, or pinned by an
// administrator, never "skip verification".
package tlsutil

import (
	"crypto/x509"
	"errors"
	"fmt"
	"os"
)

// LoadPool returns the system authorities plus the ones of caBundle (an
// internal PKI); nil when caBundle is empty, meaning the system ones.
func LoadPool(caBundle string) (*x509.CertPool, error) {
	if caBundle == "" {
		return nil, nil
	}
	pem, err := os.ReadFile(caBundle)
	if err != nil {
		return nil, fmt.Errorf("ca_bundle: %w", err)
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("ca_bundle: no certificate found")
	}
	return pool, nil
}
