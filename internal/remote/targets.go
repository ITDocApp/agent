package remote

import (
	"net/netip"
	"strings"
)

// AllowedAt says whether the credential may be sent to host (a name or an
// address, as the agent is about to dial it). A credential with no allowed
// targets may go anywhere, as before they existed. Entries are an address,
// a network (10.0.0.0/24), a name (vcenter.acme.local) or every name under
// a domain (*.acme.local). Names are compared as written, never resolved:
// a DNS answer must not widen where a password goes. ITDoc checks the same
// rule when the integration or the backup is saved.
func (c Credential) AllowedAt(host string) bool {
	if len(c.AllowedTargets) == 0 {
		return true
	}
	return TargetAllowed(c.AllowedTargets, host)
}

// TargetAllowed matches host against the entries of a credential.
func TargetAllowed(entries []string, host string) bool {
	host = strings.ToLower(strings.TrimSuffix(strings.Trim(strings.TrimSpace(host), "[]"), "."))
	if host == "" {
		return false
	}
	addr, addrErr := netip.ParseAddr(host)
	for _, raw := range entries {
		entry := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
		switch {
		case entry == "":
			continue
		case strings.Contains(entry, "/"):
			if prefix, err := netip.ParsePrefix(entry); err == nil && addrErr == nil && prefix.Contains(addr.Unmap()) {
				return true
			}
		case strings.HasPrefix(entry, "*."):
			if addrErr != nil && strings.HasSuffix(host, entry[1:]) && len(host) > len(entry)-1 {
				return true
			}
		default:
			if ip, err := netip.ParseAddr(entry); err == nil {
				if addrErr == nil && ip.Unmap() == addr.Unmap() {
					return true
				}
				continue
			}
			if entry == host {
				return true
			}
		}
	}
	return false
}

// UsableAt keeps the credentials that may be sent to host, in order.
func UsableAt(credentials []Credential, host string) []Credential {
	usable := make([]Credential, 0, len(credentials))
	for _, credential := range credentials {
		if credential.AllowedAt(host) {
			usable = append(usable, credential)
		}
	}
	return usable
}
