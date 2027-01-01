// Package collect reads details from network devices (serial, model,
// firmware, switch ports) over SNMP and SSH, following the collection
// templates configured in ITDoc.
package collect

import (
	"context"
	"log/slog"
	"net/netip"
	"time"
	"unicode/utf8"

	"github.com/itdocapp/agent/internal/remote"
)

// Result is what was learned on one device.
type Result struct {
	SNMP      map[string]string // system group
	Collected map[string]any    // template values; "interfaces" is a list of Interface
	// CredentialsUsed are the IDs of the credentials that gave access.
	CredentialsUsed []string
	// TemplatesUsed are the IDs of the templates that gave at least one value.
	TemplatesUsed []string
}

// Collector tries the scope's credentials in order: the first SNMP one that
// answers gives the system group, then the matching templates run on the
// sessions that could be opened.
type Collector struct {
	Templates  []Template
	KnownHosts *KnownHosts
	Timeout    time.Duration
	Log        *slog.Logger
}

func (c *Collector) timeout() time.Duration {
	if c.Timeout <= 0 {
		return 3 * time.Second
	}
	return c.Timeout
}

// Collect never fails: what cannot be read is simply missing. With
// templateIDs (chosen by hand in ITDoc) only those templates run, whatever
// they match; without, the ones that match the device.
func (c *Collector) Collect(ctx context.Context, addr netip.Addr, macVendors []string, credentials []remote.Credential, openPorts []int, templateIDs []string) Result {
	result := Result{Collected: map[string]any{}}
	log := c.Log
	if log == nil {
		log = slog.Default()
	}

	var snmp *SNMP
	for _, credential := range credentials {
		if credential.Kind != "snmp_v2c" && credential.Kind != "snmp_v3" {
			continue
		}
		session, system, err := DialSNMP(ctx, addr, credential, c.timeout())
		if err != nil {
			log.Debug("snmp credential refused", "ip", addr, "credential", credential.ID, "error", err)
			continue
		}
		snmp, result.SNMP = session, truncateAll(system)
		result.CredentialsUsed = append(result.CredentialsUsed, credential.ID)
		break
	}
	if snmp != nil {
		defer snmp.Close()
	}

	device := Device{MacVendors: macVendors}
	if result.SNMP != nil {
		device.SysObjectID, device.SysDescr = result.SNMP["sys_object_id"], result.SNMP["sys_descr"]
	}

	var sshSession *SSH
	sshTried := false
	sshOpen := len(openPorts) == 0 || contains(openPorts, 22)

	var snmpVLANs map[string]map[string]any
	for _, template := range c.Templates {
		if !template.Applies(device, templateIDs) {
			continue
		}
		gave := false
		switch template.Protocol {
		case "snmp":
			if snmp == nil {
				continue
			}
			for _, field := range template.Fields {
				if _, done := result.Collected[field.Key]; done {
					continue
				}
				value, err := c.snmpField(snmp, field)
				if err != nil {
					log.Debug("snmp field not read", "ip", addr, "template", template.Name, "field", field.Key, "error", err)
					continue
				}
				if field.Key == "port_vlans" {
					snmpVLANs, _ = value.(map[string]map[string]any)
					continue
				}
				if value != nil {
					result.Collected[field.Key] = value
					gave = true
				}
			}
		case "ssh":
			if !sshTried && sshOpen {
				sshTried = true
				var sshCredential string
				sshSession, sshCredential = c.dialSSH(ctx, addr, credentials, log)
				if sshSession != nil {
					defer sshSession.Close()
					result.CredentialsUsed = append(result.CredentialsUsed, sshCredential)
				}
			}
			if sshSession == nil {
				continue
			}
			for _, field := range template.Fields {
				if _, done := result.Collected[field.Key]; done {
					continue
				}
				output, err := sshSession.Run(ctx, field.Command)
				if err != nil {
					log.Debug("ssh command failed", "ip", addr, "template", template.Name, "command", field.Command, "error", err)
					continue
				}
				switch value := field.Extract(output).(type) {
				case nil:
				case []map[string]any:
					if field.Key == "interfaces" {
						result.Collected["interfaces"] = InterfacesFromRows(value)
					} else {
						result.Collected[field.Key] = value
					}
					gave = true
				default:
					result.Collected[field.Key] = value
					gave = true
				}
			}
		}
		if gave {
			result.TemplatesUsed = append(result.TemplatesUsed, template.ID)
		}
	}

	// IF-MIB rows become interfaces, with their untagged VLAN when read.
	if rows, ok := result.Collected["interfaces"].(map[string]map[string]any); ok {
		result.Collected["interfaces"] = InterfacesFromSNMP(rows, snmpVLANs)
	}
	dropEmptyInterfaces(result.Collected)
	for key, value := range result.Collected {
		if s, ok := value.(string); ok {
			result.Collected[key] = truncate(s, 255)
		}
	}
	return result
}

// dropEmptyInterfaces keeps "interfaces" only as a non-empty list: a device
// with no usable interface (only loopbacks or unnamed rows) would otherwise
// send null, which ITDoc refuses as "not a list".
func dropEmptyInterfaces(collected map[string]any) {
	if list, ok := collected["interfaces"].([]Interface); !ok || len(list) == 0 {
		delete(collected, "interfaces")
	}
}

func (c *Collector) snmpField(session *SNMP, field Field) (any, error) {
	switch field.Op {
	case "get":
		return session.Get(field.OID)
	case "walk_first":
		return session.WalkFirst(field.OID)
	case "table":
		rows, err := session.Table(field.Columns, field.ReindexOID)
		if err != nil || len(rows) == 0 {
			return nil, err
		}
		return rows, nil
	default:
		return nil, nil
	}
}

func (c *Collector) dialSSH(ctx context.Context, addr netip.Addr, credentials []remote.Credential, log *slog.Logger) (*SSH, string) {
	for _, credential := range credentials {
		if credential.Kind != "ssh" {
			continue
		}
		session, err := DialSSH(ctx, addr, credential, c.KnownHosts, c.timeout())
		if err != nil {
			log.Debug("ssh credential refused", "ip", addr, "credential", credential.ID, "error", err)
			continue
		}
		return session, credential.ID
	}
	return nil, ""
}

func containsString(values []string, wanted string) bool {
	for _, v := range values {
		if v == wanted {
			return true
		}
	}
	return false
}

func contains(values []int, wanted int) bool {
	for _, v := range values {
		if v == wanted {
			return true
		}
	}
	return false
}

func truncateAll(values map[string]string) map[string]string {
	for key, value := range values {
		values[key] = truncate(value, 2000)
	}
	return values
}

// truncate cuts at a rune boundary, within the limits ITDoc validates.
func truncate(value string, limit int) string {
	if len(value) <= limit {
		return value
	}
	cut := value[:limit]
	for !utf8.ValidString(cut) {
		cut = cut[:len(cut)-1]
	}
	return cut
}
