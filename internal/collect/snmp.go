package collect

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gosnmp/gosnmp"

	"github.com/itdocapp/agent/internal/remote"
)

// System group OIDs (MIB-II), sent to ITDoc as "snmp".
var systemOIDs = map[string]string{
	"sys_descr":     "1.3.6.1.2.1.1.1.0",
	"sys_object_id": "1.3.6.1.2.1.1.2.0",
	"sys_contact":   "1.3.6.1.2.1.1.4.0",
	"sys_name":      "1.3.6.1.2.1.1.5.0",
	"sys_location":  "1.3.6.1.2.1.1.6.0",
}

var errStop = errors.New("stop walk")

// SNMP is an open SNMP session to one device.
type SNMP struct {
	client *gosnmp.GoSNMP
}

// DialSNMP opens a session with a credential and checks it by reading the system group.
func DialSNMP(ctx context.Context, addr netip.Addr, credential remote.Credential, timeout time.Duration) (*SNMP, map[string]string, error) {
	return DialSNMPTarget(ctx, addr.String(), credential.Port(161), credential, timeout)
}

// DialSNMPTarget opens a session to a host name or address on a given port
// (an integration: the port comes from its address, not the credential).
func DialSNMPTarget(ctx context.Context, target string, port int, credential remote.Credential, timeout time.Duration) (*SNMP, map[string]string, error) {
	if port < 1 || port > 65535 {
		return nil, nil, fmt.Errorf("snmp: port %d", port)
	}
	client := &gosnmp.GoSNMP{
		Context:            ctx,
		Target:             target,
		Port:               uint16(port),
		Transport:          "udp",
		Timeout:            timeout,
		Retries:            1,
		MaxOids:            gosnmp.MaxOids,
		MaxRepetitions:     20,
		ExponentialTimeout: false,
	}
	switch credential.Kind {
	case "snmp_v2c":
		client.Version = gosnmp.Version2c
		client.Community = credential.Secret["community"]
		if client.Community == "" {
			return nil, nil, errors.New("snmp v2c: no community")
		}
	case "snmp_v3":
		params, flags, err := usm(credential)
		if err != nil {
			return nil, nil, err
		}
		client.Version = gosnmp.Version3
		client.SecurityModel = gosnmp.UserSecurityModel
		client.MsgFlags = flags
		client.SecurityParameters = params
	default:
		return nil, nil, fmt.Errorf("not an SNMP credential: %s", credential.Kind)
	}

	if err := client.Connect(); err != nil {
		return nil, nil, err
	}
	session := &SNMP{client: client}
	system, err := session.system()
	if err != nil {
		session.Close()
		return nil, nil, err
	}
	return session, system, nil
}

func usm(credential remote.Credential) (*gosnmp.UsmSecurityParameters, gosnmp.SnmpV3MsgFlags, error) {
	auth := map[string]gosnmp.SnmpV3AuthProtocol{
		"none": gosnmp.NoAuth, "md5": gosnmp.MD5, "sha": gosnmp.SHA, "sha224": gosnmp.SHA224,
		"sha256": gosnmp.SHA256, "sha384": gosnmp.SHA384, "sha512": gosnmp.SHA512,
	}
	priv := map[string]gosnmp.SnmpV3PrivProtocol{
		"none": gosnmp.NoPriv, "des": gosnmp.DES, "aes": gosnmp.AES, "aes192": gosnmp.AES192, "aes256": gosnmp.AES256,
		"aes192c": gosnmp.AES192C, "aes256c": gosnmp.AES256C,
	}
	authName, privName := strings.ToLower(credential.Option("auth_protocol")), strings.ToLower(credential.Option("priv_protocol"))
	if authName == "" {
		authName = "sha256"
	}
	if privName == "" {
		privName = "aes"
	}
	authProtocol, ok := auth[authName]
	if !ok {
		return nil, 0, fmt.Errorf("snmp v3: unknown authentication %q", authName)
	}
	privProtocol, ok := priv[privName]
	if !ok {
		return nil, 0, fmt.Errorf("snmp v3: unknown encryption %q", privName)
	}
	if credential.Username == "" {
		return nil, 0, errors.New("snmp v3: no user")
	}
	params := &gosnmp.UsmSecurityParameters{UserName: credential.Username}
	flags := gosnmp.NoAuthNoPriv
	if authProtocol != gosnmp.NoAuth {
		params.AuthenticationProtocol = authProtocol
		params.AuthenticationPassphrase = credential.Secret["auth_password"]
		flags = gosnmp.AuthNoPriv
		if privProtocol != gosnmp.NoPriv {
			params.PrivacyProtocol = privProtocol
			params.PrivacyPassphrase = credential.Secret["priv_password"]
			flags = gosnmp.AuthPriv
		}
	}
	return params, flags, nil
}

func (s *SNMP) Close() {
	if s.client.Conn != nil {
		_ = s.client.Conn.Close()
	}
}

func (s *SNMP) system() (map[string]string, error) {
	keys := make([]string, 0, len(systemOIDs))
	oids := make([]string, 0, len(systemOIDs))
	for key, oid := range systemOIDs {
		keys = append(keys, key)
		oids = append(oids, oid)
	}
	packet, err := s.client.Get(oids)
	if err != nil {
		return nil, err
	}
	byOID := map[string]any{}
	for _, pdu := range packet.Variables {
		byOID[strings.TrimPrefix(pdu.Name, ".")] = value(pdu, "")
	}
	system := map[string]string{}
	for i, key := range keys {
		if text := textOf(byOID[oids[i]]); text != "" {
			system[key] = text
		}
	}
	if len(system) == 0 {
		return nil, errors.New("snmp: empty system group")
	}
	return system, nil
}

// Get reads one OID.
func (s *SNMP) Get(oid string) (any, error) {
	packet, err := s.client.Get([]string{normalizeOID(oid)})
	if err != nil {
		return nil, err
	}
	if len(packet.Variables) == 0 {
		return nil, nil
	}
	return value(packet.Variables[0], ""), nil
}

// WalkFirst returns the first non-empty value of a subtree (e.g. the chassis serial of ENTITY-MIB).
func (s *SNMP) WalkFirst(oid string) (any, error) {
	var found any
	err := s.client.BulkWalk(normalizeOID(oid), func(pdu gosnmp.SnmpPDU) error {
		v := value(pdu, "")
		if textOf(v) != "" {
			found = v
			return errStop
		}
		return nil
	})
	if err != nil && !errors.Is(err, errStop) {
		return nil, err
	}
	return found, nil
}

// Table reads columns of a table into rows keyed by the row index. With
// reindexOID the rows are keyed by the value of that column for the same
// index (bridge port → ifIndex).
func (s *SNMP) Table(columns map[string]string, reindexOID string) (map[string]map[string]any, error) {
	rows := map[string]map[string]any{}
	for name, oid := range columns {
		root := normalizeOID(oid)
		err := s.client.BulkWalk(root, func(pdu gosnmp.SnmpPDU) error {
			index := strings.TrimPrefix(strings.TrimPrefix(pdu.Name, "."+root), ".")
			if index == "" {
				return nil
			}
			if rows[index] == nil {
				rows[index] = map[string]any{}
			}
			rows[index][name] = value(pdu, name)
			if len(rows) > 5000 {
				return errStop
			}
			return nil
		})
		if err != nil && !errors.Is(err, errStop) {
			return nil, err
		}
	}
	if reindexOID == "" {
		return rows, nil
	}
	mapping := map[string]string{}
	root := normalizeOID(reindexOID)
	err := s.client.BulkWalk(root, func(pdu gosnmp.SnmpPDU) error {
		index := strings.TrimPrefix(strings.TrimPrefix(pdu.Name, "."+root), ".")
		mapping[index] = fmt.Sprint(gosnmp.ToBigInt(pdu.Value))
		return nil
	})
	if err != nil {
		return nil, err
	}
	reindexed := map[string]map[string]any{}
	for index, row := range rows {
		if target, ok := mapping[index]; ok {
			reindexed[target] = row
		}
	}
	return reindexed, nil
}

func normalizeOID(oid string) string {
	return strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(oid), "."), ".")
}

// value turns an SNMP value into text, a number, or a MAC for 6-byte binary strings.
func value(pdu gosnmp.SnmpPDU, column string) any {
	switch pdu.Type {
	case gosnmp.OctetString:
		raw, _ := pdu.Value.([]byte)
		if column == "mac" || (len(raw) == 6 && !printable(raw)) {
			if len(raw) != 6 {
				return nil
			}
			return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", raw[0], raw[1], raw[2], raw[3], raw[4], raw[5])
		}
		if !printable(raw) {
			return nil
		}
		return strings.TrimSpace(strings.TrimRight(string(raw), "\x00"))
	case gosnmp.ObjectIdentifier:
		text, _ := pdu.Value.(string)
		return strings.TrimPrefix(text, ".")
	case gosnmp.Integer, gosnmp.Counter32, gosnmp.Gauge32, gosnmp.TimeTicks, gosnmp.Counter64, gosnmp.Uinteger32:
		return gosnmp.ToBigInt(pdu.Value).Int64()
	case gosnmp.IPAddress:
		text, _ := pdu.Value.(string)
		return text
	default:
		return nil
	}
}

func printable(raw []byte) bool {
	trimmed := []byte(strings.TrimRight(string(raw), "\x00"))
	if !utf8.Valid(trimmed) {
		return false
	}
	for _, r := range string(trimmed) {
		if r < 0x20 && r != '\t' && r != '\n' && r != '\r' {
			return false
		}
	}
	return true
}

func textOf(v any) string {
	switch t := v.(type) {
	case string:
		return strings.TrimSpace(t)
	case int64:
		return fmt.Sprint(t)
	default:
		return ""
	}
}
