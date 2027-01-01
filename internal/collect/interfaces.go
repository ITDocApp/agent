package collect

import (
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/itdocapp/agent/internal/oui"
)

// Interface is a port as ITDoc syncs it (see DiscoveryIngestService::syncInterfaces).
type Interface struct {
	Index        string `json:"index,omitempty"`
	Name         string `json:"name"`
	Description  string `json:"description,omitempty"`
	MAC          string `json:"mac,omitempty"`
	SpeedMbps    *int   `json:"speed_mbps,omitempty"`
	AdminUp      *bool  `json:"admin_up,omitempty"`
	OperUp       *bool  `json:"oper_up,omitempty"`
	UntaggedVLAN *int   `json:"untagged_vlan,omitempty"`
}

// ifType values that are not ports worth documenting: loopback, tunnels, virtual stacks.
var skippedIfTypes = map[int64]bool{24: true, 131: true, 53: true, 1: true}

// InterfacesFromSNMP turns the IF-MIB table (and the per-port VLANs, keyed
// on ifIndex) into interfaces.
func InterfacesFromSNMP(rows map[string]map[string]any, vlans map[string]map[string]any) []Interface {
	var out []Interface
	for index, row := range rows {
		if kind, ok := row["type"].(int64); ok && skippedIfTypes[kind] {
			continue
		}
		name := text(row["name"])
		if name == "" {
			continue
		}
		iface := Interface{Index: index, Name: name, Description: text(row["description"])}
		if mac := oui.Format(text(row["mac"])); mac != "" && oui.IsUsable(mac) {
			iface.MAC = mac
		}
		if speed, ok := row["speed_mbps"].(int64); ok && speed > 0 {
			value := int(speed)
			iface.SpeedMbps = &value
		}
		iface.AdminUp = upDown(row["admin_up"])
		iface.OperUp = upDown(row["oper_up"])
		if vlan, ok := vlans[index]["untagged_vlan"].(int64); ok && vlan > 0 && vlan < 4095 {
			value := int(vlan)
			iface.UntaggedVLAN = &value
		}
		out = append(out, iface)
	}
	sortInterfaces(out)
	return out
}

// ifAdminStatus / ifOperStatus: 1 up, 2 down, others unknown.
func upDown(v any) *bool {
	status, ok := v.(int64)
	if !ok || (status != 1 && status != 2) {
		return nil
	}
	up := status == 1
	return &up
}

var speedDigits = regexp.MustCompile(`(\d+)(G)?`)

// InterfacesFromRows turns the rows of an SSH template (named groups) into
// interfaces: name, description, status, untagged_vlan, speed, mac.
func InterfacesFromRows(rows []map[string]any) []Interface {
	var out []Interface
	for _, row := range rows {
		name := text(row["name"])
		if name == "" {
			continue
		}
		iface := Interface{Name: name, Description: text(row["description"])}
		if mac := oui.Format(text(row["mac"])); mac != "" {
			iface.MAC = mac
		}
		switch status := strings.ToLower(text(row["status"])); status {
		case "connected", "up":
			iface.AdminUp, iface.OperUp = boolPtr(true), boolPtr(true)
		case "disabled", "admin down", "administratively down":
			iface.AdminUp, iface.OperUp = boolPtr(false), boolPtr(false)
		case "notconnect", "down", "err-disabled", "inactive":
			iface.AdminUp, iface.OperUp = boolPtr(status != "err-disabled"), boolPtr(false)
		}
		if vlan, err := strconv.Atoi(text(row["untagged_vlan"])); err == nil && vlan > 0 && vlan < 4095 {
			iface.UntaggedVLAN = &vlan
		}
		if match := speedDigits.FindStringSubmatch(text(row["speed"])); match != nil {
			if speed, err := strconv.Atoi(match[1]); err == nil && speed > 0 {
				if match[2] == "G" {
					speed *= 1000
				}
				iface.SpeedMbps = &speed
			}
		}
		out = append(out, iface)
	}
	sortInterfaces(out)
	return out
}

func boolPtr(v bool) *bool { return &v }

func sortInterfaces(list []Interface) {
	sort.SliceStable(list, func(i, j int) bool {
		a, errA := strconv.Atoi(list[i].Index)
		b, errB := strconv.Atoi(list[j].Index)
		if errA == nil && errB == nil {
			return a < b
		}
		return list[i].Name < list[j].Name
	})
}

func text(v any) string {
	if s, ok := v.(string); ok {
		return strings.TrimSpace(s)
	}
	return ""
}
