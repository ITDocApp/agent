package flow

import (
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"regexp"
	"sort"
	"strings"

	"github.com/itdocapp/agent/internal/api"
)

// maxObjects bounds one reading: ITDoc takes at most 400 chunks of 500.
const maxObjects = 100_000

var powerStates = map[string]bool{"running": true, "stopped": true, "suspended": true, "unknown": true}

var deviceTypes = map[string]bool{"workstation": true, "notebook": true, "mobile": true, "server": true}

// mapInventory turns the answers into the inventory, section by section.
func (r *run) mapInventory() (api.Inventory, error) {
	var inventory api.Inventory
	total := 0
	for _, name := range []string{"clusters", "hosts", "virtual_machines", "network_devices", "people", "devices", "networks", "subnets"} {
		section, ok := r.template.Definition.Inventory[name]
		if !ok {
			continue
		}
		objects, err := r.objects(section, nil)
		if err != nil {
			return api.Inventory{}, fmt.Errorf("inventory.%s: %w", name, err)
		}
		total += len(objects)
		if total > maxObjects {
			return api.Inventory{}, fmt.Errorf("more than %d objects in one reading", maxObjects)
		}
		for _, object := range objects {
			switch name {
			case "network_devices":
				device, size, err := r.networkDevice(section, object)
				if err != nil {
					return api.Inventory{}, fmt.Errorf("inventory.network_devices: %w", err)
				}
				total += size
				if total > maxObjects {
					return api.Inventory{}, fmt.Errorf("more than %d objects in one reading", maxObjects)
				}
				inventory.NetworkDevices = append(inventory.NetworkDevices, device)
			case "clusters":
				cluster := api.InventoryCluster{Key: object.text("key", 255), Name: object.text("name", 255), ManagementURL: object.text("management_url", 500), Facts: object.facts}
				if !strings.HasPrefix(cluster.ManagementURL, "https://") {
					cluster.ManagementURL = ""
				}
				inventory.Clusters = append(inventory.Clusters, cluster)
			case "hosts":
				inventory.Hosts = append(inventory.Hosts, api.InventoryHost{
					Key: object.text("key", 255), ClusterKey: object.text("cluster_key", 255), Name: object.text("name", 255),
					Hostname: object.text("hostname", 255), IPAddress: object.text("ip_address", 45), Manufacturer: object.text("manufacturer", 255),
					Model: object.text("model", 255), SerialNumber: object.text("serial_number", 255), OSName: object.text("os_name", 255), Facts: object.facts,
				})
			case "virtual_machines":
				vm := api.InventoryVM{
					Key: object.text("key", 255), HostKey: object.text("host_key", 255), ClusterKey: object.text("cluster_key", 255),
					Name: object.text("name", 255), Hostname: object.text("hostname", 255), UUID: object.text("uuid", 64),
					VCPUs: object.count("vcpus"), MemoryMB: object.count("memory_mb"), DiskGB: object.count("disk_gb"),
					PowerState: object.text("power_state", 20), OSName: object.text("os_name", 255),
				}
				if vm.PowerState != "" && !powerStates[vm.PowerState] {
					vm.PowerState = "unknown"
				}
				inventory.VirtualMachines = append(inventory.VirtualMachines, vm)
			case "people":
				inventory.People = append(inventory.People, api.InventoryPerson{
					Key: object.text("key", 255), MatchKeys: object.matchKeys, ProbableKeys: object.probableKeys,
					FirstName: object.text("first_name", 100), LastName: object.text("last_name", 100), DisplayName: object.text("display_name", 255),
					Email: object.text("email", 255), Phone: object.text("phone", 50), MobilePhone: object.text("mobile_phone", 50),
					JobTitle: object.text("job_title", 255), Department: object.text("department", 255), EmployeeCode: object.text("employee_code", 100),
					Company: object.text("company", 255), Account: object.text("account", 255),
					Active: object.flag("active"), Synced: object.flag("synced"), Facts: object.facts,
				})
			case "devices":
				device := api.InventoryHost{
					Key: object.text("key", 255), Name: object.text("name", 255), Hostname: object.text("hostname", 255),
					IPAddress: object.text("ip_address", 45), Manufacturer: object.text("manufacturer", 255), Model: object.text("model", 255),
					SerialNumber: object.text("serial_number", 255), OSName: object.text("os_name", 255),
					DeviceType: object.text("device_type", 20), PrimaryUser: object.text("primary_user", 255), Facts: object.facts,
				}
				if !deviceTypes[device.DeviceType] {
					device.DeviceType = ""
				}
				inventory.Devices = append(inventory.Devices, device)
			case "networks":
				inventory.Networks = append(inventory.Networks, api.InventoryNetwork{
					Key: object.text("key", 255), Name: object.text("name", 255), AddressSpace: object.prefixes("address_space"),
					Region: object.text("region", 100), Facts: object.facts,
				})
			case "subnets":
				prefixes := object.prefixes("prefix")
				if len(prefixes) == 0 {
					continue
				}
				gateway := object.text("gateway", 45)
				if net.ParseIP(gateway) == nil {
					gateway = ""
				}
				inventory.Subnets = append(inventory.Subnets, api.InventorySubnet{
					Key: object.text("key", 255), NetworkKey: object.text("network_key", 255), Name: object.text("name", 255),
					Prefix: prefixes[0], Gateway: gateway, Facts: object.facts,
				})
			}
		}
	}
	return inventory, nil
}

// mapped is one object: its fields after the transformations, and the
// item it came from (the parent of its lists).
type mapped struct {
	values map[string]any
	facts  map[string]string
	item   any
	// People only.
	matchKeys, probableKeys []string
}

func (m mapped) flag(field string) *bool {
	switch v := m.values[field].(type) {
	case bool:
		return &v
	case string:
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "true", "yes", "up", "1", "enabled", "on":
			yes := true
			return &yes
		case "false", "no", "down", "0", "disabled", "off":
			no := false
			return &no
		}
	case float64:
		value := v != 0
		return &value
	}
	return nil
}

func (m mapped) vlan(field string) *int {
	value := m.count(field)
	if value == nil || *value < 1 || *value > 4094 {
		return nil
	}
	return value
}

// vlans reads a list of VLAN ids: a JSON list, or text such as "10,20,30-32".
func (m mapped) vlans(field string) []int {
	var parts []string
	switch v := m.values[field].(type) {
	case []any:
		for _, element := range v {
			parts = append(parts, stringify(element))
		}
	case string:
		parts = strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' || r == ';' })
	}
	seen := map[int]bool{}
	var out []int
	add := func(vid int) {
		if vid >= 1 && vid <= 4094 && !seen[vid] && len(out) < 4094 {
			seen[vid] = true
			out = append(out, vid)
		}
	}
	for _, part := range parts {
		low, high, isRange := strings.Cut(strings.TrimSpace(part), "-")
		first, ok := number(low)
		if !ok {
			continue
		}
		last := first
		if isRange {
			if last, ok = number(high); !ok || last < first || last-first > 4094 {
				continue
			}
		}
		for vid := int(first); vid <= int(last); vid++ {
			add(vid)
		}
	}
	sort.Ints(out)
	return out
}

// networkDevice maps a device and its lists; size is what it counts
// against the objects of a reading.
func (r *run) networkDevice(section Section, object mapped) (api.InventoryDevice, int, error) {
	device := api.InventoryDevice{
		Key: object.text("key", 255), Name: object.text("name", 255), Hostname: object.text("hostname", 255),
		IPAddress: object.text("ip_address", 45), Manufacturer: object.text("manufacturer", 255), Model: object.text("model", 255),
		SerialNumber: object.text("serial_number", 255), OSName: object.text("os_name", 255), Facts: object.facts,
	}
	size := 1
	if section.Interfaces != nil {
		rows, err := r.objects(*section.Interfaces, object.item)
		if err != nil {
			return device, 0, fmt.Errorf("interfaces: %w", err)
		}
		seen := map[string]bool{}
		for _, row := range rows {
			// The key is the interface name; name, when mapped, wins.
			name := row.text("name", 100)
			if name == "" {
				name = row.text("key", 100)
			}
			if seen[name] || len(device.Interfaces) >= 5000 {
				continue
			}
			seen[name] = true
			mode := row.text("mode", 10)
			if mode != "access" && mode != "trunk" {
				mode = ""
			}
			untagged := row.vlan("untagged_vlan")
			tagged := row.vlans("tagged_vlans")
			if untagged != nil {
				// Some systems list the native VLAN among the allowed ones.
				kept := tagged[:0]
				for _, vid := range tagged {
					if vid != *untagged {
						kept = append(kept, vid)
					}
				}
				tagged = kept
			}
			if len(tagged) == 0 {
				tagged = nil
			}
			device.Interfaces = append(device.Interfaces, api.InventoryInterface{
				Name: name, Description: row.text("description", 255), MAC: row.text("mac", 32),
				SpeedMbps: row.count("speed_mbps"), MTU: row.count("mtu"), Enabled: row.flag("enabled"), OperUp: row.flag("oper_up"),
				Mode: mode, UntaggedVLAN: untagged, TaggedVLANs: tagged, LAG: row.text("lag", 100),
			})
		}
		size += len(device.Interfaces)
	}
	if section.VLANs != nil {
		rows, err := r.objects(*section.VLANs, object.item)
		if err != nil {
			return device, 0, fmt.Errorf("vlans: %w", err)
		}
		seen := map[int]bool{}
		for _, row := range rows {
			if vid := row.vlan("key"); vid != nil && !seen[*vid] {
				seen[*vid] = true
				device.VLANs = append(device.VLANs, api.InventoryVLAN{VID: *vid, Name: row.text("name", 100)})
			}
		}
		size += len(device.VLANs)
	}
	if section.Neighbors != nil {
		rows, err := r.objects(*section.Neighbors, object.item)
		if err != nil {
			return device, 0, fmt.Errorf("neighbors: %w", err)
		}
		for _, row := range rows {
			if len(device.Neighbors) >= 5000 {
				break
			}
			device.Neighbors = append(device.Neighbors, api.InventoryNeighbor{
				Interface: row.text("key", 100), RemoteName: row.text("remote_name", 255), RemotePort: row.text("remote_port", 100),
				ChassisID: row.text("chassis_id", 100), RemoteIP: row.text("remote_ip", 45),
			})
		}
		size += len(device.Neighbors)
	}
	return device, size, nil
}

// prefixes reads CIDR prefixes (a list, or text separated by commas), in
// their canonical form; what is not a prefix is left out.
func (m mapped) prefixes(field string) []string {
	var parts []string
	switch v := m.values[field].(type) {
	case []any:
		for _, element := range v {
			parts = append(parts, stringify(element))
		}
	case string:
		parts = strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' || r == ';' })
	}
	var out []string
	for _, part := range parts {
		if prefix, err := netip.ParsePrefix(strings.TrimSpace(part)); err == nil && len(out) < 50 {
			out = append(out, prefix.Masked().String())
		}
	}
	return out
}

func (m mapped) text(field string, limit int) string {
	text := strings.TrimSpace(stringify(m.values[field]))
	if len(text) > limit {
		text = text[:limit]
	}
	return text
}

func (m mapped) count(field string) *int {
	value, ok := number(m.values[field])
	if !ok || value < 0 || value > math.MaxInt32 {
		return nil
	}
	rounded := int(math.Round(value))
	return &rounded
}

// objects evaluates one section: the list it comes from, then every field
// of every object. An object without a key is left out. The lists of a
// network device see the device as parent.
func (r *run) objects(section Section, parent any) ([]mapped, error) {
	base := r.data(nil, nil)
	if parent != nil {
		base["parent"] = parent
	}
	source, err := r.expressions.search(section.From, base)
	if err != nil {
		return nil, err
	}
	if source == nil {
		return nil, nil
	}
	items, ok := source.([]any)
	if !ok {
		return nil, errors.New("from is not a list")
	}

	// Steps read once per object of this same list give their answer as each.<step>.
	perItem := map[string][]any{}
	for _, step := range r.template.Definition.Steps {
		if step.ForEach != "" && step.ForEach == section.From {
			if answers, ok := r.perItem[step.ID]; ok && len(answers) == len(items) {
				perItem[step.ID] = answers
			}
		}
	}

	var result []mapped
	for index, item := range items {
		each := map[string]any{}
		for id, answers := range perItem {
			each[id] = answers[index]
		}
		data := r.data(item, each)
		if parent != nil {
			data["parent"] = parent
		}
		if section.Where != "" {
			keep, err := r.expressions.search(section.Where, data)
			if err != nil {
				return nil, err
			}
			if !truthy(keep) {
				continue
			}
		}
		object := mapped{values: map[string]any{}, item: item}
		for name, field := range section.Fields {
			if name == "facts" {
				object.facts, err = r.facts(field.Facts, data)
			} else {
				object.values[name], err = r.field(field, data)
			}
			if err != nil {
				return nil, fmt.Errorf("%s: %w", name, err)
			}
		}
		if object.matchKeys, err = r.keys(section.MatchKeys, data); err != nil {
			return nil, fmt.Errorf("match_keys: %w", err)
		}
		if object.probableKeys, err = r.keys(section.ProbableKeys, data); err != nil {
			return nil, fmt.Errorf("probable_keys: %w", err)
		}
		if object.text("key", 255) != "" {
			result = append(result, object)
		}
	}
	return result, nil
}

// keys evaluates the match keys of a person: the empty ones are left out,
// the others compared without case.
func (r *run) keys(fields []Field, data map[string]any) ([]string, error) {
	var keys []string
	for _, field := range fields {
		value, err := r.field(field, data)
		if err != nil {
			return nil, err
		}
		key := strings.ToLower(strings.TrimSpace(stringify(value)))
		// "sid:" with nothing after the prefix is no key.
		if prefix, rest, ok := strings.Cut(key, ":"); key == "" || len(key) > 255 || (ok && prefix != "" && rest == "") {
			continue
		}
		keys = append(keys, key)
		if len(keys) == 10 {
			break
		}
	}
	return keys, nil
}

func (r *run) facts(fields map[string]Field, data map[string]any) (map[string]string, error) {
	facts := map[string]string{}
	for name, field := range fields {
		value, err := r.field(field, data)
		if err != nil {
			return nil, fmt.Errorf("facts.%s: %w", name, err)
		}
		if text := strings.TrimSpace(stringify(value)); text != "" {
			if len(text) > 500 {
				text = text[:500]
			}
			facts[name] = text
		}
		if len(facts) == 30 {
			break
		}
	}
	if len(facts) == 0 {
		return nil, nil
	}
	return facts, nil
}

// field evaluates a value and applies its transformations in a fixed order:
// when, regex, map, lower/upper, multiply/divide, round, format, default.
func (r *run) field(field Field, data map[string]any) (any, error) {
	if field.When != "" {
		condition, err := r.expressions.search(field.When, data)
		if err != nil {
			return nil, err
		}
		if !truthy(condition) {
			return field.Default, nil
		}
	}

	var value any
	var err error
	if field.Template != "" {
		value, err = r.expressions.render(field.Template, data, nil)
	} else {
		value, err = r.expressions.search(field.Value, data)
	}
	if err != nil {
		return nil, err
	}

	if field.Regex != "" && value != nil {
		pattern, err := r.regex(field.Regex)
		if err != nil {
			return nil, err
		}
		// The first group, or the whole match when there is none.
		match := pattern.FindStringSubmatch(stringify(value))
		value = nil
		if len(match) > 1 {
			value = match[1]
		} else if len(match) == 1 {
			value = match[0]
		}
	}

	for _, lookup := range field.Lookup {
		if value == nil {
			break
		}
		if value, err = r.lookup(lookup, value, data); err != nil {
			return nil, err
		}
	}

	if field.Decode != "" && value != nil {
		value = decode(field.Decode, stringify(value))
	}

	if field.BitSet != nil || field.BitClear != nil {
		if n, ok := number(value); ok {
			bits := int64(n)
			switch {
			case field.BitSet != nil:
				value = bits&*field.BitSet == *field.BitSet
			default:
				value = bits&*field.BitClear == 0
			}
		} else {
			value = nil
		}
	}

	if field.Map != nil && value != nil {
		if replacement, ok := field.Map[stringify(value)]; ok {
			value = nil
			if replacement != nil {
				value = *replacement
			}
		} else if field.MapOnly {
			value = nil
		}
	}

	if text, ok := value.(string); ok {
		if field.Lower {
			value = strings.ToLower(text)
		} else if field.Upper {
			value = strings.ToUpper(text)
		}
	}

	if field.Multiply != nil || field.Divide != nil || field.Round {
		if n, ok := number(value); ok {
			if field.Multiply != nil {
				n *= *field.Multiply
			}
			if field.Divide != nil && *field.Divide != 0 {
				n /= *field.Divide
			}
			if field.Round {
				n = math.Round(n)
			}
			value = n
		} else {
			value = nil
		}
	}

	if field.Format != "" && truthy(value) {
		format := field.Format
		if strings.Contains(format, "{{") {
			if format, err = r.expressions.render(format, data, nil); err != nil {
				return nil, err
			}
		}
		value = strings.Replace(format, "{}", stringify(value), 1)
	}

	if !truthy(value) && field.Default != nil {
		value = field.Default
	}
	return value, nil
}

func (r *run) regex(pattern string) (*regexp.Regexp, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if compiled, ok := r.regexes[pattern]; ok {
		return compiled, nil
	}
	compiled, err := regexp.Compile(pattern)
	if err != nil {
		return nil, fmt.Errorf("regex %q: %w", pattern, err)
	}
	r.regexes[pattern] = compiled
	return compiled, nil
}

// lookup finds the element of a list whose key is the value. A list of the
// steps or vars is indexed once for the whole reading.
func (r *run) lookup(lookup Lookup, value any, data map[string]any) (any, error) {
	static := strings.HasPrefix(lookup.In, "steps.") || strings.HasPrefix(lookup.In, "vars.")
	cacheKey := lookup.In + "\x00" + lookup.Key
	if lookup.All {
		cacheKey += "\x00all"
	}
	r.mu.Lock()
	index, ok := r.lookups[cacheKey]
	r.mu.Unlock()
	if !ok || !static {
		source, err := r.expressions.search(lookup.In, data)
		if err != nil {
			return nil, err
		}
		list, _ := source.([]any)
		index = make(map[string]any, len(list))
		for _, element := range list {
			key, err := r.expressions.search(lookup.Key, element)
			if err != nil {
				return nil, err
			}
			text := stringify(key)
			switch {
			case text == "":
			case lookup.All:
				matches, _ := index[text].([]any)
				index[text] = append(matches, element)
			default:
				if _, exists := index[text]; !exists {
					index[text] = element
				}
			}
		}
		if static {
			r.mu.Lock()
			r.lookups[cacheKey] = index
			r.mu.Unlock()
		}
	}
	element, found := index[stringify(value)]
	if !found {
		return nil, nil
	}
	if lookup.All {
		matches, _ := element.([]any)
		out := make([]any, 0, len(matches))
		for _, match := range matches {
			selected := match
			if lookup.Select != "" {
				var err error
				if selected, err = r.expressions.search(lookup.Select, match); err != nil {
					return nil, err
				}
			}
			if selected != nil {
				out = append(out, selected)
			}
		}
		return out, nil
	}
	if lookup.Select == "" {
		return element, nil
	}
	return r.expressions.search(lookup.Select, element)
}

// decode turns a value into the text form other systems give: guid_base64
// is the base64 of a GUID in Microsoft byte order (onPremisesImmutableId).
func decode(kind, text string) any {
	switch kind {
	case "guid_base64":
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(text))
		if err != nil || len(raw) != 16 {
			return nil
		}
		return GUIDText(raw)
	default:
		return nil
	}
}

// GUIDText is a GUID in Microsoft byte order (the first three parts
// little-endian) as text: 3f2504e0-4f89-11d3-9a0c-0305e82c3301.
func GUIDText(raw []byte) string {
	if len(raw) != 16 {
		return ""
	}
	return fmt.Sprintf("%02x%02x%02x%02x-%02x%02x-%02x%02x-%x-%x",
		raw[3], raw[2], raw[1], raw[0], raw[5], raw[4], raw[7], raw[6], raw[8:10], raw[10:16])
}
