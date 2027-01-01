package collect

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/itdocapp/agent/internal/api"
)

// Field is one value a template reads.
type Field struct {
	Key string `json:"key"`
	// SNMP
	Op         string            `json:"op"` // get, walk_first, table
	OID        string            `json:"oid"`
	Columns    map[string]string `json:"columns"`
	ReindexOID string            `json:"reindex_oid"`
	// SSH
	Command  string `json:"command"`
	Pattern  string `json:"pattern"`
	Multiple bool   `json:"multiple"`

	pattern *regexp.Regexp
}

// Template is a collection template ready to use.
type Template struct {
	ID       string
	Name     string
	Protocol string
	Priority int
	Fields   []Field

	oidPrefixes []string
	descr       *regexp.Regexp
	macVendors  []string
}

// Device is what is known before collecting: the system group and the card vendors.
type Device struct {
	SysObjectID string
	SysDescr    string
	MacVendors  []string
}

// CompileTemplates prepares the templates from ITDoc, lowest priority
// first; one that does not compile (a pattern Go cannot read) is skipped.
func CompileTemplates(remote []api.Template) ([]Template, []error) {
	var out []Template
	var errs []error
	for _, source := range remote {
		template, err := compile(source)
		if err != nil {
			errs = append(errs, fmt.Errorf("template %q: %w", source.Name, err))
			continue
		}
		out = append(out, template)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Priority < out[j].Priority })
	return out, errs
}

func compile(source api.Template) (Template, error) {
	template := Template{ID: source.ID, Name: source.Name, Protocol: source.Protocol, Priority: source.Priority}
	for _, prefix := range source.Match.SysObjectIDPrefixes {
		template.oidPrefixes = append(template.oidPrefixes, strings.TrimPrefix(strings.TrimSpace(prefix), "."))
	}
	for _, vendor := range source.Match.MacVendors {
		template.macVendors = append(template.macVendors, strings.ToLower(strings.TrimSpace(vendor)))
	}
	if source.Match.SysDescrPattern != nil && *source.Match.SysDescrPattern != "" {
		pattern, err := regexp.Compile(*source.Match.SysDescrPattern)
		if err != nil {
			return template, err
		}
		template.descr = pattern
	}
	for _, raw := range source.Fields {
		var field Field
		if err := json.Unmarshal(raw, &field); err != nil {
			return template, err
		}
		if field.Pattern != "" {
			pattern, err := regexp.Compile(field.Pattern)
			if err != nil {
				return template, fmt.Errorf("field %s: %w", field.Key, err)
			}
			field.pattern = pattern
		}
		template.Fields = append(template.Fields, field)
	}
	return template, nil
}

// Applies: with templates chosen by hand in ITDoc only those, whatever they
// match; otherwise the ones that match the device.
func (t Template) Applies(device Device, chosen []string) bool {
	if len(chosen) > 0 {
		return containsString(chosen, t.ID)
	}
	return t.Matches(device)
}

// Matches: no criteria applies to every device; otherwise any criterion is enough.
func (t Template) Matches(device Device) bool {
	if len(t.oidPrefixes) == 0 && t.descr == nil && len(t.macVendors) == 0 {
		return true
	}
	for _, prefix := range t.oidPrefixes {
		if device.SysObjectID != "" && strings.HasPrefix(strings.TrimPrefix(device.SysObjectID, ".")+".", strings.TrimSuffix(prefix, ".")+".") {
			return true
		}
	}
	if t.descr != nil && device.SysDescr != "" && t.descr.MatchString(device.SysDescr) {
		return true
	}
	for _, vendor := range device.MacVendors {
		vendor = strings.ToLower(vendor)
		for _, wanted := range t.macVendors {
			if wanted != "" && strings.Contains(vendor, wanted) {
				return true
			}
		}
	}
	return false
}

// Extract applies an SSH field to a command output: the (?P<value>) group,
// or with Multiple every match as a row of its named groups.
func (f Field) Extract(output string) any {
	if f.pattern == nil {
		return nil
	}
	names := f.pattern.SubexpNames()
	if !f.Multiple {
		match := f.pattern.FindStringSubmatch(output)
		if match == nil {
			return nil
		}
		for i, name := range names {
			if name == "value" && strings.TrimSpace(match[i]) != "" {
				return strings.TrimSpace(match[i])
			}
		}
		return nil
	}
	var rows []map[string]any
	for _, match := range f.pattern.FindAllStringSubmatch(output, 1000) {
		row := map[string]any{}
		for i, name := range names {
			if name != "" && strings.TrimSpace(match[i]) != "" {
				row[name] = strings.TrimSpace(match[i])
			}
		}
		if len(row) > 0 {
			rows = append(rows, row)
		}
	}
	if len(rows) == 0 {
		return nil
	}
	return rows
}
