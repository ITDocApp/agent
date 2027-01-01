// Package flow reads a system with an integration template received from
// ITDoc: requests in order (HTTP GET, POST only to sign in; SSH only the
// commands an administrator approved), then a mapping of the answers onto
// the inventory with JMESPath expressions. A template is data: nothing in it
// runs as code on the agent.
package flow

import (
	"encoding/json"
	"errors"
	"fmt"
)

// Template is how to read one kind of system, as ITDoc sends it.
type Template struct {
	ID             string     `json:"id"`
	Protocol       string     `json:"protocol"` // http | ssh | snmp | ldap
	CredentialKind string     `json:"credential_kind"`
	DefaultPort    *int       `json:"default_port"`
	Definition     Definition `json:"definition"`
}

// Definition: see TemplateDefinitionValidator in ITDoc for the shape.
type Definition struct {
	// Hosts are the other hosts an HTTP template may reach with an absolute
	// URL (a sign-in service, the next page of a list): with a certificate
	// that a public authority signed, never with a pinned one.
	Hosts     []string           `json:"hosts"`
	Auth      *Auth              `json:"auth"`
	Steps     []Step             `json:"steps"`
	Vars      map[string]Field   `json:"vars"`
	Inventory map[string]Section `json:"inventory"`
}

type Auth struct {
	Type    string            `json:"type"` // none | header | basic | login
	Headers map[string]string `json:"headers"`
	Login   *Login            `json:"login"`
	AWS     *AWS              `json:"aws"` // type aws_sigv4
	// Logout closes the session at the end of the reading (switches with
	// few sessions per user): a path on the system, POST or DELETE.
	Logout         *Logout           `json:"logout"`
	SessionHeaders map[string]string `json:"session_headers"`
}

type Login struct {
	Path string `json:"path"`
	// URL is an absolute https address on one of the declared hosts, in
	// place of a path on the system (OAuth2 token services).
	URL  string            `json:"url"`
	Body map[string]string `json:"body"`
	// Form sends the body as an HTML form instead of JSON.
	Form bool `json:"form"`
	// Headers go on the login request only.
	Headers map[string]string `json:"headers"`
	Basic   bool              `json:"basic"`
	// JWT signs an assertion, given to the body as {{ login.assertion }}.
	JWT   *JWT `json:"jwt"`
	Token struct {
		Header string `json:"header"`
		Body   string `json:"body"`
		// Cookie is the name of the session cookie the login sets: its
		// value becomes session.cookie. With a cookie the token is optional.
		Cookie string `json:"cookie"`
	} `json:"token"`
}

type Logout struct {
	Path   string `json:"path"`
	Method string `json:"method"`
}

type Step struct {
	ID      string `json:"id"`
	Path    string `json:"path"`    // http
	Command string `json:"command"` // ssh: the approved command text
	Parse   Parse  `json:"parse"`   // ssh
	Select  string `json:"select"`
	ForEach string `json:"for_each"` // http
	// Flatten joins the lists a for_each step read into one list, and puts
	// the item each element was read for under this key of the element.
	Flatten  string `json:"flatten"`
	Optional bool   `json:"optional"`
	// SkipFailed: a for_each step leaves out the items it cannot read (a
	// project without that API), but fails when it reads none of them (or has none to read).
	SkipFailed bool `json:"skip_failed"`
	// SNMP: get reads single OIDs into one object, first the first value of
	// each subtree, table the columns of a table into a list of rows (with
	// their index; index re-keys the rows by the value of that column).
	Get   map[string]string `json:"get"`
	First map[string]string `json:"first"`
	Table map[string]string `json:"table"`
	Index string            `json:"index"`
	// Paginate reads the next pages of an HTTP list.
	Paginate *Paginate `json:"paginate"`
	// LDAP: a search, read in pages.
	Search *Search `json:"search"`
}

// Paginate follows a list over its pages: next is an expression over the
// answer of a page giving the next page, as an absolute URL (on the system
// or a declared host) or, with param, as a token for that query parameter.
type Paginate struct {
	Next     string `json:"next"`
	Param    string `json:"param"`
	MaxPages int    `json:"max_pages"`
}

// Search is an LDAP search: base and filter may hold {{ }} placeholders,
// whose values are escaped.
type Search struct {
	Base       string   `json:"base"`
	Scope      string   `json:"scope"` // base | one | sub
	Filter     string   `json:"filter"`
	Attributes []string `json:"attributes"`
	PageSize   int      `json:"page_size"`
}

// Parse is how an SSH output becomes data: json, lines, or a regular
// expression with named groups applied to every line.
type Parse struct {
	Mode  string // json | lines | regex
	Regex string
}

func (p *Parse) UnmarshalJSON(raw []byte) error {
	var mode string
	if err := json.Unmarshal(raw, &mode); err == nil {
		if mode != "json" && mode != "lines" {
			return fmt.Errorf("unknown parse mode %q", mode)
		}
		p.Mode = mode
		return nil
	}
	var object struct {
		Regex string `json:"regex"`
	}
	if err := json.Unmarshal(raw, &object); err != nil || object.Regex == "" {
		return errors.New("parse is json, lines or {regex}")
	}
	p.Mode, p.Regex = "regex", object.Regex
	return nil
}

type Section struct {
	From   string           `json:"from"`
	Where  string           `json:"where"`
	Fields map[string]Field `json:"fields"`
	// People: keys that the same person has in other systems (the SID of an
	// AD account in Entra ID), exact; probable ones only suggest a match.
	MatchKeys    []Field `json:"match_keys"`
	ProbableKeys []Field `json:"probable_keys"`
	// Lists of a network device, evaluated for each device (parent.*).
	Interfaces *Section `json:"interfaces"`
	VLANs      *Section `json:"vlans"`
	Neighbors  *Section `json:"neighbors"`
}

// Lookup finds, in the list of in, the element whose key equals the value
// and continues with select on that element: a join without code.
type Lookup struct {
	In     string `json:"in"`
	Key    string `json:"key"`
	Select string `json:"select"`
	// All gives the list of every matching element (after select), not
	// only the first: the VLANs of a port from a list of memberships.
	All bool `json:"all"`
}

// Field is an expression, or an object with a value or a text template
// and fixed transformations, applied in the order of the struct (lookup
// after regex).
type Field struct {
	Value    string             `json:"value"`
	Template string             `json:"template"`
	When     string             `json:"when"`
	Regex    string             `json:"regex"`
	Lookup   []Lookup           `json:"lookup"`
	Map      map[string]*string `json:"map"`
	MapOnly  bool               `json:"map_only"`
	Lower    bool               `json:"lower"`
	Upper    bool               `json:"upper"`
	Multiply *float64           `json:"multiply"`
	Divide   *float64           `json:"divide"`
	Round    bool               `json:"round"`
	Format   string             `json:"format"`
	Default  any                `json:"default"`
	// BitSet / BitClear: true when every bit of the mask is set / clear
	// (userAccountControl of Active Directory).
	BitSet   *int64 `json:"bit_set"`
	BitClear *int64 `json:"bit_clear"`
	// Decode: guid_base64 turns a base64 GUID (onPremisesImmutableId of
	// Entra ID) into its text form, as LDAP gives objectGUID.
	Decode string `json:"decode"`
	// Facts of the object, only on the facts field.
	Facts map[string]Field `json:"-"`
}

func (f *Field) UnmarshalJSON(raw []byte) error {
	var expression string
	if err := json.Unmarshal(raw, &expression); err == nil {
		*f = Field{Value: expression}
		return nil
	}
	type plain Field
	var object plain
	if err := json.Unmarshal(raw, &object); err != nil {
		return err
	}
	if object.Value == "" && object.Template == "" {
		// The facts field: name: field.
		var facts map[string]Field
		if err := json.Unmarshal(raw, &facts); err != nil {
			return errors.New("a field needs a value or a template")
		}
		*f = Field{Facts: facts}
		return nil
	}
	*f = Field(object)
	return nil
}
