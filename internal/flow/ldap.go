package flow

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

// LDAPSession is a directory the agent signed in to, over TLS only.
type LDAPSession interface {
	// Search reads every entry, in pages: each entry is its attributes, a
	// text (or a list of texts for an attribute with more values).
	// objectSid and objectGUID come as text. An empty base is the default
	// naming context of the directory.
	Search(ctx context.Context, search Search) ([]map[string]any, error)
	Close() error
}

const maxLDAPPageSize = 1000

// readLDAP makes the searches of the template, in order.
func (r *run) readLDAP(ctx context.Context) error {
	if r.config.DialLDAP == nil {
		return errors.New("LDAP is not available on this agent")
	}
	session, err := r.config.DialLDAP(ctx)
	if err != nil {
		return err
	}
	defer session.Close()

	for _, step := range r.template.Definition.Steps {
		answer, err := r.ldapStep(ctx, session, step)
		if err != nil {
			if !step.Optional {
				return fmt.Errorf("step %s: %w", step.ID, err)
			}
			answer = nil
		}
		r.steps[step.ID] = answer
	}
	return nil
}

func (r *run) ldapStep(ctx context.Context, session LDAPSession, step Step) (any, error) {
	if step.Search == nil {
		return nil, errors.New("an LDAP step is a search")
	}
	search := *step.Search
	data := r.data(nil, nil)
	var err error
	if search.Base, err = r.expressions.render(search.Base, data, EscapeDN); err != nil {
		return nil, err
	}
	if search.Filter, err = r.expressions.render(search.Filter, data, EscapeFilter); err != nil {
		return nil, err
	}
	if search.Filter == "" {
		search.Filter = "(objectClass=*)"
	}
	if search.Scope == "" {
		search.Scope = "sub"
	}
	if search.PageSize <= 0 || search.PageSize > maxLDAPPageSize {
		search.PageSize = 500
	}

	started := time.Now()
	entries, err := session.Search(ctx, search)
	entry := TraceEntry{Step: step.ID, Request: fmt.Sprintf("ldap search %s %s (%s)", search.Scope, search.Filter, displayBase(search.Base))}
	if err != nil {
		entry.Error = err.Error()
	}
	answer := make([]any, len(entries))
	for index, object := range entries {
		answer[index] = object
	}
	if len(answer) > 0 {
		entry.Sample, entry.Truncated = sample(answer[:min(len(answer), 3)])
	}
	r.config.Trace.add(entry, started)
	if err != nil {
		return nil, err
	}
	if len(answer) > maxObjects {
		return nil, fmt.Errorf("more than %d entries", maxObjects)
	}
	if step.Select == "" {
		return answer, nil
	}
	return r.expressions.search(step.Select, answer)
}

func displayBase(base string) string {
	if base == "" {
		return "default naming context"
	}
	return base
}

// EscapeFilter escapes a value put in an LDAP filter (RFC 4515), so it
// cannot change the filter.
func EscapeFilter(value string) string {
	var out strings.Builder
	for i := 0; i < len(value); i++ {
		c := value[i]
		switch {
		case c == '*' || c == '(' || c == ')' || c == '\\' || c == 0 || c >= 0x80:
			fmt.Fprintf(&out, "\\%02x", c)
		default:
			out.WriteByte(c)
		}
	}
	return out.String()
}

// EscapeDN escapes a value put in a distinguished name (RFC 4514). A base
// DN from the options is written whole, so only what breaks out of a DN
// is refused: the separators stay.
func EscapeDN(value string) string {
	var out strings.Builder
	for i := 0; i < len(value); i++ {
		c := value[i]
		switch c {
		case '\\', '"', '+', ';', '<', '>', 0, '\r', '\n':
			fmt.Fprintf(&out, "\\%02x", c)
		default:
			out.WriteByte(c)
		}
	}
	return out.String()
}
