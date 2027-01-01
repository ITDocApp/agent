package flow

import (
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/jmespath/go-jmespath"
)

// placeholder is {{ expression }} in a text.
var placeholder = regexp.MustCompile(`\{\{\s*(.*?)\s*\}\}`)

// expressions caches compiled JMESPath expressions; a template is read
// many times with the same ones.
type expressions struct {
	mu       sync.Mutex
	compiled map[string]*jmespath.JMESPath
}

func newExpressions() *expressions {
	return &expressions{compiled: map[string]*jmespath.JMESPath{}}
}

func (e *expressions) search(expression string, data any) (any, error) {
	e.mu.Lock()
	compiled, ok := e.compiled[expression]
	e.mu.Unlock()
	if !ok {
		var err error
		compiled, err = jmespath.Compile(expression)
		if err != nil {
			return nil, fmt.Errorf("expression %q: %w", expression, err)
		}
		e.mu.Lock()
		e.compiled[expression] = compiled
		e.mu.Unlock()
	}
	result, err := compiled.Search(data)
	if err != nil {
		return nil, fmt.Errorf("expression %q: %w", expression, err)
	}
	return result, nil
}

// render replaces the placeholders of a text; escape is applied to each
// value (path or query escaping), or nil for plain text.
func (e *expressions) render(text string, data any, escape func(string) string) (string, error) {
	var failure error
	result := placeholder.ReplaceAllStringFunc(text, func(match string) string {
		expression := placeholder.FindStringSubmatch(match)[1]
		value, err := e.search(expression, data)
		if err != nil {
			failure = err
			return ""
		}
		out := stringify(value)
		if escape != nil {
			out = escape(out)
		}
		return out
	})
	return result, failure
}

// truthy follows JMESPath: false, null, "", [] and {} are false.
func truthy(value any) bool {
	switch v := value.(type) {
	case nil:
		return false
	case bool:
		return v
	case string:
		return v != ""
	case []any:
		return len(v) > 0
	case map[string]any:
		return len(v) > 0
	default:
		return true
	}
}

// stringify writes a value as text: numbers without exponent, integers
// without decimals, nothing for null, objects and lists.
func stringify(value any) string {
	switch v := value.(type) {
	case nil:
		return ""
	case string:
		return v
	case bool:
		return strconv.FormatBool(v)
	case float64:
		if v == math.Trunc(v) && math.Abs(v) < 1e15 {
			return strconv.FormatInt(int64(v), 10)
		}
		return strconv.FormatFloat(v, 'f', -1, 64)
	case int:
		return strconv.Itoa(v)
	default:
		return ""
	}
}

// number reads a value as a number: JSON numbers and numeric text.
func number(value any) (float64, bool) {
	switch v := value.(type) {
	case float64:
		return v, true
	case int:
		return float64(v), true
	case string:
		parsed, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
		return parsed, err == nil
	default:
		return 0, false
	}
}
