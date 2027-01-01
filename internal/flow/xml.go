package flow

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"strings"
)

// alwaysLists are the element names AWS uses for the entries of a list:
// they are a list even when there is only one.
var alwaysLists = map[string]bool{"item": true, "member": true}

const maxXMLDepth = 64

// parseXML turns an XML answer into the same shape a JSON one has: an
// element with children is an object, one with only text is its text, a
// child that repeats (or is named item or member) is a list. Attributes
// and namespaces are dropped.
func parseXML(raw []byte) (any, error) {
	decoder := xml.NewDecoder(bytes.NewReader(raw))
	decoder.Strict = true
	for {
		token, err := decoder.Token()
		if err != nil {
			return nil, err
		}
		if start, ok := token.(xml.StartElement); ok {
			value, err := xmlElement(decoder, 0)
			if err != nil {
				return nil, err
			}
			return map[string]any{start.Name.Local: value}, nil
		}
	}
}

func xmlElement(decoder *xml.Decoder, depth int) (any, error) {
	if depth > maxXMLDepth {
		return nil, errors.New("the XML answer is nested too deep")
	}
	var text strings.Builder
	var children map[string]any
	lists := map[string]bool{} // children that became lists
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			return nil, errors.New("the XML answer ends too early")
		}
		if err != nil {
			return nil, err
		}
		switch t := token.(type) {
		case xml.CharData:
			text.Write(t)
		case xml.StartElement:
			value, err := xmlElement(decoder, depth+1)
			if err != nil {
				return nil, err
			}
			if children == nil {
				children = map[string]any{}
			}
			name := t.Name.Local
			existing, seen := children[name]
			switch {
			case lists[name]:
				children[name] = append(existing.([]any), value)
			case seen:
				children[name], lists[name] = []any{existing, value}, true
			case alwaysLists[name]:
				children[name], lists[name] = []any{value}, true
			default:
				children[name] = value
			}
		case xml.EndElement:
			if children != nil {
				return children, nil
			}
			return strings.TrimSpace(text.String()), nil
		}
	}
}
