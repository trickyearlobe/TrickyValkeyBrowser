// Package render turns raw stored values into something readable: pretty JSON
// (preserving key order and number precision), plain text, or a hex dump.
package render

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"
	"unicode/utf8"
)

// Kind describes how a value was rendered.
type Kind string

const (
	KindJSON   Kind = "json"
	KindText   Kind = "text"
	KindBinary Kind = "binary"
)

// Result is a rendered value.
type Result struct {
	Kind Kind
	Text string
	// HasTypeHints is true when the JSON contains Jackson-style polymorphic type
	// information that StripTypeHints would remove.
	HasTypeHints bool
}

// MaxHexBytes caps how much of a binary value is hex-dumped.
const MaxHexBytes = 4096

// Value renders b. When stripHints is true, Jackson type hints are removed from JSON.
func Value(b []byte, stripHints bool) Result {
	if v, err := parse(b); err == nil {
		hints := hasHints(v)
		if stripHints {
			v = strip(v)
		}
		var buf bytes.Buffer
		write(&buf, v, 0)
		return Result{Kind: KindJSON, Text: buf.String(), HasTypeHints: hints}
	}
	if utf8.Valid(b) && printable(b) {
		return Result{Kind: KindText, Text: string(b)}
	}
	if len(b) > MaxHexBytes {
		b = b[:MaxHexBytes]
	}
	return Result{Kind: KindBinary, Text: hex.Dump(b)}
}

// Inline renders a short value (hash field, list element) on one line where possible.
func Inline(b []byte) string {
	if utf8.Valid(b) && printable(b) {
		return string(b)
	}
	if len(b) > 256 {
		return hex.EncodeToString(b[:256]) + "…"
	}
	return hex.EncodeToString(b)
}

// DisplayKey renders a key name safely for display: valid printable UTF-8 as is,
// anything else Go-quoted.
func DisplayKey(k string) string {
	if utf8.ValidString(k) && printable([]byte(k)) {
		return k
	}
	return strings.Trim(quoteASCII(k), `"`)
}

func quoteASCII(s string) string {
	b, _ := json.Marshal(s) // escapes control characters; invalid UTF-8 becomes U+FFFD
	return string(b)
}

func printable(b []byte) bool {
	for _, r := range string(b) {
		if r == '\n' || r == '\r' || r == '\t' {
			continue
		}
		if r < 0x20 || r == 0x7f || r == utf8.RuneError {
			return false
		}
	}
	return true
}

// ---- ordered JSON model -------------------------------------------------------

type member struct {
	key string
	val any
}

// object keeps members in document order.
type object []member

func parse(b []byte) (any, error) {
	trimmed := bytes.TrimSpace(b)
	if len(trimmed) == 0 || (trimmed[0] != '{' && trimmed[0] != '[' && trimmed[0] != '"') {
		// Bare numbers/booleans are more useful shown as text.
		return nil, errors.New("not a JSON container")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	v, err := decode(dec)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("trailing data")
	}
	return v, nil
}

func decode(dec *json.Decoder) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			obj := object{}
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return nil, err
				}
				k, ok := kt.(string)
				if !ok {
					return nil, errors.New("bad object key")
				}
				v, err := decode(dec)
				if err != nil {
					return nil, err
				}
				obj = append(obj, member{k, v})
			}
			if _, err := dec.Token(); err != nil {
				return nil, err
			}
			return obj, nil
		case '[':
			arr := []any{}
			for dec.More() {
				v, err := decode(dec)
				if err != nil {
					return nil, err
				}
				arr = append(arr, v)
			}
			if _, err := dec.Token(); err != nil {
				return nil, err
			}
			return arr, nil
		}
		return nil, errors.New("unexpected delimiter")
	default:
		return tok, nil // string, json.Number, bool, nil
	}
}

func write(buf *bytes.Buffer, v any, depth int) {
	indent := func(d int) {
		buf.WriteByte('\n')
		buf.WriteString(strings.Repeat("  ", d))
	}
	switch t := v.(type) {
	case object:
		if len(t) == 0 {
			buf.WriteString("{}")
			return
		}
		buf.WriteByte('{')
		for i, m := range t {
			if i > 0 {
				buf.WriteByte(',')
			}
			indent(depth + 1)
			kb, _ := json.Marshal(m.key)
			buf.Write(kb)
			buf.WriteString(": ")
			write(buf, m.val, depth+1)
		}
		indent(depth)
		buf.WriteByte('}')
	case []any:
		if len(t) == 0 {
			buf.WriteString("[]")
			return
		}
		buf.WriteByte('[')
		for i, e := range t {
			if i > 0 {
				buf.WriteByte(',')
			}
			indent(depth + 1)
			write(buf, e, depth+1)
		}
		indent(depth)
		buf.WriteByte(']')
	case json.Number:
		buf.WriteString(t.String())
	case nil:
		buf.WriteString("null")
	default:
		b, _ := json.Marshal(t)
		buf.Write(b)
	}
}

// ---- Jackson type hints -------------------------------------------------------
//
// Jackson's default typing adds "@class" to objects and wraps other values as
// ["fully.qualified.ClassName", value].

const classProperty = "@class"

var javaClassName = regexp.MustCompile(`^[A-Za-z_$][\w$]*(\.[A-Za-z_$][\w$]*)+(\[\])*$`)

func isWrapper(a []any) bool {
	if len(a) != 2 {
		return false
	}
	s, ok := a[0].(string)
	return ok && javaClassName.MatchString(s)
}

func hasHints(v any) bool {
	switch t := v.(type) {
	case object:
		for _, m := range t {
			if m.key == classProperty || hasHints(m.val) {
				return true
			}
		}
	case []any:
		if isWrapper(t) {
			return true
		}
		for _, e := range t {
			if hasHints(e) {
				return true
			}
		}
	}
	return false
}

func strip(v any) any {
	switch t := v.(type) {
	case object:
		out := make(object, 0, len(t))
		for _, m := range t {
			if m.key == classProperty {
				continue
			}
			out = append(out, member{m.key, strip(m.val)})
		}
		return out
	case []any:
		if isWrapper(t) {
			return strip(t[1])
		}
		out := make([]any, len(t))
		for i, e := range t {
			out[i] = strip(e)
		}
		return out
	}
	return v
}
