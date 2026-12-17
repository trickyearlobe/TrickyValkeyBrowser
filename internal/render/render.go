// Package render turns raw stored values into something readable: pretty JSON
// (preserving key order and number precision), plain text, or a hex dump.
//
// Everything here treats its input as hostile: output size and JSON nesting are
// bounded, and invisible or direction-changing characters are made visible so
// that key names and values cannot be spoofed.
package render

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"unicode"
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
	// information that hiding type hints would remove.
	HasTypeHints bool
	// Truncated is true when the rendered output was cut at MaxOutputBytes.
	Truncated bool
}

const (
	// MaxHexBytes caps how much of a binary value is hex-dumped.
	MaxHexBytes = 4096
	// MaxDepth is the deepest JSON nesting that is pretty-printed; deeper
	// documents are shown as text.
	MaxDepth = 64
	// MaxOutputBytes caps the size of any rendered value.
	MaxOutputBytes = 1 << 20
	// MaxInlineBytes caps a single collection element or field as displayed.
	MaxInlineBytes = 4096
)

// Value renders b. When stripHints is true, Jackson type hints are removed from JSON.
func Value(b []byte, stripHints bool) Result {
	if v, err := parse(b); err == nil {
		hints := hasHints(v)
		if stripHints {
			v = strip(v)
		}
		w := &limitWriter{max: MaxOutputBytes}
		write(w, v, 0)
		return Result{Kind: KindJSON, Text: w.String(), HasTypeHints: hints, Truncated: w.full}
	}
	if utf8.Valid(b) && !hasControl(b) {
		text, cut := clip(Visible(string(b), true), MaxOutputBytes)
		return Result{Kind: KindText, Text: text, Truncated: cut}
	}
	cut := len(b) > MaxHexBytes
	if cut {
		b = b[:MaxHexBytes]
	}
	return Result{Kind: KindBinary, Text: hex.Dump(b), Truncated: cut}
}

// Inline renders a collection element or field on one line, capped at MaxInlineBytes.
func Inline(b []byte) string {
	if utf8.Valid(b) && !hasControl(b) {
		s, cut := clip(Visible(string(b), false), MaxInlineBytes)
		if cut {
			s += "…"
		}
		return s
	}
	if len(b) > MaxInlineBytes/2 {
		return hex.EncodeToString(b[:MaxInlineBytes/2]) + "…"
	}
	return hex.EncodeToString(b)
}

// DisplayKey renders a key name for display. Printable text is shown as is;
// control, format (e.g. bidi overrides, zero-width) and invalid bytes are escaped.
func DisplayKey(k string) string { return Visible(k, false) }

// Visible escapes characters that would be invisible or misleading when shown:
// invalid UTF-8 bytes become \xNN, and control or format characters become
// \uXXXX. With keepWhitespace, newline, carriage return and tab are kept.
func Visible(s string, keepWhitespace bool) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size <= 1:
			fmt.Fprintf(&b, `\x%02x`, s[i])
		case keepWhitespace && (r == '\n' || r == '\r' || r == '\t'):
			b.WriteRune(r)
		case suspicious(r):
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			b.WriteString(s[i : i+size])
		}
		i += size
	}
	return b.String()
}

// suspicious reports control characters (C0, DEL, C1), format characters (bidi
// overrides, zero-width characters, BOM) and line/paragraph separators.
func suspicious(r rune) bool {
	return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029'
}

// hasControl reports C0 controls other than common whitespace, or DEL: a sign
// that the value is binary rather than text.
func hasControl(b []byte) bool {
	for _, c := range b {
		if (c < 0x20 && c != '\n' && c != '\r' && c != '\t') || c == 0x7f {
			return true
		}
	}
	return false
}

func clip(s string, max int) (string, bool) {
	if len(s) <= max {
		return s, false
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut], true
}

// limitWriter stops accepting output after max bytes.
type limitWriter struct {
	bytes.Buffer
	max  int
	full bool
}

func (w *limitWriter) str(s string) {
	if w.full {
		return
	}
	if w.Len()+len(s) > w.max {
		s, _ = clip(s, w.max-w.Len())
		w.full = true
	}
	w.WriteString(s)
}

// ---- ordered JSON model -------------------------------------------------------

type member struct {
	key string
	val any
}

// object keeps members in document order.
type object []member

var errTooDeep = errors.New("JSON nested too deeply")

func parse(b []byte) (any, error) {
	trimmed := bytes.TrimSpace(b)
	if len(trimmed) == 0 || (trimmed[0] != '{' && trimmed[0] != '[' && trimmed[0] != '"') {
		// Bare numbers/booleans are more useful shown as text.
		return nil, errors.New("not a JSON container")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	v, err := decode(dec, 0)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("trailing data")
	}
	return v, nil
}

func decode(dec *json.Decoder, depth int) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch t := tok.(type) {
	case json.Delim:
		if depth >= MaxDepth {
			return nil, errTooDeep
		}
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
				v, err := decode(dec, depth+1)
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
				v, err := decode(dec, depth+1)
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

func write(w *limitWriter, v any, depth int) {
	indent := func(d int) {
		w.str("\n")
		w.str(strings.Repeat("  ", d))
	}
	if w.full {
		return
	}
	switch t := v.(type) {
	case object:
		if len(t) == 0 {
			w.str("{}")
			return
		}
		w.str("{")
		for i, m := range t {
			if w.full {
				return
			}
			if i > 0 {
				w.str(",")
			}
			indent(depth + 1)
			w.str(quote(m.key))
			w.str(": ")
			write(w, m.val, depth+1)
		}
		indent(depth)
		w.str("}")
	case []any:
		if len(t) == 0 {
			w.str("[]")
			return
		}
		w.str("[")
		for i, e := range t {
			if w.full {
				return
			}
			if i > 0 {
				w.str(",")
			}
			indent(depth + 1)
			write(w, e, depth+1)
		}
		indent(depth)
		w.str("]")
	case json.Number:
		w.str(t.String())
	case string:
		w.str(quote(t))
	case nil:
		w.str("null")
	case bool:
		if t {
			w.str("true")
		} else {
			w.str("false")
		}
	}
}

// quote produces a JSON string literal in which suspicious characters are
// written as \u escapes, so the output is still valid JSON but nothing hides.
func quote(s string) string {
	b, _ := json.Marshal(s)
	q := string(b)
	var out strings.Builder
	for _, r := range q {
		if suspicious(r) {
			fmt.Fprintf(&out, `\u%04x`, r)
		} else {
			out.WriteRune(r)
		}
	}
	return out.String()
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
