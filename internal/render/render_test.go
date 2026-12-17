package render

import (
	"strings"
	"testing"
)

func TestJSONKeepsOrderAndPrecision(t *testing.T) {
	r := Value([]byte(`{"z":1,"a":12345678901234567890.5,"m":[true,null,"x"]}`), false)
	if r.Kind != KindJSON {
		t.Fatalf("kind = %s", r.Kind)
	}
	want := "{\n  \"z\": 1,\n  \"a\": 12345678901234567890.5,\n  \"m\": [\n    true,\n    null,\n    \"x\"\n  ]\n}"
	if r.Text != want {
		t.Fatalf("got\n%s\nwant\n%s", r.Text, want)
	}
	if r.HasTypeHints {
		t.Error("no type hints expected")
	}
}

func TestStripTypeHints(t *testing.T) {
	in := `{"@class":"com.example.Order","id":["java.lang.Long",42],"lines":["java.util.ArrayList",[{"@class":"com.example.Line","sku":"A1"}]],"tags":["not a class","x"]}`
	raw := Value([]byte(in), false)
	if !raw.HasTypeHints || !strings.Contains(raw.Text, "@class") {
		t.Fatalf("raw view should keep hints: %+v", raw)
	}
	got := Value([]byte(in), true)
	want := "{\n  \"id\": 42,\n  \"lines\": [\n    {\n      \"sku\": \"A1\"\n    }\n  ],\n  \"tags\": [\n    \"not a class\",\n    \"x\"\n  ]\n}"
	if got.Text != want {
		t.Fatalf("got\n%s\nwant\n%s", got.Text, want)
	}
}

func TestTextAndBinary(t *testing.T) {
	if r := Value([]byte("hello\nworld"), false); r.Kind != KindText || r.Text != "hello\nworld" {
		t.Errorf("text: %+v", r)
	}
	if r := Value([]byte("42"), false); r.Kind != KindText {
		t.Errorf("bare number should be text: %+v", r)
	}
	if r := Value([]byte{0xac, 0xed, 0x00, 0x05, 's', 'r'}, false); r.Kind != KindBinary || !strings.Contains(r.Text, "ac ed 00 05") {
		t.Errorf("binary: %+v", r)
	}
	if r := Value([]byte(`{"a":1} trailing`), false); r.Kind != KindText {
		t.Errorf("JSON with trailing data should be text: %+v", r)
	}
}

func TestDisplayKey(t *testing.T) {
	if got := DisplayKey("orders::1"); got != "orders::1" {
		t.Error(got)
	}
	if got := DisplayKey("a\x00b"); got != `a\u0000b` {
		t.Errorf("got %q", got)
	}
}

func TestNestingBombIsBounded(t *testing.T) {
	// 10,000 levels of [[[...]]]: must not be pretty-printed.
	bomb := strings.Repeat("[", 10000) + strings.Repeat("]", 10000)
	r := Value([]byte(bomb), false)
	if r.Kind == KindJSON {
		t.Fatal("deeply nested JSON must not be pretty-printed")
	}
	if len(r.Text) > MaxOutputBytes {
		t.Fatalf("output %d bytes exceeds cap", len(r.Text))
	}
	// Just under the depth cap still renders, and output stays bounded.
	ok := strings.Repeat("[", MaxDepth) + strings.Repeat("]", MaxDepth)
	if r := Value([]byte(ok), false); r.Kind != KindJSON {
		t.Fatalf("depth %d should render as JSON, got %s", MaxDepth, r.Kind)
	}
}

func TestOutputCap(t *testing.T) {
	big := "[" + strings.TrimSuffix(strings.Repeat(`"xxxxxxxxxxxxxxxx",`, 200000), ",") + "]"
	r := Value([]byte(big), false)
	if r.Kind != KindJSON || !r.Truncated || len(r.Text) > MaxOutputBytes {
		t.Fatalf("kind=%s truncated=%v len=%d", r.Kind, r.Truncated, len(r.Text))
	}
	long := strings.Repeat("y", MaxOutputBytes+10)
	if r := Value([]byte(long), false); !r.Truncated || len(r.Text) > MaxOutputBytes {
		t.Fatalf("text not capped: %d", len(r.Text))
	}
	if s := Inline([]byte(long)); len(s) > MaxInlineBytes+len("…") {
		t.Fatalf("inline not capped: %d", len(s))
	}
}

func TestSpoofingCharactersAreEscaped(t *testing.T) {
	if got := DisplayKey("orders:\u202egnp.exe"); got != `orders:\u202egnp.exe` {
		t.Errorf("bidi override not escaped: %q", got)
	}
	if got := DisplayKey("a\u200bb"); got != `a\u200bb` {
		t.Errorf("zero-width space not escaped: %q", got)
	}
	if got := DisplayKey("c1\u0085x"); got != `c1\u0085x` {
		t.Errorf("C1 control not escaped: %q", got)
	}
	if a, b := DisplayKey("k\xff"), DisplayKey("k\xfe"); a == b || a != `k\xff` {
		t.Errorf("distinct invalid bytes must render distinctly: %q %q", a, b)
	}
	if r := Value([]byte(`{"name":"x\u202ey"}`), false); !strings.Contains(r.Text, `\u202e`) {
		t.Errorf("bidi inside JSON string not escaped: %s", r.Text)
	}
	if r := Value([]byte("line1\nline2\u202e"), false); r.Text != "line1\nline2\\u202e" {
		t.Errorf("text: %q", r.Text)
	}
}
