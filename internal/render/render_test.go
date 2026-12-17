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
