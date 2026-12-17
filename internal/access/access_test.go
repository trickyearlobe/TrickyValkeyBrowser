package access

import (
	"reflect"
	"testing"
)

func TestMatch(t *testing.T) {
	cases := []struct {
		pat, s string
		want   bool
	}{
		{"*", "", true},
		{"*", "anything", true},
		{"orders:*", "orders:42", true},
		{"orders:*", "orders:", true},
		{"orders:*", "order:42", false},
		{"orders:*", "xorders:42", false},
		{"*:42", "orders:42", true},
		{"a?c", "abc", true},
		{"a?c", "ac", false},
		{"a*b*c", "aXXbYYc", true},
		{"a*b*c", "aXXbYY", false},
		{"a[bc]", "ab", false},
		{"a[bc]", "a[bc]", true},
		{`a\*`, `a\x`, true},
		{"cart_*::*", "cart_items::7", true},
		{"cart_*::*", "cart_items:7", false},
	}
	for _, c := range cases {
		if got := Match(c.pat, c.s); got != c.want {
			t.Errorf("Match(%q, %q) = %v, want %v", c.pat, c.s, got, c.want)
		}
	}
}

func TestServerPattern(t *testing.T) {
	if got, want := ServerPattern(`a[b]\c^*?`), `a\[b\]\\c\^*?`; got != want {
		t.Fatalf("ServerPattern = %q, want %q", got, want)
	}
}

func TestParseAndPatternsFor(t *testing.T) {
	p, err := Parse(" admins = * ; orders-team=orders:*, cart:* ;*=public:*;orders-team=cart:*")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := p.PatternsFor([]string{"orders-team"}), []string{"cart:*", "orders:*", "public:*"}; !reflect.DeepEqual(got, want) {
		t.Errorf("orders-team: got %v want %v", got, want)
	}
	if got, want := p.PatternsFor(nil), []string{"public:*"}; !reflect.DeepEqual(got, want) {
		t.Errorf("no groups: got %v want %v", got, want)
	}
	if got := p.PatternsFor([]string{"admins"}); !Allowed(got, "anything") {
		t.Errorf("admins should see everything, got %v", got)
	}
	if Allowed(p.PatternsFor([]string{"orders-team"}), "secret:1") {
		t.Error("orders-team must not see secret:1")
	}
}

func TestParseErrors(t *testing.T) {
	for _, s := range []string{"nogroup", "=x", "g=", "g= , "} {
		if _, err := Parse(s); err == nil {
			t.Errorf("Parse(%q) should fail", s)
		}
	}
}

func TestRelevant(t *testing.T) {
	p, _ := Parse("admins=*;orders-team=orders:*")
	got := p.Relevant([]string{"x", "orders-team", "y", "admins"})
	if !reflect.DeepEqual(got, []string{"orders-team", "admins"}) {
		t.Fatalf("got %v", got)
	}
}
