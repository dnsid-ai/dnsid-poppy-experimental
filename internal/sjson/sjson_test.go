package sjson

import (
	"errors"
	"strings"
	"testing"
)

func TestStrict(t *testing.T) {
	cases := []struct {
		in   string
		want error
	}{
		{`{"a":1,"a":2}`, ErrDuplicate},
		{`{"a":1,"\u0061":2}`, ErrDuplicate},
		{`{"x":{"b":1,"b":1}}`, ErrDuplicate},
		{`{"x":[{"b":1,"b":1}]}`, ErrDuplicate},
		{"{\"a\":\"\xff\"}", ErrUTF8},
		{`{"a":1} {}`, ErrTrailing},
		{`[1]`, ErrNotObject},
		{strings.Repeat("[", 40) + strings.Repeat("]", 40), nil}, // depth checked below via Parse
	}
	for i, c := range cases[:7] {
		_, err := Object([]byte(c.in))
		if !errors.Is(err, c.want) {
			t.Errorf("case %d %q: err=%v want %v", i, c.in, err, c.want)
		}
	}
	if _, err := Parse([]byte(cases[7].in)); !errors.Is(err, ErrDepth) {
		t.Errorf("depth 40: %v", err)
	}
	if _, err := Parse([]byte(strings.Repeat("[", 10) + strings.Repeat("]", 10))); err != nil {
		t.Errorf("depth 10: %v", err)
	}
}

func TestIntStr(t *testing.T) {
	m, err := Object([]byte(`{"i":5,"f":5.0,"e":5e0,"big":99999999999999999999,"s":"x"}`))
	if err != nil {
		t.Fatal(err)
	}
	if v, ok := Int(m, "i"); !ok || v != 5 {
		t.Error("i")
	}
	for _, k := range []string{"f", "e", "big", "s", "missing"} {
		if _, ok := Int(m, k); ok {
			t.Errorf("Int accepted %s", k)
		}
	}
	if s, ok := Str(m, "s"); !ok || s != "x" {
		t.Error("s")
	}
	if _, ok := Str(m, "i"); ok {
		t.Error("Str accepted a number")
	}
}
