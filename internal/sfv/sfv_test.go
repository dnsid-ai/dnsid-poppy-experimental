package sfv

import "testing"

func TestParseList(t *testing.T) {
	ms, err := ParseList([]string{`"profiles.example/dnsid-binding";v="1", tok;v=2`, `(1 2);a, ?1, :AQID:, @1700000000, 1.5, %"caf%c3%a9"`})
	if err != nil {
		t.Fatal(err)
	}
	if len(ms) != 8 {
		t.Fatalf("members %d", len(ms))
	}
	if ms[0].Item.Kind != String || ms[0].Item.Str != "profiles.example/dnsid-binding" {
		t.Errorf("m0 %+v", ms[0])
	}
	if v, ok := ms[0].Param("v"); !ok || v.Kind != String || v.Str != "1" {
		t.Errorf("m0 v %+v", v)
	}
	if ms[1].Item.Kind != Token {
		t.Errorf("m1 %+v", ms[1])
	}
	if v, _ := ms[1].Param("v"); v.Kind != Integer || v.Int != 2 {
		t.Errorf("m1 v %+v", v)
	}
	if !ms[2].IsInner || len(ms[2].Inner) != 2 {
		t.Errorf("m2 %+v", ms[2])
	}
	if ms[3].Item.Kind != Boolean || !ms[3].Item.Bool {
		t.Errorf("m3")
	}
	if ms[4].Item.Kind != ByteSeq || len(ms[4].Item.Bytes) != 3 {
		t.Errorf("m4")
	}
	if ms[5].Item.Kind != Date || ms[5].Item.Int != 1700000000 {
		t.Errorf("m5")
	}
	if ms[6].Item.Kind != Decimal {
		t.Errorf("m6")
	}
	if ms[7].Item.Kind != DisplayString || ms[7].Item.Str != "café" {
		t.Errorf("m7 %+v", ms[7].Item)
	}
}

func TestParseListErrors(t *testing.T) {
	for _, bad := range []string{`"unterminated`, `a,`, `a,,b`, `"x";`, `1.12345`, `a b`, `"\x"`, `:not base64!:`, `a;V=1`, `1a`} {
		if _, err := ParseList([]string{bad}); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if ms, err := ParseList(nil); err != nil || len(ms) != 0 {
		t.Errorf("empty: %v %v", ms, err)
	}
}
