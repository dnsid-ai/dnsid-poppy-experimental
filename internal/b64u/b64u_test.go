package b64u

import "testing"

func TestDecodeStrict(t *testing.T) {
	if b, err := Decode("AQAB"); err != nil || len(b) != 3 {
		t.Fatal(b, err)
	}
	for _, bad := range []string{"AQAB=", "AQ+B", "AQ/B", "AQ B", "A", "AR", "AQAC"[:3] + "\n", "AQB"} {
		// "AR": non-canonical trailing bits ("AQ" is canonical for 0x01)
		if _, err := Decode(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if _, err := Decode("AQ"); err != nil {
		t.Errorf("canonical AQ rejected: %v", err)
	}
	if Encode([]byte{0xfb, 0xff}) != "-_8" {
		t.Error(Encode([]byte{0xfb, 0xff}))
	}
}
