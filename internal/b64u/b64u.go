// Package b64u implements canonical unpadded base64url (RFC 4648 §5) as JOSE
// requires: no padding, no whitespace, no non-alphabet characters, and no
// non-zero trailing bits (so each byte string has exactly one encoding).
package b64u

import (
	"encoding/base64"
	"errors"
)

var enc = base64.RawURLEncoding.Strict()

// ErrNonCanonical is returned for any input that is not canonical base64url.
var ErrNonCanonical = errors.New("not canonical unpadded base64url")

// Decode decodes s, rejecting padding, other alphabets and stray bits.
func Decode(s string) ([]byte, error) {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return nil, ErrNonCanonical
		}
	}
	b, err := enc.DecodeString(s)
	if err != nil {
		return nil, ErrNonCanonical
	}
	if enc.EncodeToString(b) != s { // defence in depth against any decoder leniency
		return nil, ErrNonCanonical
	}
	return b, nil
}

// Encode returns the canonical unpadded base64url encoding of b.
func Encode(b []byte) string { return enc.EncodeToString(b) }
