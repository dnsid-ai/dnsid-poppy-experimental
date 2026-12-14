// Package sjson is a strict JSON decoder for security-sensitive objects:
// it rejects duplicate member names at every depth (compared after string
// unescaping, so "a" and "\u0061" collide), invalid UTF-8, trailing data and
// excessive nesting. Numbers are kept as json.Number.
package sjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"unicode/utf8"
)

// MaxDepth bounds nesting.
const MaxDepth = 32

var (
	ErrDuplicate = errors.New("duplicate JSON member")
	ErrSyntax    = errors.New("invalid JSON")
	ErrUTF8      = errors.New("invalid UTF-8 in JSON")
	ErrTrailing  = errors.New("trailing data after JSON value")
	ErrDepth     = errors.New("JSON nesting too deep")
	ErrNotObject = errors.New("JSON value is not an object")
)

// Parse decodes b into map[string]any, []any, string, json.Number, bool or nil.
func Parse(b []byte) (any, error) {
	if !utf8.Valid(b) {
		return nil, ErrUTF8
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	v, err := value(dec, 0)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, ErrTrailing
	}
	return v, nil
}

// Object parses b and requires a top-level object.
func Object(b []byte) (map[string]any, error) {
	v, err := Parse(b)
	if err != nil {
		return nil, err
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, ErrNotObject
	}
	return m, nil
}

func value(dec *json.Decoder, depth int) (any, error) {
	if depth > MaxDepth {
		return nil, ErrDepth
	}
	t, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSyntax, err)
	}
	switch d := t.(type) {
	case json.Delim:
		switch d {
		case '{':
			m := map[string]any{}
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return nil, fmt.Errorf("%w: %v", ErrSyntax, err)
				}
				k, ok := kt.(string)
				if !ok {
					return nil, ErrSyntax
				}
				if _, dup := m[k]; dup {
					return nil, fmt.Errorf("%w: %q", ErrDuplicate, k)
				}
				v, err := value(dec, depth+1)
				if err != nil {
					return nil, err
				}
				m[k] = v
			}
			if _, err := dec.Token(); err != nil { // '}'
				return nil, fmt.Errorf("%w: %v", ErrSyntax, err)
			}
			return m, nil
		case '[':
			a := []any{}
			for dec.More() {
				v, err := value(dec, depth+1)
				if err != nil {
					return nil, err
				}
				a = append(a, v)
			}
			if _, err := dec.Token(); err != nil { // ']'
				return nil, fmt.Errorf("%w: %v", ErrSyntax, err)
			}
			return a, nil
		}
		return nil, ErrSyntax
	default:
		return t, nil // string, json.Number, bool, nil
	}
}

var intRE = regexp.MustCompile(`^-?(0|[1-9][0-9]*)$`)

// Int returns m[k] as an int64 if it is a JSON integer (no fraction or
// exponent) that fits in int64.
func Int(m map[string]any, k string) (int64, bool) {
	n, ok := m[k].(json.Number)
	if !ok || !intRE.MatchString(string(n)) {
		return 0, false
	}
	v, err := n.Int64()
	return v, err == nil
}

// Str returns m[k] as a string.
func Str(m map[string]any, k string) (string, bool) {
	s, ok := m[k].(string)
	return s, ok
}
