package native

import (
	"encoding/json"
	"sort"

	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/sfv"
)

// Declarations parses Poppy-Extensions per spec 3.4 (L405-409) and WIRE §3:
// an RFC 9651 List whose String items with a String "v" parameter declare
// extensions. Token items, other types and non-String v do not declare. A
// parse failure declares nothing. Conflicts (a name declared more than once)
// are reported for restricted-route policy; native handling ignores them.
type Declarations struct {
	Present   bool                // header present
	ParseOK   bool                // parsed as an RFC 9651 List
	Declared  map[string][]string // name -> versions, in order
	Conflicts []string            // names declared more than once
}

// ParseDeclarations parses the Poppy-Extensions field lines.
func ParseDeclarations(lines []string) Declarations {
	d := Declarations{Present: len(lines) > 0, Declared: map[string][]string{}}
	if !d.Present {
		d.ParseOK = true
		return d
	}
	list, err := sfv.ParseList(lines)
	if err != nil {
		return d // parse failure: no extensions declared
	}
	d.ParseOK = true
	for _, m := range list {
		if m.IsInner || m.Item.Kind != sfv.String {
			continue
		}
		v, ok := m.Param("v")
		if !ok || v.Kind != sfv.String {
			continue
		}
		name := m.Item.Str
		if len(d.Declared[name]) == 1 {
			d.Conflicts = append(d.Conflicts, name)
		}
		d.Declared[name] = append(d.Declared[name], v.Str)
	}
	return d
}

// Canonical returns an unambiguous, order-independent encoding of the
// declared set, for Session state.
func (d Declarations) Canonical() string {
	names := make([]string, 0, len(d.Declared))
	for n := range d.Declared {
		names = append(names, n)
	}
	sort.Strings(names)
	pairs := make([][]any, 0, len(names))
	for _, n := range names {
		pairs = append(pairs, []any{n, d.Declared[n]})
	}
	b, _ := json.Marshal(pairs)
	return string(b)
}
