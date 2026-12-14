// Package sfv parses RFC 9651 (Structured Field Values) Lists, following the
// parsing algorithms of RFC 9651 §4.2. Any failure returns an error; Poppy
// treats a Poppy-Extensions field that fails to parse as declaring nothing
// (spec 3.4, L405-409).
package sfv

import (
	"encoding/base64"
	"errors"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Kind of a bare item.
type Kind int

const (
	Integer Kind = iota
	Decimal
	String
	Token
	ByteSeq
	Boolean
	Date
	DisplayString
)

// Item is a bare item.
type Item struct {
	Kind  Kind
	Int   int64
	Dec   float64
	Str   string // String, Token, DisplayString
	Bytes []byte
	Bool  bool
}

// Param is a key/value parameter (order preserved; later duplicates overwrite, per RFC 9651).
type Param struct {
	Key   string
	Value Item
}

// Member is a List member: an Item or an Inner List, with parameters.
type Member struct {
	IsInner bool
	Item    Item
	Inner   []Member // items of an inner list (each with its own params)
	Params  []Param
}

// Param looks up a parameter by key.
func (m Member) Param(k string) (Item, bool) {
	for _, p := range m.Params {
		if p.Key == k {
			return p.Value, true
		}
	}
	return Item{}, false
}

var errParse = errors.New("structured field parse failure")

type parser struct {
	s string
	i int
}

func (p *parser) eof() bool  { return p.i >= len(p.s) }
func (p *parser) peek() byte { return p.s[p.i] }

// ParseList parses field values (multiple field lines are combined with ", "
// as RFC 9110 §5.3 and RFC 9651 §4.2 describe).
func ParseList(lines []string) ([]Member, error) {
	in := strings.Join(lines, ", ")
	for i := 0; i < len(in); i++ {
		if in[i] > 0x7e || (in[i] < 0x20 && in[i] != '\t') {
			return nil, errParse // fields are ASCII
		}
	}
	p := &parser{s: in}
	for !p.eof() && p.peek() == ' ' { // discard leading SP
		p.i++
	}
	var out []Member
	for !p.eof() {
		m, err := p.itemOrInner()
		if err != nil {
			return nil, err
		}
		out = append(out, m)
		p.ows()
		if p.eof() {
			return out, nil
		}
		if p.peek() != ',' {
			return nil, errParse
		}
		p.i++
		p.ows()
		if p.eof() {
			return nil, errParse // trailing comma
		}
	}
	// trailing SP is discarded by the algorithm; an empty field is an empty list
	return out, nil
}

func (p *parser) ows() {
	for !p.eof() && (p.peek() == ' ' || p.peek() == '\t') {
		p.i++
	}
}

func (p *parser) itemOrInner() (Member, error) {
	if !p.eof() && p.peek() == '(' {
		return p.innerList()
	}
	it, err := p.bareItem()
	if err != nil {
		return Member{}, err
	}
	ps, err := p.params()
	if err != nil {
		return Member{}, err
	}
	return Member{Item: it, Params: ps}, nil
}

func (p *parser) innerList() (Member, error) {
	p.i++ // '('
	var items []Member
	for !p.eof() {
		for !p.eof() && p.peek() == ' ' {
			p.i++
		}
		if p.eof() {
			break
		}
		if p.peek() == ')' {
			p.i++
			ps, err := p.params()
			if err != nil {
				return Member{}, err
			}
			return Member{IsInner: true, Inner: items, Params: ps}, nil
		}
		it, err := p.bareItem()
		if err != nil {
			return Member{}, err
		}
		ps, err := p.params()
		if err != nil {
			return Member{}, err
		}
		items = append(items, Member{Item: it, Params: ps})
		if p.eof() || (p.peek() != ' ' && p.peek() != ')') {
			return Member{}, errParse
		}
	}
	return Member{}, errParse
}

func (p *parser) params() ([]Param, error) {
	var ps []Param
	for !p.eof() && p.peek() == ';' {
		p.i++
		for !p.eof() && p.peek() == ' ' {
			p.i++
		}
		k, err := p.key()
		if err != nil {
			return nil, err
		}
		v := Item{Kind: Boolean, Bool: true}
		if !p.eof() && p.peek() == '=' {
			p.i++
			if v, err = p.bareItem(); err != nil {
				return nil, err
			}
		}
		replaced := false
		for j := range ps {
			if ps[j].Key == k {
				ps[j].Value = v
				replaced = true
			}
		}
		if !replaced {
			ps = append(ps, Param{Key: k, Value: v})
		}
	}
	return ps, nil
}

func (p *parser) key() (string, error) {
	if p.eof() || !(p.peek() >= 'a' && p.peek() <= 'z' || p.peek() == '*') {
		return "", errParse
	}
	st := p.i
	for !p.eof() {
		c := p.peek()
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.' || c == '*' {
			p.i++
			continue
		}
		break
	}
	return p.s[st:p.i], nil
}

func (p *parser) bareItem() (Item, error) {
	if p.eof() {
		return Item{}, errParse
	}
	c := p.peek()
	switch {
	case c == '-' || c >= '0' && c <= '9':
		return p.number()
	case c == '"':
		return p.str()
	case c == '*' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z':
		return p.token()
	case c == ':':
		return p.byteSeq()
	case c == '?':
		return p.boolean()
	case c == '@':
		p.i++
		it, err := p.number()
		if err != nil || it.Kind != Integer {
			return Item{}, errParse
		}
		return Item{Kind: Date, Int: it.Int}, nil
	case c == '%':
		return p.displayString()
	}
	return Item{}, errParse
}

func (p *parser) number() (Item, error) {
	st := p.i
	neg := false
	if p.peek() == '-' {
		neg = true
		p.i++
	}
	if p.eof() || !(p.peek() >= '0' && p.peek() <= '9') {
		return Item{}, errParse
	}
	isDec := false
	digits := 0
	intDigits := 0
	for !p.eof() {
		c := p.peek()
		if c >= '0' && c <= '9' {
			digits++
			p.i++
		} else if c == '.' && !isDec {
			if digits > 12 {
				return Item{}, errParse
			}
			intDigits = digits
			isDec = true
			p.i++
		} else {
			break
		}
		if !isDec && digits > 15 || isDec && digits > 16 {
			return Item{}, errParse
		}
	}
	num := p.s[st:p.i]
	if !isDec {
		v, err := strconv.ParseInt(num, 10, 64)
		if err != nil {
			return Item{}, errParse
		}
		return Item{Kind: Integer, Int: v}, nil
	}
	if num[len(num)-1] == '.' || digits-intDigits > 3 {
		return Item{}, errParse
	}
	v, err := strconv.ParseFloat(num, 64)
	if err != nil {
		return Item{}, errParse
	}
	_ = neg
	return Item{Kind: Decimal, Dec: v}, nil
}

func (p *parser) str() (Item, error) {
	p.i++ // '"'
	var b strings.Builder
	for !p.eof() {
		c := p.peek()
		p.i++
		switch {
		case c == '\\':
			if p.eof() {
				return Item{}, errParse
			}
			n := p.peek()
			p.i++
			if n != '"' && n != '\\' {
				return Item{}, errParse
			}
			b.WriteByte(n)
		case c == '"':
			return Item{Kind: String, Str: b.String()}, nil
		case c < 0x20 || c > 0x7e:
			return Item{}, errParse
		default:
			b.WriteByte(c)
		}
	}
	return Item{}, errParse
}

func isTchar(c byte) bool {
	if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' {
		return true
	}
	return strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0
}

func (p *parser) token() (Item, error) {
	st := p.i
	p.i++
	for !p.eof() && (isTchar(p.peek()) || p.peek() == ':' || p.peek() == '/') {
		p.i++
	}
	return Item{Kind: Token, Str: p.s[st:p.i]}, nil
}

func (p *parser) byteSeq() (Item, error) {
	p.i++
	end := strings.IndexByte(p.s[p.i:], ':')
	if end < 0 {
		return Item{}, errParse
	}
	enc := p.s[p.i : p.i+end]
	p.i += end + 1
	for i := 0; i < len(enc); i++ {
		c := enc[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/' || c == '=') {
			return Item{}, errParse
		}
	}
	b, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		if b2, err2 := base64.RawStdEncoding.DecodeString(strings.TrimRight(enc, "=")); err2 == nil {
			b = b2 // RFC 9651 §4.2.7: parsers SHOULD accept missing padding
		} else {
			return Item{}, errParse
		}
	}
	return Item{Kind: ByteSeq, Bytes: b}, nil
}

func (p *parser) boolean() (Item, error) {
	p.i++
	if p.eof() {
		return Item{}, errParse
	}
	c := p.peek()
	p.i++
	switch c {
	case '1':
		return Item{Kind: Boolean, Bool: true}, nil
	case '0':
		return Item{Kind: Boolean, Bool: false}, nil
	}
	return Item{}, errParse
}

func (p *parser) displayString() (Item, error) {
	p.i++ // '%'
	if p.eof() || p.peek() != '"' {
		return Item{}, errParse
	}
	p.i++
	var buf []byte
	for !p.eof() {
		c := p.peek()
		p.i++
		switch {
		case c < 0x20 || c > 0x7e:
			return Item{}, errParse
		case c == '%':
			if p.i+2 > len(p.s) {
				return Item{}, errParse
			}
			h := p.s[p.i : p.i+2]
			for _, x := range []byte(h) {
				if !(x >= '0' && x <= '9' || x >= 'a' && x <= 'f') {
					return Item{}, errParse
				}
			}
			v, _ := strconv.ParseUint(h, 16, 8)
			buf = append(buf, byte(v))
			p.i += 2
		case c == '"':
			if !utf8.Valid(buf) {
				return Item{}, errParse
			}
			return Item{Kind: DisplayString, Str: string(buf)}, nil
		default:
			buf = append(buf, c)
		}
	}
	return Item{}, errParse
}
