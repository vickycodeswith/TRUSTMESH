package crypto

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

var (
	ErrInvalidJSON    = errors.New("invalid json input")
	ErrDuplicateKey   = errors.New("duplicate json object key")
	ErrInvalidNumber  = errors.New("unsupported or non-finite json number")
	ErrInvalidUnicode = errors.New("invalid utf-8 or lone utf-16 surrogate in json string")
	ErrTooDeep        = errors.New("json nesting depth exceeds limit")
)

const maxJCSDepth = 64

// CanonicalizeJSON formats a JSON document according to RFC 8785 (JCS):
// - Validates strict RFC 8259 syntax and rejects trailing bytes.
// - Rejects duplicate object keys (compared after decoding escape sequences).
// - Rejects invalid UTF-8 and unpaired UTF-16 surrogates.
// - Rejects non-finite/overflowing IEEE-754 numbers.
// - Sorts object keys by UTF-16 code units.
// - Serializes strings per RFC 8785 §3.2.2.2.
// - Serializes numbers per ECMAScript Number::toString(10) (RFC 8785 §3.2.2.3).
func CanonicalizeJSON(input []byte) ([]byte, error) {
	if !utf8.Valid(input) {
		return nil, ErrInvalidUnicode
	}
	p := &jcsParser{data: input}
	p.skipWS()
	val, err := p.parseValue(0)
	if err != nil {
		return nil, err
	}
	p.skipWS()
	if p.pos != len(p.data) {
		return nil, fmt.Errorf("%w: unexpected trailing data at byte %d", ErrInvalidJSON, p.pos)
	}
	var buf bytes.Buffer
	if err := writeJCSValue(&buf, val); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// ParseStrictJSONObject parses a JSON object strictly (rejecting duplicate keys,
// invalid UTF-8, lone surrogates, and overflowing numbers) and returns it as a
// map of raw canonicalized values keyed by decoded member name.
func ParseStrictJSONObject(input []byte) (map[string][]byte, error) {
	if !utf8.Valid(input) {
		return nil, ErrInvalidUnicode
	}
	p := &jcsParser{data: input}
	p.skipWS()
	val, err := p.parseValue(0)
	if err != nil {
		return nil, err
	}
	p.skipWS()
	if p.pos != len(p.data) {
		return nil, fmt.Errorf("%w: unexpected trailing data at byte %d", ErrInvalidJSON, p.pos)
	}
	if val.kind != jcsObject {
		return nil, fmt.Errorf("%w: expected json object", ErrInvalidJSON)
	}
	out := make(map[string][]byte, len(val.obj))
	for _, member := range val.obj {
		var buf bytes.Buffer
		if err := writeJCSValue(&buf, member.val); err != nil {
			return nil, err
		}
		out[member.key] = buf.Bytes()
	}
	return out, nil
}

type jcsKind uint8

const (
	jcsNull jcsKind = iota
	jcsBool
	jcsNumber
	jcsString
	jcsArray
	jcsObject
)

type jcsMember struct {
	key    string
	keyU16 []uint16
	val    jcsValue
}

type jcsValue struct {
	kind jcsKind
	b    bool
	num  float64
	str  string
	arr  []jcsValue
	obj  []jcsMember
}

type jcsParser struct {
	data []byte
	pos  int
}

func (p *jcsParser) skipWS() {
	for p.pos < len(p.data) {
		switch p.data[p.pos] {
		case ' ', '\t', '\r', '\n':
			p.pos++
		default:
			return
		}
	}
}

func (p *jcsParser) parseValue(depth int) (jcsValue, error) {
	if depth > maxJCSDepth {
		return jcsValue{}, ErrTooDeep
	}
	if p.pos >= len(p.data) {
		return jcsValue{}, fmt.Errorf("%w: unexpected end of input", ErrInvalidJSON)
	}
	switch p.data[p.pos] {
	case 'n':
		return p.parseLiteral("null", jcsValue{kind: jcsNull})
	case 't':
		return p.parseLiteral("true", jcsValue{kind: jcsBool, b: true})
	case 'f':
		return p.parseLiteral("false", jcsValue{kind: jcsBool, b: false})
	case '"':
		s, err := p.parseString()
		if err != nil {
			return jcsValue{}, err
		}
		return jcsValue{kind: jcsString, str: s}, nil
	case '[':
		return p.parseArray(depth + 1)
	case '{':
		return p.parseObject(depth + 1)
	default:
		if p.data[p.pos] == '-' || (p.data[p.pos] >= '0' && p.data[p.pos] <= '9') {
			return p.parseNumber()
		}
		return jcsValue{}, fmt.Errorf("%w: unexpected byte %q at %d", ErrInvalidJSON, p.data[p.pos], p.pos)
	}
}

func (p *jcsParser) parseLiteral(lit string, val jcsValue) (jcsValue, error) {
	if p.pos+len(lit) > len(p.data) || string(p.data[p.pos:p.pos+len(lit)]) != lit {
		return jcsValue{}, fmt.Errorf("%w: invalid literal at %d", ErrInvalidJSON, p.pos)
	}
	p.pos += len(lit)
	return val, nil
}

func (p *jcsParser) parseArray(depth int) (jcsValue, error) {
	p.pos++ // skip '['
	p.skipWS()
	var items []jcsValue
	if p.pos < len(p.data) && p.data[p.pos] == ']' {
		p.pos++
		return jcsValue{kind: jcsArray, arr: items}, nil
	}
	for {
		val, err := p.parseValue(depth)
		if err != nil {
			return jcsValue{}, err
		}
		items = append(items, val)
		p.skipWS()
		if p.pos >= len(p.data) {
			return jcsValue{}, fmt.Errorf("%w: unterminated array", ErrInvalidJSON)
		}
		if p.data[p.pos] == ']' {
			p.pos++
			return jcsValue{kind: jcsArray, arr: items}, nil
		}
		if p.data[p.pos] != ',' {
			return jcsValue{}, fmt.Errorf("%w: expected ',' or ']' at %d", ErrInvalidJSON, p.pos)
		}
		p.pos++
		p.skipWS()
	}
}

func (p *jcsParser) parseObject(depth int) (jcsValue, error) {
	p.pos++ // skip '{'
	p.skipWS()
	var members []jcsMember
	seen := make(map[string]struct{})
	if p.pos < len(p.data) && p.data[p.pos] == '}' {
		p.pos++
		return jcsValue{kind: jcsObject, obj: members}, nil
	}
	for {
		if p.pos >= len(p.data) || p.data[p.pos] != '"' {
			return jcsValue{}, fmt.Errorf("%w: expected object key string at %d", ErrInvalidJSON, p.pos)
		}
		key, err := p.parseString()
		if err != nil {
			return jcsValue{}, err
		}
		if _, dup := seen[key]; dup {
			return jcsValue{}, fmt.Errorf("%w: %q", ErrDuplicateKey, key)
		}
		seen[key] = struct{}{}
		p.skipWS()
		if p.pos >= len(p.data) || p.data[p.pos] != ':' {
			return jcsValue{}, fmt.Errorf("%w: expected ':' at %d", ErrInvalidJSON, p.pos)
		}
		p.pos++
		p.skipWS()
		val, err := p.parseValue(depth)
		if err != nil {
			return jcsValue{}, err
		}
		members = append(members, jcsMember{
			key:    key,
			keyU16: utf16.Encode([]rune(key)),
			val:    val,
		})
		p.skipWS()
		if p.pos >= len(p.data) {
			return jcsValue{}, fmt.Errorf("%w: unterminated object", ErrInvalidJSON)
		}
		if p.data[p.pos] == '}' {
			p.pos++
			sort.Slice(members, func(i, j int) bool {
				return compareUTF16(members[i].keyU16, members[j].keyU16) < 0
			})
			return jcsValue{kind: jcsObject, obj: members}, nil
		}
		if p.data[p.pos] != ',' {
			return jcsValue{}, fmt.Errorf("%w: expected ',' or '}' at %d", ErrInvalidJSON, p.pos)
		}
		p.pos++
		p.skipWS()
	}
}

func compareUTF16(a, b []uint16) int {
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		if a[i] < b[i] {
			return -1
		}
		if a[i] > b[i] {
			return 1
		}
	}
	switch {
	case len(a) < len(b):
		return -1
	case len(a) > len(b):
		return 1
	default:
		return 0
	}
}

func (p *jcsParser) parseString() (string, error) {
	p.pos++ // skip opening '"'
	var b strings.Builder
	for p.pos < len(p.data) {
		c := p.data[p.pos]
		if c == '"' {
			p.pos++
			return b.String(), nil
		}
		if c < 0x20 {
			return "", fmt.Errorf("%w: unescaped control character 0x%02x at %d", ErrInvalidJSON, c, p.pos)
		}
		if c == '\\' {
			p.pos++
			if p.pos >= len(p.data) {
				return "", fmt.Errorf("%w: truncated escape", ErrInvalidJSON)
			}
			esc := p.data[p.pos]
			p.pos++
			switch esc {
			case '"', '\\', '/':
				b.WriteByte(esc)
			case 'b':
				b.WriteByte('\b')
			case 'f':
				b.WriteByte('\f')
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			case 'u':
				u1, err := p.parseHex4()
				if err != nil {
					return "", err
				}
				if utf16.IsSurrogate(rune(u1)) {
					if u1 < 0xD800 || u1 > 0xDBFF {
						return "", fmt.Errorf("%w: unexpected low surrogate U+%04X", ErrInvalidUnicode, u1)
					}
					if p.pos+2 > len(p.data) || p.data[p.pos] != '\\' || p.data[p.pos+1] != 'u' {
						return "", fmt.Errorf("%w: missing low surrogate after U+%04X", ErrInvalidUnicode, u1)
					}
					p.pos += 2
					u2, err := p.parseHex4()
					if err != nil {
						return "", err
					}
					if u2 < 0xDC00 || u2 > 0xDFFF {
						return "", fmt.Errorf("%w: invalid low surrogate U+%04X", ErrInvalidUnicode, u2)
					}
					r := utf16.DecodeRune(rune(u1), rune(u2))
					b.WriteRune(r)
				} else {
					b.WriteRune(rune(u1))
				}
			default:
				return "", fmt.Errorf("%w: invalid escape \\%c", ErrInvalidJSON, esc)
			}
			continue
		}
		if c < utf8.RuneSelf {
			b.WriteByte(c)
			p.pos++
			continue
		}
		r, size := utf8.DecodeRune(p.data[p.pos:])
		if r == utf8.RuneError && size == 1 {
			return "", ErrInvalidUnicode
		}
		b.WriteRune(r)
		p.pos += size
	}
	return "", fmt.Errorf("%w: unterminated string", ErrInvalidJSON)
}

func (p *jcsParser) parseHex4() (uint16, error) {
	if p.pos+4 > len(p.data) {
		return 0, fmt.Errorf("%w: truncated \\u escape", ErrInvalidJSON)
	}
	raw := string(p.data[p.pos : p.pos+4])
	p.pos += 4
	v, err := strconv.ParseUint(raw, 16, 16)
	if err != nil {
		return 0, fmt.Errorf("%w: invalid \\u hex %q", ErrInvalidJSON, raw)
	}
	return uint16(v), nil
}

func (p *jcsParser) parseNumber() (jcsValue, error) {
	start := p.pos
	if p.data[p.pos] == '-' {
		p.pos++
		if p.pos >= len(p.data) {
			return jcsValue{}, fmt.Errorf("%w: incomplete number", ErrInvalidNumber)
		}
	}
	if p.data[p.pos] == '0' {
		p.pos++
		if p.pos < len(p.data) && p.data[p.pos] >= '0' && p.data[p.pos] <= '9' {
			return jcsValue{}, fmt.Errorf("%w: leading zero in number", ErrInvalidNumber)
		}
	} else if p.data[p.pos] >= '1' && p.data[p.pos] <= '9' {
		for p.pos < len(p.data) && p.data[p.pos] >= '0' && p.data[p.pos] <= '9' {
			p.pos++
		}
	} else {
		return jcsValue{}, fmt.Errorf("%w: invalid number at %d", ErrInvalidNumber, start)
	}

	if p.pos < len(p.data) && p.data[p.pos] == '.' {
		p.pos++
		if p.pos >= len(p.data) || p.data[p.pos] < '0' || p.data[p.pos] > '9' {
			return jcsValue{}, fmt.Errorf("%w: missing fractional digits", ErrInvalidNumber)
		}
		for p.pos < len(p.data) && p.data[p.pos] >= '0' && p.data[p.pos] <= '9' {
			p.pos++
		}
	}

	if p.pos < len(p.data) && (p.data[p.pos] == 'e' || p.data[p.pos] == 'E') {
		p.pos++
		if p.pos < len(p.data) && (p.data[p.pos] == '+' || p.data[p.pos] == '-') {
			p.pos++
		}
		if p.pos >= len(p.data) || p.data[p.pos] < '0' || p.data[p.pos] > '9' {
			return jcsValue{}, fmt.Errorf("%w: missing exponent digits", ErrInvalidNumber)
		}
		for p.pos < len(p.data) && p.data[p.pos] >= '0' && p.data[p.pos] <= '9' {
			p.pos++
		}
	}

	raw := string(p.data[start:p.pos])
	f, err := strconv.ParseFloat(raw, 64)
	if err != nil {
		// Reject overflow to Inf; underflow to 0 is allowed by IEEE-754 unless RangeError with non-zero raw?
		// RFC 8785 relies on IEEE-754 double parsing (ECMAScript JSON.parse), where >1.797e308 overflows to Inf
		// and must be rejected as unsupported in JSON.
		if errors.Is(err, strconv.ErrRange) && math.IsInf(f, 0) {
			return jcsValue{}, fmt.Errorf("%w: number %q overflows IEEE-754 double", ErrInvalidNumber, raw)
		}
		if !errors.Is(err, strconv.ErrRange) {
			return jcsValue{}, fmt.Errorf("%w: %q: %v", ErrInvalidNumber, raw, err)
		}
	}
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return jcsValue{}, fmt.Errorf("%w: non-finite number %q", ErrInvalidNumber, raw)
	}
	if f == 0 {
		f = 0 // normalize -0 to +0
	}
	return jcsValue{kind: jcsNumber, num: f}, nil
}

func writeJCSValue(buf *bytes.Buffer, v jcsValue) error {
	switch v.kind {
	case jcsNull:
		buf.WriteString("null")
	case jcsBool:
		if v.b {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case jcsNumber:
		s, err := formatECMAScriptNumber(v.num)
		if err != nil {
			return err
		}
		buf.WriteString(s)
	case jcsString:
		writeJCSString(buf, v.str)
	case jcsArray:
		buf.WriteByte('[')
		for i, item := range v.arr {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeJCSValue(buf, item); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case jcsObject:
		buf.WriteByte('{')
		for i, m := range v.obj {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeJCSString(buf, m.key)
			buf.WriteByte(':')
			if err := writeJCSValue(buf, m.val); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		return fmt.Errorf("%w: unknown json value kind", ErrInvalidJSON)
	}
	return nil
}

// writeJCSString implements RFC 8785 §3.2.2.2 string escaping.
func writeJCSString(buf *bytes.Buffer, s string) {
	buf.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		case '\b':
			buf.WriteString(`\b`)
		case '\t':
			buf.WriteString(`\t`)
		case '\n':
			buf.WriteString(`\n`)
		case '\f':
			buf.WriteString(`\f`)
		case '\r':
			buf.WriteString(`\r`)
		default:
			if r >= 0 && r < 0x20 {
				fmt.Fprintf(buf, `\u%04x`, r)
			} else {
				buf.WriteRune(r)
			}
		}
	}
	buf.WriteByte('"')
}

// formatECMAScriptNumber implements ES2015+ Number::toString(10) required by RFC 8785 §3.2.2.3.
func formatECMAScriptNumber(f float64) (string, error) {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return "", ErrInvalidNumber
	}
	if f == 0 {
		return "0", nil
	}
	var neg bool
	if f < 0 {
		neg = true
		f = -f
	}

	// Shortest round-trip decimal representation in scientific notation: d[.ddd]e[+-]exp
	sci := strconv.FormatFloat(f, 'e', -1, 64)
	eIdx := strings.IndexByte(sci, 'e')
	mant := sci[:eIdx]
	expVal, err := strconv.Atoi(sci[eIdx+1:])
	if err != nil {
		return "", fmt.Errorf("%w: exponent parse failed: %v", ErrInvalidNumber, err)
	}

	digits := strings.ReplaceAll(mant, ".", "")
	digits = strings.TrimRight(digits, "0")
	if digits == "" {
		return "0", nil
	}
	k := len(digits)
	n := expVal + 1 // value = 0.<digits> * 10^n

	var out strings.Builder
	if neg {
		out.WriteByte('-')
	}
	switch {
	case k <= n && n <= 21:
		out.WriteString(digits)
		for i := 0; i < n-k; i++ {
			out.WriteByte('0')
		}
	case 0 < n && n <= 21:
		out.WriteString(digits[:n])
		out.WriteByte('.')
		out.WriteString(digits[n:])
	case -6 < n && n <= 0:
		out.WriteString("0.")
		for i := 0; i < -n; i++ {
			out.WriteByte('0')
		}
		out.WriteString(digits)
	default:
		out.WriteByte(digits[0])
		if k > 1 {
			out.WriteByte('.')
			out.WriteString(digits[1:])
		}
		out.WriteByte('e')
		if n-1 >= 0 {
			out.WriteByte('+')
		}
		out.WriteString(strconv.Itoa(n - 1))
	}
	return out.String(), nil
}
