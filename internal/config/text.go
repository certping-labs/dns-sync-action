package config

import (
	"errors"
	"math"
	"strings"
	"unicode/utf8"
)

const maxCharacterString = 255

var errUnpublishable = errors.New(`must not contain a double quote (") or a backslash (\): the DNS server cannot publish it yet`)

// textStrings reads a TXT or CAA value into its character strings as the API does: a value wrapped
// in quotes is a sequence of quoted strings, anything else is plain text split at 255 bytes.
func textStrings(t, value string) ([]string, error) {
	limit := maxCharacterString
	if t == "CAA" {
		limit = math.MaxInt
	}
	strs, err := characterStrings(strings.TrimSpace(value), limit)
	if err != nil {
		return nil, err
	}
	if t == "CAA" && len(strs) != 1 {
		return nil, errors.New("must be one string")
	}
	for _, s := range strs {
		if strings.ContainsAny(s, `"\`) {
			return nil, errUnpublishable
		}
	}
	return strs, nil
}

func characterStrings(value string, limit int) ([]string, error) {
	c := chunker{limit: limit}
	if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
		rest := value
		for rest != "" {
			if rest[0] != '"' {
				return nil, errors.New("has text between its quoted strings")
			}
			rest = rest[1:]
			closed := false
			for rest != "" {
				if rest[0] == '"' {
					rest, closed = rest[1:], true
					break
				}
				unit, n, err := nextUnit(rest)
				if err != nil {
					return nil, err
				}
				c.add(unit)
				rest = rest[n:]
			}
			if !closed {
				return nil, errors.New("has a quoted string with no closing quote")
			}
			c.flush()
			rest = strings.TrimLeft(rest, " \t")
		}
		return c.strs, nil
	}
	for rest := value; rest != ""; {
		if rest[0] == '\\' && !keptEscape(rest) {
			return nil, errUnpublishable
		}
		unit, n, err := nextUnit(rest)
		if err != nil {
			return nil, err
		}
		c.add(unit)
		rest = rest[n:]
	}
	c.flush()
	return c.strs, nil
}

// keptEscape: a backslash before a letter or digit is one the user meant literally, which the
// DNS server cannot publish yet.
func keptEscape(v string) bool {
	if len(v) >= 4 && isDigit(v[1]) && isDigit(v[2]) && isDigit(v[3]) {
		return true
	}
	if len(v) < 2 {
		return true
	}
	c := v[1]
	if isDigit(c) || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' {
		return false
	}
	return ' ' <= c && c <= '~'
}

func isDigit(c byte) bool { return '0' <= c && c <= '9' }

// nextUnit is the bytes the next character or escape puts on the wire, and how much it reads.
func nextUnit(s string) (string, int, error) {
	if s[0] != '\\' {
		_, n := utf8.DecodeRuneInString(s)
		return s[:n], n, nil
	}
	if len(s) < 2 {
		return "", 0, errors.New("ends in a lone backslash")
	}
	if len(s) >= 4 && isDigit(s[1]) && isDigit(s[2]) && isDigit(s[3]) {
		n := int(s[1]-'0')*100 + int(s[2]-'0')*10 + int(s[3]-'0')
		if n > 255 {
			return "", 0, errors.New("has an escape over \\255")
		}
		return string([]byte{byte(n)}), 4, nil
	}
	_, n := utf8.DecodeRuneInString(s[1:])
	return s[1 : 1+n], 1 + n, nil
}

type chunker struct {
	limit   int
	strs    []string
	current strings.Builder
}

func (c *chunker) add(unit string) {
	if c.current.Len()+len(unit) > c.limit {
		c.flush()
	}
	c.current.WriteString(unit)
}

func (c *chunker) flush() {
	c.strs = append(c.strs, c.current.String())
	c.current.Reset()
}

// ValueKey is the form two values of type t are compared in: TXT and CAA as their character
// strings, so `v=x` and `"v=x"` match as they do in DNS; every other value as stored.
func ValueKey(t, value string) string {
	if t != "TXT" && t != "CAA" {
		return value
	}
	strs, err := textStrings(t, value)
	if err != nil {
		return value
	}
	return "\x00" + strings.Join(strs, "\x00")
}

type MailPolicy int

const (
	PolicyNone MailPolicy = iota
	PolicySPF
	PolicyDMARC
)

func (p MailPolicy) String() string {
	switch p {
	case PolicySPF:
		return "SPF"
	case PolicyDMARC:
		return "DMARC"
	}
	return ""
}

// PolicyOf is what a TXT record declares to mail servers. A name may hold one of each.
func PolicyOf(t, host, value string) MailPolicy {
	if t != "TXT" {
		return PolicyNone
	}
	strs, err := textStrings(t, value)
	if err != nil {
		return PolicyNone
	}
	text := strings.Join(strs, "")
	if len(text) >= 6 && strings.EqualFold(text[:6], "v=spf1") && (len(text) == 6 || text[6] == ' ') {
		return PolicySPF
	}
	if host == "_dmarc" || strings.HasPrefix(host, "_dmarc.") {
		first, _, _ := strings.Cut(text, ";")
		name, v, ok := strings.Cut(first, "=")
		if ok && strings.EqualFold(strings.TrimSpace(name), "v") && strings.EqualFold(strings.TrimSpace(v), "DMARC1") {
			return PolicyDMARC
		}
	}
	return PolicyNone
}
