package config

import (
	"errors"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/idna"
)

// The API's rules, from certping-domains internal/dnsrecord. Keep them in step.
const (
	DefaultTTL     = 3600
	MinTTL         = 60
	MaxTTL         = 86400
	MaxRecords     = 1000
	maxValueLength = 4096
	maxCAAValue    = 255
	maxHostLength  = 253
	maxNameOctets  = 253
	maxLabelOctets = 63
	ApexHost       = "@"
)

var Types = []string{
	"A", "AAAA", "CNAME", "MX", "TXT", "SRV", "NS", "CAA", "HTTPS", "SVCB",
	"TLSA", "SSHFP", "DS", "PTR", "NAPTR", "URI", "CERT", "LOC", "SMIMEA", "OPENPGPKEY",
}

var caaTags = []string{"issue", "issuewild", "iodef", "issuemail", "issuevmc", "contactemail", "contactphone"}

var lookupProfile = idna.New(
	idna.MapForLookup(),
	idna.BidiRule(),
	idna.Transitional(false),
	idna.StrictDomainName(false),
	idna.CheckHyphens(false),
)

var (
	errOutsideZone = errors.New("is outside the domain")
	errHostName    = errors.New("is not a valid DNS name")
	errHostLength  = errors.New("is too long for the domain")
	errRepeatsZone = errors.New("must not repeat the domain name")
)

// ParseName is s in canonical form: A-labels, lower case, no trailing dot. "" is the root.
func ParseName(s string) (string, error) {
	if s == "" || len(s) > 4*(maxNameOctets+1) {
		return "", errHostName
	}
	ascii, err := lookupProfile.ToASCII(s)
	if err != nil {
		return "", errHostName
	}
	if ascii == "." {
		return "", nil
	}
	name := strings.TrimSuffix(ascii, ".")
	if len(name) > maxNameOctets {
		return "", errHostName
	}
	for label := range strings.SplitSeq(name, ".") {
		if !validLabel(label) {
			return "", errHostName
		}
	}
	return name, nil
}

func validLabel(l string) bool {
	if l == "" || len(l) > maxLabelOctets || l[0] == '-' || l[len(l)-1] == '-' {
		return false
	}
	for i := range len(l) {
		c := l[i]
		if !('a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func within(name, zone string) bool {
	return name == zone || strings.HasSuffix(name, "."+zone)
}

// CanonicalHost is raw relative to zone, as the API stores it: "@" for the apex, "*" kept as a
// leading wildcard label, "www" and "www.example.com" alike.
func CanonicalHost(zone, raw string) (string, error) {
	h := strings.TrimSpace(raw)
	if h == ApexHost {
		return ApexHost, nil
	}
	wildcard := h == "*" || strings.HasPrefix(h, "*.")
	if wildcard {
		h = strings.TrimPrefix(strings.TrimPrefix(h, "*"), ".")
	}
	owner := zone
	if h != "" {
		name, err := ParseName(h)
		if err != nil {
			return "", errHostName
		}
		if !strings.HasSuffix(h, ".") && !within(name, zone) {
			if name, err = ParseName(h + "." + zone); err != nil {
				return "", errHostLength
			}
		}
		if !within(name, zone) {
			return "", errOutsideZone
		}
		owner = name
	}
	rel := strings.TrimSuffix(strings.TrimSuffix(owner, zone), ".")
	if rel == zone || strings.HasSuffix(rel, "."+zone) {
		return "", errRepeatsZone
	}
	switch {
	case wildcard && rel == "":
		return "*", nil
	case wildcard:
		return "*." + rel, nil
	case rel == "":
		return ApexHost, nil
	}
	return rel, nil
}

func invalid(field, format string, args ...any) error {
	return fmt.Errorf("%s %s", field, fmt.Sprintf(format, args...))
}

// Normalize checks raw as the API's Normalize does and returns the record it would store.
func Normalize(zone string, raw *rawRecord) (Record, error) {
	t := strings.ToUpper(strings.TrimSpace(raw.Type))
	if !slices.Contains(Types, t) {
		return Record{}, invalid("type", "must be one of %s", strings.Join(Types, ", "))
	}
	rec := Record{Type: t, TTL: DefaultTTL}
	var err error
	if rec.Host, err = hostOf(zone, t, raw.Host); err != nil {
		return Record{}, err
	}
	if rec.Value, err = valueOf(t, raw.Value); err != nil {
		return Record{}, err
	}
	if raw.TTL != nil {
		if *raw.TTL < MinTTL || *raw.TTL > MaxTTL {
			return Record{}, invalid("ttl", "must be between %d and %d", MinTTL, MaxTTL)
		}
		rec.TTL = int(*raw.TTL)
	}
	switch t {
	case "MX":
		rec.Priority, err = uint16Field("priority", raw.Priority)
	case "SRV":
		if rec.Priority, err = uint16Field("priority", raw.Priority); err != nil {
			return Record{}, err
		}
		if rec.Weight, err = uint16Field("weight", raw.Weight); err != nil {
			return Record{}, err
		}
		rec.Port, err = uint16Field("port", raw.Port)
	case "CAA":
		if raw.CAAFlag == nil || *raw.CAAFlag < 0 || *raw.CAAFlag > math.MaxUint8 {
			return Record{}, invalid("caa_flag", "must be between 0 and %d", math.MaxUint8)
		}
		rec.CAAFlag = ptr(int(*raw.CAAFlag))
		rec.CAATag, err = caaTagOf(raw.CAATag, rec.Value)
	}
	return rec, err
}

func ptr[T any](v T) *T { return &v }

func uint16Field(field string, v *int64) (*int, error) {
	if v == nil || *v < 0 || *v > math.MaxUint16 {
		return nil, invalid(field, "must be between 0 and %d", math.MaxUint16)
	}
	return ptr(int(*v)), nil
}

func hostOf(zone, t string, raw *string) (string, error) {
	if raw == nil || strings.TrimSpace(*raw) == "" {
		return "", invalid("host", "must not be blank")
	}
	if utf8.RuneCountInString(*raw) > maxHostLength {
		return "", invalid("host", "must be at most %d characters", maxHostLength)
	}
	host, err := CanonicalHost(zone, *raw)
	if err != nil {
		return "", invalid("host", "%v", err)
	}
	if host == ApexHost {
		switch t {
		case "CNAME":
			return "", invalid("host", "a CNAME record cannot be at the domain itself")
		case "NS":
			return "", invalid("host", "the domain's own NS records are managed by CertPing")
		case "DS":
			return "", invalid("host", "must be a subdomain for a DS record: the domain's own DS record is published by its DNSSEC setting")
		}
	}
	return host, ownerRule(t, host)
}

func ownerRule(t, host string) error {
	labels := strings.Split(host, ".")
	switch t {
	case "TLSA":
		if len(labels) < 2 || !isPortLabel(labels[0]) || !slices.Contains([]string{"_tcp", "_udp", "_sctp"}, labels[1]) {
			return invalid("host", "of a TLSA record must start with _port._protocol, such as _443._tcp or _25._tcp.mail")
		}
	case "SMIMEA":
		return hashedOwner(labels, "_smimecert", t)
	case "OPENPGPKEY":
		return hashedOwner(labels, "_openpgpkey", t)
	case "DS":
		if labels[0] == "*" {
			return invalid("host", "of a DS record cannot be a wildcard")
		}
	}
	return nil
}

func isPortLabel(label string) bool {
	digits, ok := strings.CutPrefix(label, "_")
	n, err := strconv.Atoi(digits)
	return ok && err == nil && n >= 1 && n <= 65535 && strconv.Itoa(n) == digits
}

func hashedOwner(labels []string, tag, t string) error {
	if len(labels) < 2 || len(labels[0]) != 56 || strings.Trim(labels[0], "0123456789abcdef") != "" || labels[1] != tag {
		return invalid("host", "of an %s record must be the SHA-256 of the address's local part, its first 28 bytes in hex, then %s", t, tag)
	}
	return nil
}

func valueOf(t string, raw *string) (string, error) {
	if raw == nil || strings.TrimSpace(*raw) == "" {
		return "", invalid("value", "must not be blank")
	}
	if utf8.RuneCountInString(*raw) > maxValueLength {
		return "", invalid("value", "must be at most %d characters", maxValueLength)
	}
	v := strings.TrimSpace(*raw)
	switch t {
	case "A", "AAAA":
		addr, err := netip.ParseAddr(v)
		if t == "A" && (err != nil || !addr.Is4()) {
			return "", invalid("value", "must be an IPv4 address")
		}
		if t == "AAAA" && (err != nil || !addr.Is6() || addr.Is4In6() || addr.Zone() != "") {
			return "", invalid("value", "must be an IPv6 address")
		}
		return addr.String(), nil
	case "CNAME", "NS", "MX", "SRV":
		name, err := ParseName(v)
		if err != nil {
			return "", invalid("value", "must be a valid host name")
		}
		if name == "" {
			if t != "MX" && t != "SRV" {
				return "", invalid("value", "must be a valid host name")
			}
			return ".", nil
		}
		return name, nil
	case "CAA":
		if utf8.RuneCountInString(v) > maxCAAValue {
			return "", invalid("value", "of a CAA record must be at most %d characters", maxCAAValue)
		}
		if strings.Contains(v, `"`) {
			return "", invalid("value", "of a CAA record must not contain quotes; it is quoted automatically")
		}
		if _, err := textStrings(t, v); err != nil {
			return "", invalid("value", "%v", err)
		}
	case "TXT":
		if _, err := textStrings(t, v); err != nil {
			return "", invalid("value", "%v", err)
		}
	default:
		// The API canonicalises these through its rdata package, which this tool does not copy:
		// it collapses spaces, and the API has the last word.
		return strings.Join(strings.Fields(v), " "), nil
	}
	return v, nil
}

func caaTagOf(raw *string, value string) (*string, error) {
	tag := ""
	if raw != nil {
		tag = strings.ToLower(strings.TrimSpace(*raw))
	}
	if !slices.Contains(caaTags, tag) {
		return nil, invalid("caa_tag", "must be one of: %s", strings.Join(caaTags, ", "))
	}
	switch {
	case tag == "contactemail" && !isEmailAddress(value):
		return nil, invalid("value", "of a contactemail CAA record must be an email address, such as hostmaster@example.com")
	case tag == "contactphone" && !isGlobalNumber(value):
		return nil, invalid("value", "of a contactphone CAA record must be a phone number in international form, such as +1-555-555-0100")
	}
	return &tag, nil
}

func isEmailAddress(v string) bool {
	local, host, ok := strings.Cut(v, "@")
	if !ok || local == "" || len(local) > 64 || strings.HasPrefix(local, ".") || strings.HasSuffix(local, ".") ||
		strings.Contains(local, "..") || strings.HasSuffix(host, ".") {
		return false
	}
	for _, r := range local {
		if !(r >= 0x80 || r == '.' || 'a' <= r && r <= 'z' || 'A' <= r && r <= 'Z' || '0' <= r && r <= '9' ||
			strings.ContainsRune("!#$%&'*+-/=?^_`{|}~", r)) {
			return false
		}
	}
	name, err := ParseName(host)
	return err == nil && strings.Count(name, ".") >= 1
}

func isGlobalNumber(v string) bool {
	rest, ok := strings.CutPrefix(v, "+")
	if !ok {
		return false
	}
	digits := 0
	for _, c := range rest {
		switch {
		case '0' <= c && c <= '9':
			digits++
		case c == '-', c == '.', c == '(', c == ')':
		default:
			return false
		}
	}
	return digits >= 1 && digits <= 15
}
