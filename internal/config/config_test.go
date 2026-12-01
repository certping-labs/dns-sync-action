package config

import (
	"errors"
	"os"
	"strings"
	"testing"
)

func TestParseSpecExample(t *testing.T) {
	f, err := Parse([]byte(`
zones:
  Example.COM.:
    records:
      - {type: A,   host: www, value: 203.0.113.10, ttl: 300}
      - {type: MX,  host: "@", value: MX1.Example.NET., priority: 10}
      - {type: TXT, host: _dmarc, value: "v=DMARC1; p=reject"}
      - {type: caa, host: "@", value: letsencrypt.org, caa_flag: 0, caa_tag: Issue}
      - {type: SRV, host: _sip._tcp, value: sip.example.com, priority: 10, weight: 5, port: 5060}
`))
	if err != nil {
		t.Fatal(err)
	}
	if f.AllZones || len(f.Zones) != 1 || f.Zones[0].Name != "example.com" {
		t.Fatalf("zones = %+v", f.Zones)
	}
	r := f.Zones[0].Records
	if r[0].TTL != 300 || r[1].TTL != DefaultTTL {
		t.Errorf("ttl = %d, %d", r[0].TTL, r[1].TTL)
	}
	if r[1].Value != "mx1.example.net" || *r[1].Priority != 10 {
		t.Errorf("mx = %+v", r[1])
	}
	if r[3].Type != "CAA" || *r[3].CAATag != "issue" || *r[3].CAAFlag != 0 {
		t.Errorf("caa = %+v", r[3])
	}
	if r[4].Host != "_sip._tcp" || *r[4].Port != 5060 {
		t.Errorf("srv = %+v", r[4])
	}
	if r[0].Line != 5 {
		t.Errorf("line = %d", r[0].Line)
	}
}

func TestParseScope(t *testing.T) {
	for _, src := range []string{`zones: "*"`, ``, `zones:`, "# nothing\n"} {
		f, err := Parse([]byte(src))
		if err != nil || !f.AllZones {
			t.Errorf("%q: %+v, %v", src, f, err)
		}
	}
	f, err := Parse([]byte("zones:\n  example.com:\n  example.org:\n    records: []\n"))
	if err != nil || f.AllZones || len(f.Zones) != 2 {
		t.Fatalf("%+v, %v", f, err)
	}
}

func TestParseRejectsDomains(t *testing.T) {
	_, err := Parse([]byte("zones:\n  example.com: {records: []}\ndomains:\n  example.com: {auto_renew: true}\n"))
	if !errors.Is(err, ErrDomainsDisabled) || !strings.Contains(err.Error(), "Domain management through the API is not enabled yet") {
		t.Fatalf("err = %v", err)
	}
}

func TestParseErrors(t *testing.T) {
	cases := map[string]string{
		"zones: [a]":                       "zones must be",
		"zone: {}":                         `unknown key "zone"`,
		"zones: {example.com: {recs: []}}": `unknown key "recs"`,
		"zones: {example.com: {records: [{type: A, host: w, value: 192.0.2.1, tll: 3}]}}": `unknown record field "tll"`,
		"zones: {example.com: {}, EXAMPLE.com: {}}":                                       "listed twice",
		"zones: {localhost: {}}":                                                          "is not a domain name",
		"zones: {example.com: {records: {a: 1}}}":                                         "records must be a list",
		":\n  - [": "parse YAML",
	}
	for src, want := range cases {
		_, err := Parse([]byte(src))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: err = %v, want %q", src, err, want)
		}
	}
}

func record(t, host, value string) string {
	return "{type: " + t + ", host: '" + host + "', value: '" + value + "'"
}

func TestRecordRules(t *testing.T) {
	cases := []struct {
		rec  string
		want string
	}{
		{record("SPF", "@", "v=spf1 -all") + "}", "type must be one of"},
		{record("A", "www", "192.0.2.1") + ", ttl: 59}", "ttl must be between 60 and 86400"},
		{record("A", "www", "192.0.2.1") + ", ttl: 86401}", "ttl must be between"},
		{record("CNAME", "@", "example.net") + "}", "CNAME record cannot be at the domain itself"},
		{record("NS", "@", "ns1.example.net") + "}", "managed by CertPing"},
		{record("DS", "@", "1 13 2 abcd") + "}", "must be a subdomain for a DS record"},
		{record("MX", "@", "mx.example.net") + "}", "priority must be between 0 and 65535"},
		{record("MX", "@", "mx.example.net") + ", priority: 70000}", "priority must be between"},
		{record("SRV", "_sip._tcp", "sip.example.com") + ", priority: 1, port: 5060}", "weight must be between"},
		{record("CAA", "@", "letsencrypt.org") + ", caa_tag: issue}", "caa_flag must be between 0 and 255"},
		{record("CAA", "@", "letsencrypt.org") + ", caa_flag: 0, caa_tag: grant}", "caa_tag must be one of"},
		{record("CAA", "@", "le.org; x=\"1\"") + ", caa_flag: 0, caa_tag: issue}", "must not contain quotes"},
		{record("CAA", "@", "nobody") + ", caa_flag: 0, caa_tag: contactemail}", "must be an email address"},
		{record("A", "www", "2001:db8::1") + "}", "must be an IPv4 address"},
		{record("AAAA", "www", "192.0.2.1") + "}", "must be an IPv6 address"},
		{record("CNAME", "www", "not a name") + "}", "must be a valid host name"},
		{record("CNAME", "www", ".") + "}", "must be a valid host name"},
		{record("A", "", "192.0.2.1") + "}", "host must not be blank"},
		{record("A", "www", " ") + "}", "value must not be blank"},
		{record("A", "www.example.org.", "192.0.2.1") + "}", "is outside the domain"},
		{record("A", "www.example.com.example.com", "192.0.2.1") + "}", "must not repeat the domain name"},
		{record("A", "bad_host!", "192.0.2.1") + "}", "is not a valid DNS name"},
		{record("TLSA", "www", "3 1 1 abcd") + "}", "must start with _port._protocol"},
		{record("DS", "*.sub", "1 13 2 abcd") + "}", "cannot be a wildcard"},
		{record("TXT", "www", `say "hi"`) + "}", "cannot publish it yet"},
		{record("TXT", "www", `C:\temp`) + "}", "cannot publish it yet"},
		{record("TXT", "www", `"a" x "b"`) + "}", "text between its quoted strings"},
	}
	for _, tc := range cases {
		_, err := Parse([]byte("zones:\n  example.com:\n    records:\n      - " + tc.rec + "\n"))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", tc.rec, err, tc.want)
		}
	}
}

func TestZoneRules(t *testing.T) {
	cases := []struct {
		name    string
		records []string
		want    string
	}{
		{"cname alone", []string{record("CNAME", "www", "a.example.net") + "}", record("A", "www", "192.0.2.1") + "}"}, "cannot share its name"},
		{"two cnames", []string{record("CNAME", "www", "a.example.net") + "}", record("CNAME", "www", "b.example.net") + "}"}, "cannot share its name"},
		{"two spf", []string{record("TXT", "@", "v=spf1 -all") + "}", record("TXT", "@", "V=SPF1 include:x.example ~all") + "}"}, "SPF records"},
		{"two dmarc", []string{record("TXT", "_dmarc", "v=DMARC1; p=none") + "}", record("TXT", "_dmarc", "v=DMARC1; p=reject") + "}"}, "DMARC records"},
		{"duplicate", []string{record("A", "www", "192.0.2.1") + "}", record("A", "WWW.example.com", "192.0.2.1") + ", ttl: 60}"}, "listed twice"},
		{"quoted duplicate", []string{record("TXT", "x", "hello") + "}", record("TXT", "x", `"hello"`) + "}"}, "listed twice"},
		{"ds without ns", []string{record("DS", "sub", "1 13 2 abcd") + "}"}, "need an NS record"},
	}
	for _, tc := range cases {
		src := "zones:\n  example.com:\n    records:\n      - " + strings.Join(tc.records, "\n      - ") + "\n"
		_, err := Parse([]byte(src))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", tc.name, err, tc.want)
		}
	}
	ok := "zones:\n  example.com:\n    records:\n" +
		"      - " + record("TXT", "@", "v=spf1 -all") + "}\n" +
		"      - " + record("TXT", "@", "google-site-verification=abc") + "}\n" +
		"      - " + record("TXT", "_dmarc", "v=DMARC1; p=none") + "}\n" +
		"      - " + record("TXT", "_dmarc.sub", "v=DMARC1; p=none") + "}\n" +
		"      - " + record("MX", "@", "mx1.example.net") + ", priority: 10}\n" +
		"      - " + record("MX", "@", "mx1.example.net") + ", priority: 20}\n"
	if _, err := Parse([]byte(ok)); err != nil {
		t.Errorf("valid zone refused: %v", err)
	}
}

func TestEveryErrorReported(t *testing.T) {
	_, err := Parse([]byte("zones:\n  example.com:\n    records:\n      - {type: A, host: a, value: x}\n      - {type: A, host: b, value: y}\n"))
	var errs Errors
	if !errors.As(err, &errs) || len(errs) != 2 {
		t.Fatalf("err = %v", err)
	}
	if !strings.HasPrefix(errs[0].Error(), "line 4: example.com: value must be an IPv4 address") {
		t.Errorf("first = %q", errs[0])
	}
}

func TestCanonicalHost(t *testing.T) {
	cases := map[string]string{
		"@":                         "@",
		"www":                       "www",
		"WWW":                       "www",
		"www.example.com":           "www",
		"www.example.com.":          "www",
		"example.com":               "@",
		"example.com.":              "@",
		"*":                         "*",
		"*.dev":                     "*.dev",
		"*.dev.example.com":         "*.dev",
		"_dmarc":                    "_dmarc",
		"bücher":                    "xn--bcher-kva",
		" a.b ":                     "a.b",
		"x.example.com.example.org": "x.example.com.example.org",
	}
	for in, want := range cases {
		got, err := CanonicalHost("example.com", in)
		if err != nil || got != want {
			t.Errorf("CanonicalHost(%q) = %q, %v, want %q", in, got, err, want)
		}
	}
}

func TestCanonicalValues(t *testing.T) {
	cases := []struct{ typ, in, want string }{
		{"AAAA", "2001:DB8:0:0::1", "2001:db8::1"},
		{"A", " 192.0.2.1 ", "192.0.2.1"},
		{"CNAME", "Target.Example.NET.", "target.example.net"},
		{"MX", ".", "."},
		{"TXT", "v=spf1 -all", "v=spf1 -all"},
		{"TLSA", "3  1 1   ABCD", "3 1 1 ABCD"},
	}
	for _, tc := range cases {
		got, err := valueOf(tc.typ, &tc.in)
		if err != nil || got != tc.want {
			t.Errorf("valueOf(%s, %q) = %q, %v, want %q", tc.typ, tc.in, got, err, tc.want)
		}
	}
}

func TestValueKey(t *testing.T) {
	if ValueKey("TXT", "hello world") != ValueKey("TXT", `"hello world"`) {
		t.Error("plain and quoted TXT differ")
	}
	if ValueKey("TXT", "hello") == ValueKey("TXT", `"hel" "lo"`) {
		t.Error("string boundaries are part of the value")
	}
	long := strings.Repeat("k", 300)
	if ValueKey("TXT", long) != ValueKey("TXT", `"`+long[:255]+`" "`+long[255:]+`"`) {
		t.Error("a long value splits at 255 bytes")
	}
	if ValueKey("A", "192.0.2.1") != "192.0.2.1" {
		t.Error("non-text values compare as stored")
	}
}

func TestPolicyOf(t *testing.T) {
	cases := []struct {
		host, value string
		want        MailPolicy
	}{
		{"@", "v=spf1 -all", PolicySPF},
		{"@", "v=spf1", PolicySPF},
		{"@", "v=spf10", PolicyNone},
		{"_dmarc", "v=DMARC1; p=none", PolicyDMARC},
		{"_dmarc.sub", "v = dmarc1 ; p=none", PolicyDMARC},
		{"www", "v=DMARC1; p=none", PolicyNone},
	}
	for _, tc := range cases {
		if got := PolicyOf("TXT", tc.host, tc.value); got != tc.want {
			t.Errorf("PolicyOf(%q, %q) = %v", tc.host, tc.value, got)
		}
	}
}

func TestNumericValueDecodes(t *testing.T) {
	f, err := Parse([]byte("zones:\n  example.com:\n    records:\n      - {type: TXT, host: n, value: 12345}\n"))
	if err != nil || f.Zones[0].Records[0].Value != "12345" {
		t.Fatalf("%+v, %v", f, err)
	}
}

func TestExampleFileParses(t *testing.T) {
	data, err := os.ReadFile("../../examples/certping-dns.yaml")
	if err != nil {
		t.Fatal(err)
	}
	f, err := Parse(data)
	if err != nil || len(f.Zones) != 1 || len(f.Zones[0].Records) != 10 {
		t.Fatalf("%+v, %v", f, err)
	}
}
