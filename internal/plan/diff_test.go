package plan

import (
	"strconv"
	"strings"
	"testing"

	"github.com/certping-labs/dns-sync-action/internal/certping"
	"github.com/certping-labs/dns-sync-action/internal/config"
)

func ptr[T any](v T) *T { return &v }

func desired(t *testing.T, records string) []config.Record {
	t.Helper()
	f, err := config.Parse([]byte("zones:\n  example.com:\n    records:\n" + records))
	if err != nil {
		t.Fatal(err)
	}
	return f.Zones[0].Records
}

var zone = certping.Zone{Name: "example.com", Status: "ACTIVE"}

func live(id int64, typ, host, value string, ttl int) certping.Record {
	return certping.Record{ID: id, Type: typ, Host: host, Value: value, TTL: ttl, Status: "ACTIVE"}
}

func build(t *testing.T, d []config.Record, l []certping.Record, opt Options) *Plan {
	t.Helper()
	if opt.MaxDeletes == 0 {
		opt.MaxDeletes = 20
	}
	return Build([]ZoneInput{{Zone: zone, Desired: d, Live: l}}, opt)
}

func summary(p *Plan) string {
	var parts []string
	for _, c := range p.Changes {
		s := string(c.Action) + " " + c.Record.Type + " " + c.Record.Host + " " + c.Record.Value
		if c.ID != 0 {
			s += " #" + strconv.FormatInt(c.ID, 10)
		}
		parts = append(parts, s)
	}
	return strings.Join(parts, "; ")
}

func TestCreateUpdateNoop(t *testing.T) {
	d := desired(t, `
      - {type: A, host: www, value: 203.0.113.10, ttl: 300}
      - {type: MX, host: "@", value: mx1.example.net, priority: 10}
      - {type: TXT, host: _dmarc, value: "v=DMARC1; p=reject"}
      - {type: TXT, host: q, value: "hello"}
`)
	l := []certping.Record{
		live(1, "A", "www", "203.0.113.10", 3600),
		live(2, "MX", "@", "mx1.example.net", 3600),
		live(3, "TXT", "q", `"hello"`, 3600),
	}
	l[1].Priority = ptr(20)
	p := build(t, d, l, Options{})
	if got, want := summary(p), "update MX @ mx1.example.net #2; update A www 203.0.113.10 #1; create TXT _dmarc v=DMARC1; p=reject"; got != want {
		t.Fatalf("plan = %s\nwant   %s", got, want)
	}
	if p.Changes[0].Reason != "priority 20 to 10" || p.Changes[1].Reason != "ttl 3600 to 300" {
		t.Errorf("reasons = %q, %q", p.Changes[0].Reason, p.Changes[1].Reason)
	}
	if p.Creates != 1 || p.Updates != 2 || p.Deletes != 0 || p.Total() != 3 {
		t.Errorf("counts = %d %d %d", p.Creates, p.Updates, p.Deletes)
	}
}

func TestPruneAndUnmanaged(t *testing.T) {
	d := desired(t, "      - {type: A, host: www, value: 203.0.113.10, ttl: 300}\n")
	l := []certping.Record{live(1, "A", "www", "203.0.113.10", 300), live(2, "A", "old", "192.0.2.9", 300)}
	p := build(t, d, l, Options{})
	if len(p.Changes) != 0 || len(p.Unmanaged) != 1 || p.Unmanaged[0].ID != 2 {
		t.Fatalf("no prune: %s, unmanaged %+v", summary(p), p.Unmanaged)
	}
	p = build(t, d, l, Options{Prune: true})
	if summary(p) != "delete A old 192.0.2.9 #2" || len(p.Unmanaged) != 0 {
		t.Fatalf("prune: %s", summary(p))
	}
}

func TestDeleteCap(t *testing.T) {
	var l []certping.Record
	for i := range 5 {
		l = append(l, live(int64(i+1), "A", "h"+string(rune('a'+i)), "192.0.2.1", 300))
	}
	p := build(t, nil, l, Options{Prune: true, MaxDeletes: 4})
	if p.Deletes != 5 || !strings.Contains(p.Blocked, "deletes 5 records, over max-deletes (4)") {
		t.Fatalf("blocked = %q", p.Blocked)
	}
	p = build(t, nil, l, Options{Prune: true, MaxDeletes: 4, Override: true})
	if p.Blocked != "" {
		t.Fatalf("override still blocked: %q", p.Blocked)
	}
	p = build(t, nil, l, Options{Prune: true, MaxDeletes: 5})
	if p.Blocked != "" {
		t.Fatalf("at the cap: %q", p.Blocked)
	}
}

func TestSystemManagedNeverTouched(t *testing.T) {
	ns := live(1, "NS", "@", "ns1.certping.com", 3600)
	ns.SystemManaged = true
	p := build(t, nil, []certping.Record{ns}, Options{Prune: true})
	if len(p.Changes) != 0 || len(p.Unmanaged) != 0 {
		t.Fatalf("system record touched: %s", summary(p))
	}
}

func TestRootMXOwnedByForwarding(t *testing.T) {
	fwd := live(1, "MX", "@", "mx.forward.certping.com", 3600)
	fwd.Priority, fwd.SystemManaged = ptr(10), true
	d := desired(t, "      - {type: MX, host: \"@\", value: mx1.example.net, priority: 10}\n      - {type: MX, host: mail, value: mx1.example.net, priority: 10}\n")
	p := build(t, d, []certping.Record{fwd}, Options{Prune: true})
	if summary(p) != "create MX mail mx1.example.net" {
		t.Fatalf("plan = %s", summary(p))
	}
	if len(p.Skipped) != 1 || !strings.Contains(p.Skipped[0].Reason, "email forwarding") {
		t.Fatalf("skipped = %+v", p.Skipped)
	}
}

func TestRootMXOwnedByMailboxes(t *testing.T) {
	mb := live(1, "MX", "@", "mx.example.com.cust.b.hostedemail.com", 3600)
	mb.Priority = ptr(10)
	p := build(t, nil, []certping.Record{mb}, Options{Prune: true})
	if len(p.Changes) != 0 {
		t.Fatalf("mailbox MX pruned: %s", summary(p))
	}
	d := desired(t, "      - {type: MX, host: \"@\", value: mx.example.com.cust.b.hostedemail.com, priority: 10, ttl: 300}\n")
	p = build(t, d, []certping.Record{mb}, Options{})
	if len(p.Changes) != 0 || len(p.Skipped) != 1 || !strings.Contains(p.Skipped[0].Reason, "mailboxes") {
		t.Fatalf("plan = %s, skipped %+v", summary(p), p.Skipped)
	}
}

func TestCNAMEConflictDeletedFirst(t *testing.T) {
	d := desired(t, `
      - {type: A, host: www, value: 203.0.113.10}
      - {type: A, host: api, value: 203.0.113.11}
      - {type: CNAME, host: shop, value: shops.example.net}
`)
	l := []certping.Record{
		live(1, "A", "api", "192.0.2.1", 3600),
		live(2, "CNAME", "www", "old.example.net", 3600),
		live(3, "A", "shop", "192.0.2.2", 3600),
		live(4, "TXT", "shop", "verify", 3600),
	}
	p := build(t, d, l, Options{})
	got := summary(p)
	want := "delete A shop 192.0.2.2 #3; delete TXT shop verify #4; delete CNAME www old.example.net #2; " +
		"create A api 203.0.113.11; create CNAME shop shops.example.net; create A www 203.0.113.10"
	if got != want {
		t.Fatalf("plan = %s\nwant   %s", got, want)
	}
	if p.Deletes != 3 || len(p.Unmanaged) != 1 || p.Unmanaged[0].ID != 1 {
		t.Errorf("deletes = %d, unmanaged = %+v", p.Deletes, p.Unmanaged)
	}
}

func TestCNAMEConflictWithProtectedRecordSkips(t *testing.T) {
	sys := live(1, "TXT", "x", "certping-owned", 3600)
	sys.SystemManaged = true
	d := desired(t, "      - {type: CNAME, host: x, value: t.example.net}\n")
	p := build(t, d, []certping.Record{sys}, Options{})
	if len(p.Changes) != 0 || len(p.Skipped) != 1 {
		t.Fatalf("plan = %s, skipped %+v", summary(p), p.Skipped)
	}
}

func TestSingleInstanceRecordsUpdateInPlace(t *testing.T) {
	d := desired(t, `
      - {type: CNAME, host: www, value: new.example.net}
      - {type: TXT, host: "@", value: "v=spf1 include:mail.example.net -all"}
      - {type: TXT, host: _dmarc, value: "v=DMARC1; p=reject"}
`)
	l := []certping.Record{
		live(1, "CNAME", "www", "old.example.net", 3600),
		live(2, "TXT", "@", "v=spf1 -all", 3600),
		live(3, "TXT", "_dmarc", "v=DMARC1; p=none", 3600),
		live(4, "TXT", "@", "google-site-verification=x", 3600),
	}
	p := build(t, d, l, Options{Prune: true})
	got := summary(p)
	want := "update TXT @ v=spf1 include:mail.example.net -all #2; update TXT _dmarc v=DMARC1; p=reject #3; " +
		"update CNAME www new.example.net #1; delete TXT @ google-site-verification=x #4"
	if got != want {
		t.Fatalf("plan = %s\nwant   %s", got, want)
	}
	if p.Changes[0].Before == nil || p.Changes[0].Before.Value != "v=spf1 -all" {
		t.Errorf("before = %+v", p.Changes[0].Before)
	}
}

func TestCAATagIsIdentity(t *testing.T) {
	d := desired(t, "      - {type: CAA, host: \"@\", value: letsencrypt.org, caa_flag: 0, caa_tag: issuewild}\n")
	caa := live(1, "CAA", "@", "letsencrypt.org", 3600)
	caa.CAAFlag, caa.CAATag = ptr(0), ptr("issue")
	p := build(t, d, []certping.Record{caa}, Options{Prune: true})
	if got := summary(p); got != "create CAA @ letsencrypt.org; delete CAA @ letsencrypt.org #1" {
		t.Fatalf("plan = %s", got)
	}
}

func TestDuplicateLiveValuesPairExactFirst(t *testing.T) {
	d := desired(t, "      - {type: MX, host: \"@\", value: mx.example.net, priority: 20}\n")
	a, b := live(1, "MX", "@", "mx.example.net", 3600), live(2, "MX", "@", "mx.example.net", 3600)
	a.Priority, b.Priority = ptr(10), ptr(20)
	p := build(t, d, []certping.Record{a, b}, Options{Prune: true})
	if got := summary(p); got != "delete MX @ mx.example.net #1" {
		t.Fatalf("plan = %s", got)
	}
}

func TestNotWritableWarns(t *testing.T) {
	d := desired(t, "      - {type: A, host: www, value: 203.0.113.10}\n")
	p := Build([]ZoneInput{{Zone: certping.Zone{Name: "example.com", Status: "EXPIRED"}, Desired: d}}, Options{MaxDeletes: 20})
	if len(p.Warnings) != 1 || !strings.Contains(p.Warnings[0], "EXPIRED") {
		t.Fatalf("warnings = %v", p.Warnings)
	}
}

func TestMarkdown(t *testing.T) {
	d := desired(t, "      - {type: TXT, host: x, value: \"a|b\"}\n")
	p := build(t, d, nil, Options{})
	md := p.Markdown("Plan")
	if !strings.Contains(md, "1 to create, 0 to update, 0 to delete") || !strings.Contains(md, "`a\\|b`") {
		t.Fatalf("markdown = %s", md)
	}
	if md := build(t, nil, nil, Options{}).Markdown("Plan"); !strings.Contains(md, "No changes: 1 zone is in sync") {
		t.Fatalf("markdown = %s", md)
	}
}
