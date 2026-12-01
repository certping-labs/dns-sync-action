package plan

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/certping-labs/dns-sync-action/internal/certping"
	"github.com/certping-labs/dns-sync-action/internal/certping/certpingtest"
)

func applier(f *certpingtest.Fake) *Applier {
	c := certping.New(f.URL(), f.Token, certping.WithSleep(func(context.Context, time.Duration) error { return nil }))
	return &Applier{Client: c, PollInterval: time.Millisecond, WaitTimeout: time.Second}
}

func TestApplyCNAMEReplacementOrder(t *testing.T) {
	f := certpingtest.New("tok")
	defer f.Close()
	f.AddZone("example.com", "ACTIVE")
	cname := f.AddRecord("example.com", certping.Record{Type: "CNAME", Host: "www", Value: "old.example.net", TTL: 3600})
	f.Pending, f.PendingPolls = true, 2
	d := desired(t, "      - {type: A, host: www, value: 203.0.113.10, ttl: 300}\n")
	p := Build([]ZoneInput{{Zone: zone, Desired: d, Live: f.Records("example.com")}}, Options{MaxDeletes: 20})

	out, err := applier(f).Apply(context.Background(), p, map[string]bool{"example.com": true})
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 2 || out[0].Change.Action != Delete || out[0].Change.ID != cname || out[1].Status != certping.StatusActive {
		t.Fatalf("outcomes = %+v", out)
	}
	recs := f.Records("example.com")
	if len(recs) != 1 || recs[0].Type != "A" || recs[0].TTL != 300 {
		t.Fatalf("records = %+v", recs)
	}
}

func TestApplyStopsOnConflictAndReportsIt(t *testing.T) {
	f := certpingtest.New("tok")
	defer f.Close()
	f.AddZone("example.com", "ACTIVE")
	f.AddRecord("example.com", certping.Record{Type: "CNAME", Host: "www", Value: "old.example.net", TTL: 3600})
	p := &Plan{Changes: []Change{
		{Zone: "example.com", Action: Create, Record: Rec{Type: "A", Host: "www", Value: "203.0.113.10", TTL: 300}},
		{Zone: "example.com", Action: Create, Record: Rec{Type: "A", Host: "api", Value: "203.0.113.11", TTL: 300}},
	}}
	out, err := applier(f).Apply(context.Background(), p, map[string]bool{"example.com": true})
	if err == nil || !certping.HasCode(err, certping.CodeCNAMEConflict) || len(out) != 1 || out[0].Status != "ERROR" {
		t.Fatalf("out = %+v, err = %v", out, err)
	}
	if len(f.Records("example.com")) != 1 {
		t.Fatal("apply went on after a failure")
	}
}

func TestApplyExistingRecordIsSkipped(t *testing.T) {
	f := certpingtest.New("tok")
	defer f.Close()
	f.AddZone("example.com", "ACTIVE")
	f.AddRecord("example.com", certping.Record{Type: "A", Host: "www", Value: "203.0.113.10", TTL: 300})
	p := &Plan{Changes: []Change{{Zone: "example.com", Action: Create, Record: Rec{Type: "A", Host: "www", Value: "203.0.113.10", TTL: 300}}}}
	out, err := applier(f).Apply(context.Background(), p, map[string]bool{"example.com": true})
	if err != nil || out[0].Status != "SKIPPED" {
		t.Fatalf("out = %+v, err = %v", out, err)
	}
}

func TestApplyRetries429(t *testing.T) {
	f := certpingtest.New("tok")
	defer f.Close()
	f.AddZone("example.com", "ACTIVE")
	f.RateLimitNext = 3
	p := &Plan{Changes: []Change{{Zone: "example.com", Action: Create, Record: Rec{Type: "A", Host: "www", Value: "203.0.113.10", TTL: 300}}}}
	if _, err := applier(f).Apply(context.Background(), p, map[string]bool{"example.com": true}); err != nil {
		t.Fatal(err)
	}
	if len(f.Records("example.com")) != 1 {
		t.Fatal("record not created after 429s")
	}
}

func TestApplyRefusesBlockedOrUnwritable(t *testing.T) {
	f := certpingtest.New("tok")
	defer f.Close()
	p := &Plan{Blocked: "too many deletes", Changes: []Change{{Zone: "example.com", Action: Delete, ID: 1}}}
	if _, err := applier(f).Apply(context.Background(), p, map[string]bool{"example.com": true}); err == nil || !strings.Contains(err.Error(), "too many deletes") {
		t.Fatalf("err = %v", err)
	}
	p.Blocked = ""
	if _, err := applier(f).Apply(context.Background(), p, map[string]bool{}); err == nil || !strings.Contains(err.Error(), "does not accept record writes") {
		t.Fatalf("err = %v", err)
	}
	if len(f.Requests) != 0 {
		t.Fatalf("requests sent: %v", f.Requests)
	}
}

func TestApplyDeleteGoneIsDone(t *testing.T) {
	f := certpingtest.New("tok")
	defer f.Close()
	f.AddZone("example.com", "ACTIVE")
	p := &Plan{Changes: []Change{{Zone: "example.com", Action: Delete, ID: 99, Record: Rec{Type: "A", Host: "x"}}}}
	out, err := applier(f).Apply(context.Background(), p, map[string]bool{"example.com": true})
	if err != nil || out[0].Note != "already gone" {
		t.Fatalf("out = %+v, err = %v", out, err)
	}
}
