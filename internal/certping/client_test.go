package certping_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/certping-labs/dns-sync-action/internal/certping"
	"github.com/certping-labs/dns-sync-action/internal/certping/certpingtest"
)

const token = "cpk_live_test"

var noSleep = certping.WithSleep(func(context.Context, time.Duration) error { return nil })

func TestListZonesAndRecordsPage(t *testing.T) {
	f := certpingtest.New(token)
	defer f.Close()
	for _, z := range []string{"a.com", "b.com", "c.com", "d.com", "e.com"} {
		f.AddZone(z, "ACTIVE")
	}
	for i := range 5 {
		f.AddRecord("a.com", certping.Record{Type: "A", Host: "h" + string(rune('0'+i)), Value: "192.0.2.1", TTL: 300})
	}
	c := certping.New(f.URL(), token)
	zones, err := c.ListZones(context.Background())
	if err != nil || len(zones) != 5 || zones[4].Name != "e.com" {
		t.Fatalf("zones = %v, %v", zones, err)
	}
	recs, err := c.ListRecords(context.Background(), "a.com", certping.RecordFilter{})
	if err != nil || len(recs) != 5 {
		t.Fatalf("records = %d, %v", len(recs), err)
	}
	if recs[0].Status != certping.StatusActive {
		t.Errorf("status = %q", recs[0].Status)
	}
}

func TestCreatePendingThenWaitActive(t *testing.T) {
	f := certpingtest.New(token)
	defer f.Close()
	f.AddZone("example.com", "ACTIVE")
	f.Pending, f.PendingPolls = true, 2
	c := certping.New(f.URL(), token, noSleep)
	ttl := 300
	rec, err := c.CreateRecord(context.Background(), "example.com", certping.RecordInput{Type: "A", Host: "www", Value: "192.0.2.1", TTL: &ttl})
	if err != nil || rec.Status != certping.StatusPending {
		t.Fatalf("create = %+v, %v", rec, err)
	}
	rec, err = c.WaitRecord(context.Background(), "example.com", rec.ID, time.Millisecond, time.Second)
	if err != nil || rec.Status != certping.StatusActive {
		t.Fatalf("wait = %+v, %v", rec, err)
	}
}

func TestWaitRecordFailed(t *testing.T) {
	reason := "The DNS server refused this record set."
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":7,"recordType":"A","host":"www","value":"192.0.2.1","ttl":300,"status":"FAILED","statusReason":"` + reason + `"}`))
	}))
	defer srv.Close()
	c := certping.New(srv.URL, token, noSleep)
	_, err := c.WaitRecord(context.Background(), "example.com", 7, time.Millisecond, time.Second)
	if !errors.Is(err, certping.ErrRecordFailed) {
		t.Fatalf("err = %v", err)
	}
}

func TestConflictCodes(t *testing.T) {
	for _, useCodes := range []bool{true, false} {
		f := certpingtest.New(token)
		f.UseCodes = useCodes
		f.AddZone("example.com", "ACTIVE")
		f.AddRecord("example.com", certping.Record{Type: "CNAME", Host: "www", Value: "target.example.net", TTL: 300})
		f.AddRecord("example.com", certping.Record{Type: "A", Host: "api", Value: "192.0.2.1", TTL: 300})
		c := certping.New(f.URL(), token)
		_, err := c.CreateRecord(context.Background(), "example.com", certping.RecordInput{Type: "A", Host: "www", Value: "192.0.2.1"})
		if !certping.HasCode(err, certping.CodeCNAMEConflict) {
			t.Errorf("codes=%v: CNAME conflict not recognised: %v", useCodes, err)
		}
		_, err = c.CreateRecord(context.Background(), "example.com", certping.RecordInput{Type: "A", Host: "api", Value: "192.0.2.1"})
		if !certping.HasCode(err, certping.CodeRecordExists) || certping.HasCode(err, certping.CodeCNAMEConflict) {
			t.Errorf("codes=%v: duplicate not recognised: %v", useCodes, err)
		}
		f.Close()
	}
}

func TestLegacyMessages(t *testing.T) {
	cases := []struct {
		status int
		msg    string
		code   string
	}{
		{409, "Email forwarding manages this domain's MX records. Turn off email forwarding to change them.", certping.CodeMXOwnedByForwarding},
		{409, "Mailboxes receive this domain's mail through its MX records. Turn off email to change them.", certping.CodeMXOwnedByMailboxes},
		{409, "Domain example.com is not in a serviceable state (status EXPIRED)", certping.CodeZoneNotWritable},
		{422, "This domain already has the maximum of 1000 DNS records.", certping.CodeRecordLimit},
	}
	for _, tc := range cases {
		err := &certping.APIError{Status: tc.status, Message: tc.msg}
		if !certping.HasCode(err, tc.code) {
			t.Errorf("%q not read as %s", tc.msg, tc.code)
		}
	}
	if certping.HasCode(&certping.APIError{Status: 409, Code: "OTHER", Message: "already exists"}, certping.CodeRecordExists) {
		t.Error("a code must win over the message")
	}
}

func TestRetries429WithRetryAfter(t *testing.T) {
	f := certpingtest.New(token)
	defer f.Close()
	f.AddZone("example.com", "ACTIVE")
	f.RateLimitNext = 2
	var waits []time.Duration
	c := certping.New(f.URL(), token, certping.WithSleep(func(_ context.Context, d time.Duration) error {
		waits = append(waits, d)
		return nil
	}))
	if _, err := c.ListZones(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(waits) != 2 || waits[0] != time.Second {
		t.Fatalf("waits = %v", waits)
	}
}

func TestRetriesGiveUp(t *testing.T) {
	f := certpingtest.New(token)
	defer f.Close()
	f.RateLimitNext = 10
	c := certping.New(f.URL(), token, noSleep, certping.WithMaxRetries(2))
	_, err := c.ListZones(context.Background())
	var apiErr *certping.APIError
	if !errors.As(err, &apiErr) || apiErr.Status != 429 || apiErr.RetryAfter != time.Second {
		t.Fatalf("err = %v", err)
	}
	if len(f.Requests) != 3 {
		t.Fatalf("requests = %d, want 3", len(f.Requests))
	}
}

func TestDeletePendingAndNotFound(t *testing.T) {
	f := certpingtest.New(token)
	defer f.Close()
	f.AddZone("example.com", "ACTIVE")
	id := f.AddRecord("example.com", certping.Record{Type: "A", Host: "www", Value: "192.0.2.1"})
	f.Pending = true
	c := certping.New(f.URL(), token)
	pending, err := c.DeleteRecord(context.Background(), "example.com", id)
	if err != nil || !pending {
		t.Fatalf("delete = %v, %v", pending, err)
	}
	_, err = c.DeleteRecord(context.Background(), "example.com", id)
	if !certping.IsNotFound(err) {
		t.Fatalf("second delete = %v", err)
	}
}

func TestForbiddenZoneAndBadToken(t *testing.T) {
	f := certpingtest.New(token)
	defer f.Close()
	_, err := certping.New(f.URL(), token).ListRecords(context.Background(), "other.com", certping.RecordFilter{})
	if !certping.IsForbidden(err) {
		t.Errorf("err = %v", err)
	}
	_, err = certping.New(f.URL(), "wrong").ListZones(context.Background())
	var apiErr *certping.APIError
	if !errors.As(err, &apiErr) || apiErr.Status != 401 {
		t.Errorf("err = %v", err)
	}
}
