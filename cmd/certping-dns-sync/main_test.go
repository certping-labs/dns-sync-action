package main

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/certping-labs/dns-sync-action/internal/certping"
	"github.com/certping-labs/dns-sync-action/internal/certping/certpingtest"
	"github.com/certping-labs/dns-sync-action/internal/gh"
)

const apiToken = "cpk_live_test"

type harness struct {
	api      *certpingtest.Fake
	github   *httptest.Server
	mu       sync.Mutex
	comments []string
	labels   string
	env      gh.Env
	dir      string
}

func newHarness(t *testing.T) *harness {
	h := &harness{api: certpingtest.New(apiToken), dir: t.TempDir(), labels: "[]"}
	t.Cleanup(h.api.Close)
	h.api.AddZone("example.com", "ACTIVE")
	h.api.AddZone("example.org", "ACTIVE")
	h.github = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.mu.Lock()
		defer h.mu.Unlock()
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/labels"):
			_, _ = w.Write([]byte(h.labels))
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/comments"):
			_, _ = w.Write([]byte(`[]`))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/comments"):
			body, _ := io.ReadAll(r.Body)
			h.comments = append(h.comments, string(body))
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(h.github.Close)
	event := filepath.Join(h.dir, "event.json")
	_ = os.WriteFile(event, []byte(`{"pull_request":{"number":7,"labels":[]}}`), 0o600)
	h.env = gh.Env{
		OutputPath: filepath.Join(h.dir, "output"), SummaryPath: filepath.Join(h.dir, "summary"),
		EventName: "pull_request", EventPath: event, Repository: "o/r", APIURL: h.github.URL, Token: "ghs_test",
	}
	return h
}

func (h *harness) file(t *testing.T, body string) string {
	p := filepath.Join(h.dir, "certping-dns.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func (h *harness) run(args ...string) (int, string) {
	var out bytes.Buffer
	code := run(context.Background(), append(args, "--base-url", h.api.URL()), &out, &out, h.env, apiToken, http.DefaultClient)
	return code, out.String()
}

func (h *harness) read(name string) string {
	data, _ := os.ReadFile(filepath.Join(h.dir, name))
	return string(data)
}

const spec = `zones:
  example.com:
    records:
      - {type: A,   host: www, value: 203.0.113.10, ttl: 300}
      - {type: MX,  host: "@", value: mx1.example.net, priority: 10}
      - {type: TXT, host: _dmarc, value: "v=DMARC1; p=reject"}
`

func TestPlanThenApply(t *testing.T) {
	h := newHarness(t)
	h.api.AddRecord("example.com", certping.Record{Type: "A", Host: "www", Value: "203.0.113.10", TTL: 3600})
	h.api.AddRecord("example.com", certping.Record{Type: "A", Host: "old", Value: "192.0.2.1", TTL: 3600})
	f := h.file(t, spec)

	code, out := h.run("--file", f, "--comment-on-pr")
	if code != 0 {
		t.Fatalf("plan exit %d: %s", code, out)
	}
	if !strings.Contains(out, "2 to create, 1 to update, 0 to delete") {
		t.Fatalf("plan output: %s", out)
	}
	outputs := h.read("output")
	for _, want := range []string{"changes<<", "\n3\n", "creates<<", "plan-json<<", `"creates":2`} {
		if !strings.Contains(outputs, want) {
			t.Errorf("outputs lack %q:\n%s", want, outputs)
		}
	}
	if !strings.Contains(h.read("summary"), "CertPing DNS plan") || len(h.comments) != 1 || !strings.Contains(h.comments[0], "certping-dns-sync --") {
		t.Fatalf("summary or comment missing: %d comments", len(h.comments))
	}
	if len(h.api.Records("example.com")) != 2 {
		t.Fatal("plan wrote records")
	}

	if code, out = h.run("--file", f, "--mode", "apply", "--prune"); code != 0 {
		t.Fatalf("apply exit %d: %s", code, out)
	}
	recs := h.api.Records("example.com")
	if len(recs) != 3 {
		t.Fatalf("records after apply = %+v", recs)
	}
	if code, out = h.run("--file", f, "--fail-on-drift", "--prune"); code != 0 || !strings.Contains(out, "No changes") {
		t.Fatalf("second plan exit %d: %s", code, out)
	}
}

func TestFailOnDrift(t *testing.T) {
	h := newHarness(t)
	if code, out := h.run("--file", h.file(t, spec), "--fail-on-drift"); code != 1 || !strings.Contains(out, "drift: 3 change(s)") {
		t.Fatalf("exit %d: %s", code, out)
	}
}

func TestZoneNotCovered(t *testing.T) {
	h := newHarness(t)
	code, out := h.run("--file", h.file(t, "zones:\n  example.net:\n    records: []\n"))
	if code != 1 || !strings.Contains(out, "This API key does not cover example.net") {
		t.Fatalf("exit %d: %s", code, out)
	}
}

func TestDeleteCapBlocksPlanAndApply(t *testing.T) {
	h := newHarness(t)
	for _, host := range []string{"a", "b", "c"} {
		h.api.AddRecord("example.org", certping.Record{Type: "A", Host: host, Value: "192.0.2.1", TTL: 300})
	}
	f := h.file(t, "zones:\n  example.org:\n    records: []\n")
	if code, out := h.run("--file", f, "--prune", "--max-deletes", "2"); code != 1 || !strings.Contains(out, "over max-deletes (2)") {
		t.Fatalf("plan exit %d: %s", code, out)
	}
	if code, _ := h.run("--file", f, "--prune", "--max-deletes", "2", "--mode", "apply"); code != 1 || len(h.api.Records("example.org")) != 3 {
		t.Fatalf("apply exit %d, records %d", code, len(h.api.Records("example.org")))
	}
	h.labels = `[{"name":"dns-delete-override"}]`
	if code, out := h.run("--file", f, "--prune", "--max-deletes", "2"); code != 0 {
		t.Fatalf("labelled plan exit %d: %s", code, out)
	}
	h.labels = "[]"
	if code, out := h.run("--file", f, "--prune", "--max-deletes", "2", "--mode", "apply", "--allow-deletes-over-max"); code != 0 || len(h.api.Records("example.org")) != 0 {
		t.Fatalf("override exit %d: %s", code, out)
	}
}

func TestAllZonesReportsUnmanaged(t *testing.T) {
	h := newHarness(t)
	h.api.AddRecord("example.org", certping.Record{Type: "A", Host: "a", Value: "192.0.2.1", TTL: 300})
	f := h.file(t, `zones: "*"`+"\n")
	if code, out := h.run("--file", f); code != 0 || !strings.Contains(out, "1 live record(s) not in the file") {
		t.Fatalf("exit %d: %s", code, out)
	}
	if code, out := h.run("--file", f, "--prune"); code != 1 || !strings.Contains(out, "prune needs an explicit zones list") {
		t.Fatalf("exit %d: %s", code, out)
	}
}

func TestDomainsSectionRefused(t *testing.T) {
	h := newHarness(t)
	f := h.file(t, "zones: {}\ndomains:\n  example.com: {nameservers: [a]}\n")
	if code, out := h.run("--file", f); code != 1 || !strings.Contains(out, "Domain management through the API is not enabled yet") {
		t.Fatalf("exit %d: %s", code, out)
	}
}

func TestBadFlags(t *testing.T) {
	h := newHarness(t)
	if code, _ := h.run("--mode", "destroy"); code != 2 {
		t.Fatalf("exit %d", code)
	}
}
