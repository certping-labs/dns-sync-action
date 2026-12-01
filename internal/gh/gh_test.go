package gh

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// fakeGitHub serves issue comments in pages of two, the labels of PR 7, and commit 'abc' merged by
// PR 7.
type fakeGitHub struct {
	mu       sync.Mutex
	srv      *httptest.Server
	comments []comment
	labels   []string
	calls    []string
}

func newFakeGitHub(t *testing.T) *fakeGitHub {
	f := &fakeGitHub{}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.calls = append(f.calls, r.Method+" "+r.URL.RequestURI())
		if r.Header.Get("Authorization") != "Bearer ghs_test" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/repos/o/r/issues/7/comments":
			start := 0
			if r.URL.Query().Get("page") == "2" {
				start = 2
			}
			end := min(start+2, len(f.comments))
			if end < len(f.comments) {
				w.Header().Set("Link", fmt.Sprintf(`<%s/repos/o/r/issues/7/comments?per_page=100&page=2>; rel="next"`, f.srv.URL))
			}
			_ = json.NewEncoder(w).Encode(f.comments[start:end])
		case r.Method == http.MethodPost && r.URL.Path == "/repos/o/r/issues/7/comments":
			var b struct{ Body string }
			_ = json.NewDecoder(r.Body).Decode(&b)
			f.comments = append(f.comments, comment{ID: int64(100 + len(f.comments)), Body: b.Body})
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{}`))
		case r.Method == http.MethodPatch && strings.HasPrefix(r.URL.Path, "/repos/o/r/issues/comments/"):
			var b struct{ Body string }
			_ = json.NewDecoder(r.Body).Decode(&b)
			for i := range f.comments {
				if fmt.Sprint(f.comments[i].ID) == strings.TrimPrefix(r.URL.Path, "/repos/o/r/issues/comments/") {
					f.comments[i].Body = b.Body
				}
			}
			_, _ = w.Write([]byte(`{}`))
		case r.URL.Path == "/repos/o/r/issues/7/labels":
			var out []Label
			for _, l := range f.labels {
				out = append(out, Label{Name: l})
			}
			_ = json.NewEncoder(w).Encode(out)
		case r.URL.Path == "/repos/o/r/commits/abc/pulls":
			_, _ = fmt.Fprintf(w, `[{"number":7,"merged_at":"2026-11-30T10:00:00Z","labels":[{"name":%q}]},{"number":8,"merged_at":null,"labels":[{"name":"x"}]}]`,
				strings.Join(f.labels, ""))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func TestUpsertCommentPostsThenEdits(t *testing.T) {
	f := newFakeGitHub(t)
	c := NewClient(f.srv.URL, "ghs_test", "o/r", nil)
	ctx := context.Background()
	f.comments = []comment{{ID: 1, Body: "first"}, {ID: 2, Body: "second"}, {ID: 3, Body: "third"}}
	if err := c.UpsertComment(ctx, 7, "plan v1"); err != nil {
		t.Fatal(err)
	}
	if len(f.comments) != 4 || f.comments[3].Body != CommentMarker+"\nplan v1" {
		t.Fatalf("comments = %+v", f.comments)
	}
	if err := c.UpsertComment(ctx, 7, "plan v2"); err != nil {
		t.Fatal(err)
	}
	if len(f.comments) != 4 || f.comments[3].Body != CommentMarker+"\nplan v2" {
		t.Fatalf("comments = %+v", f.comments)
	}
}

func TestUpsertCommentForbidden(t *testing.T) {
	f := newFakeGitHub(t)
	err := NewClient(f.srv.URL, "wrong", "o/r", nil).UpsertComment(context.Background(), 7, "x")
	if he, ok := err.(*HTTPError); !ok || he.Status != http.StatusUnauthorized {
		t.Fatalf("err = %v", err)
	}
}

func writeEvent(t *testing.T, body string) string {
	p := filepath.Join(t.TempDir(), "event.json")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestHasOverrideLabel(t *testing.T) {
	f := newFakeGitHub(t)
	c := NewClient(f.srv.URL, "ghs_test", "o/r", nil)
	ctx := context.Background()
	pr := Env{EventPath: writeEvent(t, `{"pull_request":{"number":7,"labels":[]}}`), Token: "ghs_test"}

	if ok, err := pr.HasOverrideLabel(ctx, c, "dns-delete-override"); ok || err != nil {
		t.Fatalf("no label: %v, %v", ok, err)
	}
	f.labels = []string{"dns-delete-override"}
	if ok, err := pr.HasOverrideLabel(ctx, c, "dns-delete-override"); !ok || err != nil {
		t.Fatalf("pr label: %v, %v", ok, err)
	}
	push := Env{EventPath: writeEvent(t, `{"after":"abc"}`), SHA: "abc", Token: "ghs_test"}
	if ok, err := push.HasOverrideLabel(ctx, c, "dns-delete-override"); !ok || err != nil {
		t.Fatalf("push label: %v, %v", ok, err)
	}
	if ok, _ := push.HasOverrideLabel(ctx, c, "x"); ok {
		t.Fatal("a label on an unmerged pull request counted")
	}
}

func TestSetOutputsAndSummary(t *testing.T) {
	dir := t.TempDir()
	env := Env{OutputPath: filepath.Join(dir, "out"), SummaryPath: filepath.Join(dir, "sum")}
	if err := env.SetOutputs([][2]string{{"changes", "3"}, {"plan-json", "{\"a\":\n1}"}}); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(env.OutputPath)
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 7 || !strings.HasPrefix(lines[0], "changes<<EOF_") || lines[1] != "3" || lines[2] != strings.TrimPrefix(lines[0], "changes<<") {
		t.Fatalf("output file = %q", data)
	}
	if err := env.AppendSummary("### Plan"); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(env.SummaryPath); string(data) != "### Plan\n" {
		t.Fatalf("summary = %q", data)
	}
	if err := (Env{}).SetOutputs([][2]string{{"a", "b"}}); err != nil {
		t.Fatal("outside Actions outputs must be a no-op")
	}
}
