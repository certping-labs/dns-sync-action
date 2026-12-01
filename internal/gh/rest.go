package gh

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"
)

// CommentMarker identifies the action's own pull request comment, so a later run edits it.
const CommentMarker = "<!-- certping-dns-sync -->"

type Client struct {
	apiURL string
	token  string
	repo   string
	http   *http.Client
}

func NewClient(apiURL, token, repo string, h *http.Client) *Client {
	if h == nil {
		h = &http.Client{Timeout: 30 * time.Second}
	}
	return &Client{apiURL: strings.TrimSuffix(apiURL, "/"), token: token, repo: repo, http: h}
}

func (e Env) Client() *Client { return NewClient(e.APIURL, e.Token, e.Repository, nil) }

type HTTPError struct {
	Status int
	Body   string
}

func (e *HTTPError) Error() string { return fmt.Sprintf("GitHub API %d: %s", e.Status, e.Body) }

func (c *Client) do(ctx context.Context, method, path string, body, out any) (http.Header, error) {
	var r io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		r = bytes.NewReader(data)
	}
	u := path
	if !strings.HasPrefix(u, "http") {
		u = c.apiURL + path
	}
	req, err := http.NewRequestWithContext(ctx, method, u, r)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode >= 300 {
		return resp.Header, &HTTPError{Status: resp.StatusCode, Body: strings.TrimSpace(string(data))}
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			return resp.Header, err
		}
	}
	return resp.Header, nil
}

type comment struct {
	ID   int64  `json:"id"`
	Body string `json:"body"`
}

// UpsertComment edits the action's comment on pull request pr, or posts it if there is none.
func (c *Client) UpsertComment(ctx context.Context, pr int, body string) error {
	body = CommentMarker + "\n" + body
	next := fmt.Sprintf("/repos/%s/issues/%d/comments?per_page=100", c.repo, pr)
	for next != "" {
		var page []comment
		h, err := c.do(ctx, http.MethodGet, next, nil, &page)
		if err != nil {
			return err
		}
		for _, cm := range page {
			if strings.HasPrefix(cm.Body, CommentMarker) {
				_, err := c.do(ctx, http.MethodPatch, fmt.Sprintf("/repos/%s/issues/comments/%d", c.repo, cm.ID), map[string]string{"body": body}, nil)
				return err
			}
		}
		next = nextLink(h.Get("Link"))
		if next != "" && !strings.HasPrefix(next, c.apiURL+"/") {
			return fmt.Errorf("unexpected pagination link %q", next)
		}
	}
	_, err := c.do(ctx, http.MethodPost, fmt.Sprintf("/repos/%s/issues/%d/comments", c.repo, pr), map[string]string{"body": body}, nil)
	return err
}

// nextLink reads the rel="next" URL of a Link header.
func nextLink(h string) string {
	for part := range strings.SplitSeq(h, ",") {
		url, rel, ok := strings.Cut(part, ";")
		if ok && strings.Contains(rel, `rel="next"`) {
			return strings.Trim(strings.TrimSpace(url), "<>")
		}
	}
	return ""
}

// PRLabels is the current labels of pull request pr. They are read live, as the event payload
// holds the labels from when the run was triggered.
func (c *Client) PRLabels(ctx context.Context, pr int) ([]string, error) {
	var labels []Label
	if _, err := c.do(ctx, http.MethodGet, fmt.Sprintf("/repos/%s/issues/%d/labels?per_page=100", c.repo, pr), nil, &labels); err != nil {
		return nil, err
	}
	return names(labels), nil
}

// CommitPRLabels is the labels of every merged pull request that brought commit sha in: on a push
// to main, the override label is read from the pull request that was merged.
func (c *Client) CommitPRLabels(ctx context.Context, sha string) ([]string, error) {
	var prs []struct {
		Number   int     `json:"number"`
		MergedAt *string `json:"merged_at"`
		Labels   []Label `json:"labels"`
	}
	if _, err := c.do(ctx, http.MethodGet, fmt.Sprintf("/repos/%s/commits/%s/pulls", c.repo, sha), nil, &prs); err != nil {
		return nil, err
	}
	var out []string
	for _, pr := range prs {
		if pr.MergedAt != nil {
			out = append(out, names(pr.Labels)...)
		}
	}
	return out, nil
}

func names(labels []Label) []string {
	out := make([]string, len(labels))
	for i, l := range labels {
		out[i] = l.Name
	}
	return out
}

// HasOverrideLabel reports whether the run's pull request carries label: the pull request itself
// on a pull_request event, the merged one on a push.
func (e Env) HasOverrideLabel(ctx context.Context, c *Client, label string) (bool, error) {
	if label == "" {
		return false, nil
	}
	ev, err := e.Event()
	if err != nil {
		return false, err
	}
	var labels []string
	switch {
	case ev.PullRequest != nil:
		labels, err = c.PRLabels(ctx, ev.PullRequest.Number)
		if err != nil {
			labels, err = names(ev.PullRequest.Labels), nil
		}
	case e.SHA != "" && e.Token != "":
		labels, err = c.CommitPRLabels(ctx, e.SHA)
	}
	return slices.Contains(labels, label), err
}
