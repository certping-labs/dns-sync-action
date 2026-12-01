// Package certping is a small client for the CertPing token API's DNS routes.
package certping

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// DefaultBaseURL is the production token API.
const DefaultBaseURL = "https://dns-api.certping.com/api/v1/domains/token-api"

const (
	defaultMaxRetries = 5
	maxPageSize       = 100
	maxRetryWait      = 2 * time.Minute
)

type Client struct {
	baseURL    string
	token      string
	httpClient *http.Client
	userAgent  string
	maxRetries int
	sleep      func(context.Context, time.Duration) error
}

type Option func(*Client)

func WithHTTPClient(h *http.Client) Option { return func(c *Client) { c.httpClient = h } }
func WithUserAgent(ua string) Option       { return func(c *Client) { c.userAgent = ua } }

// WithMaxRetries sets how many times a 429 or 503 answer is retried.
func WithMaxRetries(n int) Option { return func(c *Client) { c.maxRetries = n } }

// WithSleep replaces the wait between retries and polls, for tests.
func WithSleep(f func(context.Context, time.Duration) error) Option {
	return func(c *Client) { c.sleep = f }
}

func New(baseURL, token string, opts ...Option) *Client {
	if baseURL == "" {
		baseURL = DefaultBaseURL
	}
	c := &Client{
		baseURL:    strings.TrimSuffix(baseURL, "/"),
		token:      token,
		httpClient: &http.Client{Timeout: 60 * time.Second},
		userAgent:  "certping-go",
		maxRetries: defaultMaxRetries,
		sleep:      sleepCtx,
	}
	for _, o := range opts {
		o(c)
	}
	return c
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// do sends one request and decodes a 2xx body into out. It returns the status, so a caller can tell
// 201 from 202.
func (c *Client) do(ctx context.Context, method, path string, query url.Values, body, out any) (int, error) {
	var payload []byte
	if body != nil {
		var err error
		if payload, err = json.Marshal(body); err != nil {
			return 0, err
		}
	}
	u := c.baseURL + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	for attempt := 0; ; attempt++ {
		req, err := http.NewRequestWithContext(ctx, method, u, bytes.NewReader(payload))
		if err != nil {
			return 0, err
		}
		req.Header.Set("Authorization", "Bearer "+c.token)
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", c.userAgent)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := c.httpClient.Do(req)
		if err != nil {
			return 0, fmt.Errorf("%s %s: %w", method, path, err)
		}
		data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
		resp.Body.Close()
		if err != nil {
			return resp.StatusCode, fmt.Errorf("%s %s: read body: %w", method, path, err)
		}
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			if out != nil && len(data) > 0 {
				if err := json.Unmarshal(data, out); err != nil {
					return resp.StatusCode, fmt.Errorf("%s %s: decode: %w", method, path, err)
				}
			}
			return resp.StatusCode, nil
		}
		apiErr := parseError(resp, data)
		// Both are answered before the request is acted on, so even a POST is safe to send again.
		retryable := resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable
		if !retryable || attempt >= c.maxRetries {
			return resp.StatusCode, apiErr
		}
		wait := apiErr.RetryAfter
		if wait <= 0 {
			wait = time.Duration(1<<attempt) * time.Second
		}
		if err := c.sleep(ctx, min(wait, maxRetryWait)); err != nil {
			return resp.StatusCode, err
		}
	}
}

func parseError(resp *http.Response, data []byte) *APIError {
	e := &APIError{Status: resp.StatusCode, RetryAfter: retryAfter(resp.Header.Get("Retry-After"))}
	var body struct {
		Message     string       `json:"message"`
		Code        string       `json:"code"`
		FieldErrors []FieldError `json:"fieldErrors"`
		RequestID   string       `json:"requestId"`
	}
	if json.Unmarshal(data, &body) == nil {
		e.Message, e.Code, e.FieldErrors, e.RequestID = body.Message, body.Code, body.FieldErrors, body.RequestID
	}
	if e.Message == "" {
		e.Message = strings.TrimSpace(string(data))
		if len(e.Message) > 200 || e.Message == "" {
			e.Message = http.StatusText(resp.StatusCode)
		}
	}
	return e
}

func retryAfter(v string) time.Duration {
	if v == "" {
		return 0
	}
	if s, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && s >= 0 {
		return time.Duration(s) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		return max(0, time.Until(t))
	}
	return 0
}

// ListZones returns every zone the key covers, all pages.
func (c *Client) ListZones(ctx context.Context) ([]Zone, error) {
	var all []Zone
	cursor := ""
	for {
		q := url.Values{"size": {strconv.Itoa(maxPageSize)}}
		if cursor != "" {
			q.Set("cursor", cursor)
		}
		var page struct {
			Items      []Zone  `json:"items"`
			NextCursor *string `json:"nextCursor"`
		}
		if _, err := c.do(ctx, http.MethodGet, "/dns/zones", q, nil, &page); err != nil {
			return nil, err
		}
		all = append(all, page.Items...)
		if page.NextCursor == nil || *page.NextCursor == "" {
			return all, nil
		}
		cursor = *page.NextCursor
	}
}

// RecordFilter narrows a record list. Name is a host such as www or www.example.com.
type RecordFilter struct {
	Type string
	Name string
}

// ListRecords returns every record of zone that matches f, all pages.
func (c *Client) ListRecords(ctx context.Context, zone string, f RecordFilter) ([]Record, error) {
	var all []Record
	cursor := ""
	for {
		q := url.Values{"size": {strconv.Itoa(maxPageSize)}}
		if f.Type != "" {
			q.Set("type", f.Type)
		}
		if f.Name != "" {
			q.Set("name", f.Name)
		}
		if cursor != "" {
			q.Set("cursor", cursor)
		}
		var page struct {
			Items      []Record `json:"items"`
			NextCursor *string  `json:"nextCursor"`
		}
		if _, err := c.do(ctx, http.MethodGet, recordsPath(zone), q, nil, &page); err != nil {
			return nil, err
		}
		all = append(all, page.Items...)
		if page.NextCursor == nil || *page.NextCursor == "" {
			return all, nil
		}
		cursor = *page.NextCursor
	}
}

func (c *Client) GetRecord(ctx context.Context, zone string, id int64) (Record, error) {
	var r Record
	_, err := c.do(ctx, http.MethodGet, recordPath(zone, id), nil, nil, &r)
	return r, err
}

// CreateRecord adds a record. A record answered 202 has Status PENDING; see WaitRecord.
func (c *Client) CreateRecord(ctx context.Context, zone string, in RecordInput) (Record, error) {
	var r Record
	_, err := c.do(ctx, http.MethodPost, recordsPath(zone), nil, in, &r)
	return r, err
}

// UpdateRecord replaces every field of record id. The id stays the same.
func (c *Client) UpdateRecord(ctx context.Context, zone string, id int64, in RecordInput) (Record, error) {
	var r Record
	_, err := c.do(ctx, http.MethodPut, recordPath(zone, id), nil, in, &r)
	return r, err
}

// DeleteRecord deletes record id. pending is true when the deletion is accepted (202) but not yet
// published; the record is gone from the API either way.
func (c *Client) DeleteRecord(ctx context.Context, zone string, id int64) (pending bool, err error) {
	status, err := c.do(ctx, http.MethodDelete, recordPath(zone, id), nil, nil, nil)
	return status == http.StatusAccepted, err
}

// WaitRecord polls record id until it is ACTIVE or FAILED, or timeout passes. A FAILED record is
// returned with ErrRecordFailed.
func (c *Client) WaitRecord(ctx context.Context, zone string, id int64, interval, timeout time.Duration) (Record, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	for {
		r, err := c.GetRecord(ctx, zone, id)
		if err != nil {
			if errors.Is(err, context.DeadlineExceeded) {
				return r, fmt.Errorf("record %d still PENDING after %s", id, timeout)
			}
			return r, err
		}
		switch r.Status {
		case StatusActive:
			return r, nil
		case StatusFailed:
			return r, fmt.Errorf("%w: %s", ErrRecordFailed, r.reason())
		}
		if err := c.sleep(ctx, interval); err != nil {
			return r, fmt.Errorf("record %d still PENDING after %s", id, timeout)
		}
	}
}

func recordsPath(zone string) string {
	return "/dns/zones/" + url.PathEscape(zone) + "/records"
}

func recordPath(zone string, id int64) string {
	return recordsPath(zone) + "/" + strconv.FormatInt(id, 10)
}
