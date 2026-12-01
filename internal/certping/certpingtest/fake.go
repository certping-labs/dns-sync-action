// Package certpingtest is an in-memory fake of the token API's DNS routes, for tests.
package certpingtest

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/certping-labs/dns-sync-action/internal/certping"
)

type Fake struct {
	Server *httptest.Server
	Token  string

	mu      sync.Mutex
	zones   []certping.Zone
	records map[string][]certping.Record
	nextID  int64
	// PageSize is the page the fake answers with, so tests see paging.
	PageSize int
	// Pending makes writes answer 202 PENDING; the record turns ACTIVE after PendingPolls reads.
	Pending      bool
	PendingPolls int
	polls        map[int64]int
	// RateLimitNext answers the next n requests 429.
	RateLimitNext int
	// UseCodes sends the machine code on refusals; off, the fake answers as servers before codes did.
	UseCodes bool
	// Requests logs "METHOD path" of every request.
	Requests []string
}

func New(token string) *Fake {
	f := &Fake{Token: token, records: map[string][]certping.Record{}, nextID: 1000, PageSize: 2, polls: map[int64]int{}, UseCodes: true}
	f.Server = httptest.NewServer(http.HandlerFunc(f.serve))
	return f
}

func (f *Fake) URL() string { return f.Server.URL + "/api/v1/domains/token-api" }
func (f *Fake) Close()      { f.Server.Close() }

func (f *Fake) AddZone(name, status string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.zones = append(f.zones, certping.Zone{ID: int64(len(f.zones) + 1), Name: name, Status: status, DNSProvider: "POWERDNS"})
}

// AddRecord stores r as live and returns its id.
func (f *Fake) AddRecord(zone string, r certping.Record) int64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextID++
	r.ID = f.nextID
	if r.Status == "" {
		r.Status = certping.StatusActive
	}
	f.records[zone] = append(f.records[zone], r)
	return r.ID
}

func (f *Fake) Records(zone string) []certping.Record {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.records[zone])
}

type errBody struct {
	Status  int    `json:"status"`
	Message string `json:"message"`
	Code    string `json:"code,omitempty"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (f *Fake) refuse(w http.ResponseWriter, status int, code, msg string) {
	if !f.UseCodes {
		code = ""
	}
	writeJSON(w, status, errBody{Status: status, Message: msg, Code: code})
}

func (f *Fake) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	path := strings.TrimPrefix(r.URL.Path, "/api/v1/domains/token-api")
	f.Requests = append(f.Requests, r.Method+" "+path)
	if r.Header.Get("Authorization") != "Bearer "+f.Token {
		f.refuse(w, http.StatusUnauthorized, "", "Invalid or revoked API key")
		return
	}
	if f.RateLimitNext > 0 {
		f.RateLimitNext--
		w.Header().Set("Retry-After", "1")
		f.refuse(w, http.StatusTooManyRequests, "", "Rate limit exceeded (300 requests/minute). Retry in 1s.")
		return
	}
	parts := strings.Split(strings.Trim(path, "/"), "/")
	switch {
	case len(parts) == 2 && parts[0] == "dns" && parts[1] == "zones" && r.Method == http.MethodGet:
		page(w, r, f.zones, f.PageSize, func(z certping.Zone) int64 { return z.ID })
	case len(parts) >= 4 && parts[0] == "dns" && parts[1] == "zones" && parts[3] == "records":
		zone := parts[2]
		z := f.zone(zone)
		if z == nil {
			f.refuse(w, http.StatusForbidden, "", "This API key does not cover this zone.")
			return
		}
		var id int64
		if len(parts) == 5 {
			id, _ = strconv.ParseInt(parts[4], 10, 64)
		}
		f.handleRecords(w, r, z, id)
	default:
		f.refuse(w, http.StatusNotFound, "", "not found")
	}
}

func (f *Fake) zone(name string) *certping.Zone {
	for i := range f.zones {
		if f.zones[i].Name == name {
			return &f.zones[i]
		}
	}
	return nil
}

func page[T any](w http.ResponseWriter, r *http.Request, items []T, size int, id func(T) int64) {
	var after int64
	if c := r.URL.Query().Get("cursor"); c != "" {
		raw, _ := base64.RawURLEncoding.DecodeString(c)
		after, _ = strconv.ParseInt(string(raw), 10, 64)
	}
	var out []T
	for _, it := range items {
		if id(it) > after {
			out = append(out, it)
		}
	}
	resp := struct {
		Items      []T     `json:"items"`
		NextCursor *string `json:"nextCursor"`
	}{Items: out}
	if len(out) > size {
		resp.Items = out[:size]
		c := base64.RawURLEncoding.EncodeToString([]byte(strconv.FormatInt(id(out[size-1]), 10)))
		resp.NextCursor = &c
	}
	if resp.Items == nil {
		resp.Items = []T{}
	}
	writeJSON(w, http.StatusOK, resp)
}

func (f *Fake) handleRecords(w http.ResponseWriter, r *http.Request, z *certping.Zone, id int64) {
	recs := f.records[z.Name]
	idx := slices.IndexFunc(recs, func(x certping.Record) bool { return x.ID == id })
	if id != 0 && idx < 0 {
		f.refuse(w, http.StatusNotFound, "", "DNS record not found. List the zone's records for the current ids.")
		return
	}
	switch r.Method {
	case http.MethodGet:
		if id == 0 {
			page(w, r, recs, f.PageSize, func(x certping.Record) int64 { return x.ID })
			return
		}
		rec := &recs[idx]
		if rec.Status == certping.StatusPending {
			f.polls[id]++
			if f.polls[id] >= f.PendingPolls {
				rec.Status = certping.StatusActive
			}
		}
		writeJSON(w, http.StatusOK, rec)
	case http.MethodPost, http.MethodPut:
		var in certping.RecordInput
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			f.refuse(w, http.StatusBadRequest, "", "Malformed or invalid request body")
			return
		}
		rec := certping.Record{Type: in.Type, Host: in.Host, Value: in.Value, Priority: in.Priority, Weight: in.Weight,
			Port: in.Port, CAAFlag: in.CAAFlag, CAATag: in.CAATag, TTL: 3600}
		if in.TTL != nil {
			rec.TTL = *in.TTL
		}
		for _, o := range recs {
			if o.ID == id {
				continue
			}
			if o.Host == rec.Host && (o.Type == "CNAME" || rec.Type == "CNAME") {
				f.refuse(w, http.StatusConflict, certping.CodeCNAMEConflict, "A CNAME record at "+rec.Host+" cannot share its name with other records.")
				return
			}
			if o.Host == rec.Host && o.Type == rec.Type && o.Value == rec.Value {
				f.refuse(w, http.StatusConflict, certping.CodeRecordExists, "A "+rec.Type+" record at "+rec.Host+" with this value already exists.")
				return
			}
		}
		rec.Status = certping.StatusActive
		status := http.StatusCreated
		if r.Method == http.MethodPut {
			status = http.StatusOK
		}
		if f.Pending {
			rec.Status, status = certping.StatusPending, http.StatusAccepted
		}
		if id == 0 {
			f.nextID++
			rec.ID = f.nextID
			f.records[z.Name] = append(recs, rec)
		} else {
			rec.ID = id
			recs[idx] = rec
		}
		writeJSON(w, status, rec)
	case http.MethodDelete:
		f.records[z.Name] = slices.Delete(recs, idx, idx+1)
		if f.Pending {
			writeJSON(w, http.StatusAccepted, map[string]any{"id": id, "status": certping.StatusPending})
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}
