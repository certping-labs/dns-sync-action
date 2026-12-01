package certping

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

const (
	StatusActive  = "ACTIVE"
	StatusPending = "PENDING"
	StatusFailed  = "FAILED"
)

// Zone is a domain the key covers.
type Zone struct {
	ID          int64      `json:"id"`
	Name        string     `json:"name"`
	Status      string     `json:"status"`
	DNSProvider string     `json:"dnsProvider"`
	ExpiresAt   *time.Time `json:"expiresAt"`
}

// Writable reports whether the API accepts record writes for the zone's status.
func (z Zone) Writable() bool {
	switch z.Status {
	case "PENDING", "ACTIVE", "DELEGATED":
		return true
	}
	return false
}

// Record is a DNS record as the API shows it. Host is relative, "@" for the apex.
type Record struct {
	ID            int64   `json:"id"`
	Type          string  `json:"recordType"`
	Host          string  `json:"host"`
	Value         string  `json:"value"`
	TTL           int     `json:"ttl"`
	ServedTTL     *int    `json:"servedTtl"`
	Priority      *int    `json:"priority"`
	Weight        *int    `json:"weight"`
	Port          *int    `json:"port"`
	CAAFlag       *int    `json:"caaFlag"`
	CAATag        *string `json:"caaTag"`
	Status        string  `json:"status"`
	StatusReason  *string `json:"statusReason"`
	SystemManaged bool    `json:"systemManaged"`
}

func (r Record) reason() string {
	if r.StatusReason != nil {
		return *r.StatusReason
	}
	return "no reason given"
}

// RecordInput is the body of a create or a full-replace update.
type RecordInput struct {
	Type     string  `json:"recordType"`
	Host     string  `json:"host"`
	Value    string  `json:"value"`
	TTL      *int    `json:"ttl,omitempty"`
	Priority *int    `json:"priority,omitempty"`
	Weight   *int    `json:"weight,omitempty"`
	Port     *int    `json:"port,omitempty"`
	CAAFlag  *int    `json:"caaFlag,omitempty"`
	CAATag   *string `json:"caaTag,omitempty"`
}

var ErrRecordFailed = errors.New("record FAILED to publish")

// Machine codes on DNS write refusals. Older servers send none; see APIError.Is.
const (
	CodeRecordExists        = "RECORD_EXISTS"
	CodeCNAMEConflict       = "CNAME_CONFLICT"
	CodeMXOwnedByForwarding = "MX_OWNED_BY_FORWARDING"
	CodeMXOwnedByMailboxes  = "MX_OWNED_BY_MAILBOXES"
	CodeZoneNotWritable     = "ZONE_NOT_WRITABLE"
	CodeRecordLimit         = "RECORD_LIMIT"
	CodeSystemManaged       = "SYSTEM_MANAGED"
)

type FieldError struct {
	Field   string `json:"field"`
	Message string `json:"message"`
}

// APIError is a non-2xx answer.
type APIError struct {
	Status      int
	Code        string
	Message     string
	FieldErrors []FieldError
	RequestID   string
	RetryAfter  time.Duration
}

func (e *APIError) Error() string {
	s := fmt.Sprintf("%d %s: %s", e.Status, http.StatusText(e.Status), e.Message)
	if e.Code != "" {
		s += " (" + e.Code + ")"
	}
	if e.RequestID != "" {
		s += " [request " + e.RequestID + "]"
	}
	return s
}

// HasCode reports whether err is an APIError meaning code. It reads the machine code when the server
// sends one, and otherwise the status and the wording servers without codes use.
func HasCode(err error, code string) bool {
	var e *APIError
	if !errors.As(err, &e) {
		return false
	}
	if e.Code != "" {
		return e.Code == code
	}
	return legacyCode(e) == code
}

func legacyCode(e *APIError) string {
	m := e.Message
	switch e.Status {
	case http.StatusConflict:
		switch {
		case strings.Contains(m, "Email forwarding manages"):
			return CodeMXOwnedByForwarding
		case strings.Contains(m, "Mailboxes receive"):
			return CodeMXOwnedByMailboxes
		case strings.Contains(m, "cannot share its name"):
			return CodeCNAMEConflict
		case strings.Contains(m, "already exists"):
			return CodeRecordExists
		case strings.Contains(m, "not in a serviceable state"), strings.Contains(m, "has left CertPing"):
			return CodeZoneNotWritable
		}
	case http.StatusUnprocessableEntity:
		switch {
		case strings.Contains(m, "maximum of"):
			return CodeRecordLimit
		case strings.Contains(m, "uses external DNS"):
			return CodeZoneNotWritable
		}
	}
	return ""
}

// IsNotFound reports a 404: another organisation's zone, or a record that is gone.
func IsNotFound(err error) bool { return statusOf(err) == http.StatusNotFound }

// IsForbidden reports a 403: a permission the key lacks, a zone outside its scope, or an address
// outside its allowlist.
func IsForbidden(err error) bool { return statusOf(err) == http.StatusForbidden }

func statusOf(err error) int {
	var e *APIError
	if errors.As(err, &e) {
		return e.Status
	}
	return 0
}
