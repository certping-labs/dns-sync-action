package plan

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/certping-labs/dns-sync-action/internal/certping"
)

// Outcome is what happened to one change.
type Outcome struct {
	Change Change `json:"change"`
	Status string `json:"status"`
	Note   string `json:"note,omitempty"`
}

type Applier struct {
	Client *certping.Client
	// PollInterval and WaitTimeout bound the wait on a 202 PENDING write.
	PollInterval time.Duration
	WaitTimeout  time.Duration
	Log          io.Writer
}

// Apply makes p's changes one at a time, in order, and stops at the first failure. Outcomes holds
// every change attempted, the failed one last.
func (a *Applier) Apply(ctx context.Context, p *Plan, writable map[string]bool) ([]Outcome, error) {
	if p.Blocked != "" {
		return nil, errors.New("refusing to apply: " + p.Blocked)
	}
	for _, c := range p.Changes {
		if !writable[c.Zone] {
			return nil, fmt.Errorf("refusing to apply: %s does not accept record writes in its current status", c.Zone)
		}
	}
	var out []Outcome
	for _, c := range p.Changes {
		o, err := a.one(ctx, c)
		out = append(out, o)
		a.logf("%-6s %s %s %s: %s %s\n", c.Action, c.Zone, c.Record.Type, c.Record.Host, o.Status, o.Note)
		if err != nil {
			return out, fmt.Errorf("%s %s %s at %s: %w", c.Action, c.Zone, c.Record.Type, c.Record.Host, err)
		}
	}
	return out, nil
}

func (a *Applier) one(ctx context.Context, c Change) (Outcome, error) {
	o := Outcome{Change: c}
	var rec certping.Record
	var err error
	switch c.Action {
	case Delete:
		var pending bool
		pending, err = a.Client.DeleteRecord(ctx, c.Zone, c.ID)
		switch {
		case certping.IsNotFound(err):
			o.Status, o.Note = "DONE", "already gone"
			return o, nil
		case err != nil:
			o.Status = "ERROR"
			return o, err
		case pending:
			o.Status, o.Note = certping.StatusPending, "accepted; the DNS server is updated shortly"
			return o, nil
		}
		o.Status = "DONE"
		return o, nil
	case Update:
		rec, err = a.Client.UpdateRecord(ctx, c.Zone, c.ID, c.Record.Input())
	case Create:
		rec, err = a.Client.CreateRecord(ctx, c.Zone, c.Record.Input())
	}
	switch {
	case err == nil:
	case c.Action == Create && certping.HasCode(err, certping.CodeRecordExists):
		o.Status, o.Note = "SKIPPED", "already exists"
		return o, nil
	case certping.HasCode(err, certping.CodeMXOwnedByForwarding), certping.HasCode(err, certping.CodeMXOwnedByMailboxes):
		o.Status, o.Note = "SKIPPED", "the root MX is owned by email forwarding or mailboxes"
		return o, nil
	default:
		o.Status = "ERROR"
		return o, err
	}
	if rec.Status == certping.StatusPending {
		rec, err = a.Client.WaitRecord(ctx, c.Zone, rec.ID, a.PollInterval, a.WaitTimeout)
	}
	o.Status = rec.Status
	if err != nil {
		if o.Status == "" || o.Status == certping.StatusActive {
			o.Status = "ERROR"
		}
		return o, err
	}
	return o, nil
}

func (a *Applier) logf(format string, args ...any) {
	if a.Log != nil {
		fmt.Fprintf(a.Log, format, args...)
	}
}
