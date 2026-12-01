// Package plan works out the changes that bring a zone's live records in line with the file, and
// applies them.
package plan

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/certping-labs/dns-sync-action/internal/certping"
	"github.com/certping-labs/dns-sync-action/internal/config"
)

type Action string

const (
	Create Action = "create"
	Update Action = "update"
	Delete Action = "delete"
)

// Rec is a record in the plan's own terms, for output.
type Rec struct {
	Type     string  `json:"type"`
	Host     string  `json:"host"`
	Value    string  `json:"value"`
	TTL      int     `json:"ttl"`
	Priority *int    `json:"priority,omitempty"`
	Weight   *int    `json:"weight,omitempty"`
	Port     *int    `json:"port,omitempty"`
	CAAFlag  *int    `json:"caaFlag,omitempty"`
	CAATag   *string `json:"caaTag,omitempty"`
}

func (r Rec) Input() certping.RecordInput {
	return certping.RecordInput{
		Type: r.Type, Host: r.Host, Value: r.Value, TTL: &r.TTL,
		Priority: r.Priority, Weight: r.Weight, Port: r.Port, CAAFlag: r.CAAFlag, CAATag: r.CAATag,
	}
}

func fromConfig(r *config.Record) Rec {
	return Rec{Type: r.Type, Host: r.Host, Value: r.Value, TTL: r.TTL, Priority: r.Priority, Weight: r.Weight,
		Port: r.Port, CAAFlag: r.CAAFlag, CAATag: r.CAATag}
}

func fromLive(r *certping.Record) Rec {
	return Rec{Type: r.Type, Host: r.Host, Value: r.Value, TTL: r.TTL, Priority: r.Priority, Weight: r.Weight,
		Port: r.Port, CAAFlag: r.CAAFlag, CAATag: r.CAATag}
}

// Change is one write. ID is the live record's for an update or delete; Before is the live record
// an update replaces.
type Change struct {
	Zone     string `json:"zone"`
	Action   Action `json:"action"`
	ID       int64  `json:"id,omitempty"`
	Record   Rec    `json:"record"`
	Before   *Rec   `json:"before,omitempty"`
	Reason   string `json:"reason,omitempty"`
	conflict bool
}

// Note is a record left alone, with why.
type Note struct {
	Zone   string `json:"zone"`
	ID     int64  `json:"id,omitempty"`
	Record Rec    `json:"record"`
	Reason string `json:"reason"`
}

type Plan struct {
	Zones   []string `json:"zones"`
	Changes []Change `json:"changes"`
	// Skipped are file records that will not be written.
	Skipped []Note `json:"skipped"`
	// Unmanaged are live records not in the file, kept because prune is off.
	Unmanaged []Note   `json:"unmanaged"`
	Warnings  []string `json:"warnings"`
	Creates   int      `json:"creates"`
	Updates   int      `json:"updates"`
	Deletes   int      `json:"deletes"`
	// Blocked says why apply must not run.
	Blocked string `json:"blocked,omitempty"`
}

func (p *Plan) Total() int { return p.Creates + p.Updates + p.Deletes }

type Options struct {
	Prune      bool
	MaxDeletes int
	// Override lets deletes above MaxDeletes through.
	Override bool
}

// ZoneInput is one zone's file records and live records.
type ZoneInput struct {
	Zone    certping.Zone
	Desired []config.Record
	Live    []certping.Record
}

// Build diffs every zone and orders the changes for apply.
func Build(zones []ZoneInput, opt Options) *Plan {
	p := &Plan{Changes: []Change{}, Skipped: []Note{}, Unmanaged: []Note{}, Warnings: []string{}}
	for i := range zones {
		z := &zones[i]
		p.Zones = append(p.Zones, z.Zone.Name)
		before := len(p.Changes)
		diffZone(p, z, opt.Prune)
		if len(p.Changes) > before && z.Zone.Status != "" && !z.Zone.Writable() {
			p.Warnings = append(p.Warnings, fmt.Sprintf("%s is %s, and the API accepts record writes only while a domain is PENDING, ACTIVE or DELEGATED",
				z.Zone.Name, z.Zone.Status))
		}
	}
	for _, c := range p.Changes {
		switch c.Action {
		case Create:
			p.Creates++
		case Update:
			p.Updates++
		case Delete:
			p.Deletes++
		}
	}
	if p.Deletes > opt.MaxDeletes && !opt.Override {
		p.Blocked = fmt.Sprintf("the plan deletes %d records, over max-deletes (%d); raise max-deletes or add the override label to the pull request",
			p.Deletes, opt.MaxDeletes)
	}
	return p
}

// rank orders apply: deletes that clear the way for a CNAME (or for records beside one) first,
// then updates, creates, and the pruned records last, so a name is never left empty longer than
// it has to be.
func rank(c *Change) int {
	switch {
	case c.Action == Delete && c.conflict:
		return 0
	case c.Action == Update:
		return 1
	case c.Action == Create:
		return 2
	}
	return 3
}

type liveRec struct {
	rec       *certping.Record
	key       string
	protected string
	claimed   bool
}

func diffZone(p *Plan, z *ZoneInput, prune bool) {
	name := z.Zone.Name
	mxOwner := rootMXOwner(z.Live)
	live := make([]*liveRec, len(z.Live))
	byKey := map[string][]*liveRec{}
	for i := range z.Live {
		r := &z.Live[i]
		l := &liveRec{rec: r, key: config.MatchKey(r.Type, r.Host, r.Value, r.CAATag)}
		switch {
		case r.SystemManaged:
			l.protected = "managed by CertPing"
		case mxOwner != "" && r.Type == "MX" && r.Host == config.ApexHost:
			l.protected = "the root MX is managed by " + mxOwner
		}
		live[i] = l
		byKey[l.key] = append(byKey[l.key], l)
	}

	var changes []Change
	var creates []*config.Record
	for i := range z.Desired {
		d := &z.Desired[i]
		if mxOwner != "" && d.Type == "MX" && d.Host == config.ApexHost {
			p.Skipped = append(p.Skipped, Note{Zone: name, Record: fromConfig(d), Reason: "the root MX is managed by " + mxOwner})
			continue
		}
		m := match(byKey[d.MatchKey()], d)
		if m == nil {
			creates = append(creates, d)
			continue
		}
		m.claimed = true
		if sameFields(m.rec, d) {
			continue
		}
		if m.protected != "" {
			p.Skipped = append(p.Skipped, Note{Zone: name, ID: m.rec.ID, Record: fromConfig(d), Reason: m.protected + "; left as it is"})
			continue
		}
		before := fromLive(m.rec)
		changes = append(changes, Change{Zone: name, Action: Update, ID: m.rec.ID, Record: fromConfig(d), Before: &before,
			Reason: diffReason(m.rec, d)})
	}

	leftover := func(pred func(*liveRec) bool) []*liveRec {
		var out []*liveRec
		for _, l := range live {
			if !l.claimed && pred(l) {
				out = append(out, l)
			}
		}
		return out
	}

	for _, d := range creates {
		// A name holds one CNAME, one SPF and one DMARC record, so a changed one replaces the
		// record it would otherwise conflict with.
		if l := first(leftover(func(l *liveRec) bool { return replaces(l, d) && l.protected == "" })); l != nil {
			l.claimed = true
			before := fromLive(l.rec)
			changes = append(changes, Change{Zone: name, Action: Update, ID: l.rec.ID, Record: fromConfig(d), Before: &before,
				Reason: "replaces the " + kindOf(d) + " record"})
			continue
		}
		blocked := ""
		for _, l := range leftover(func(l *liveRec) bool { return l.rec.Host == d.Host && (d.Type == "CNAME" || l.rec.Type == "CNAME") }) {
			if l.protected != "" {
				blocked = fmt.Sprintf("would share its name with a %s record that is %s", l.rec.Type, l.protected)
				break
			}
		}
		if blocked != "" {
			p.Skipped = append(p.Skipped, Note{Zone: name, Record: fromConfig(d), Reason: blocked})
			continue
		}
		for _, l := range leftover(func(l *liveRec) bool { return l.rec.Host == d.Host && (d.Type == "CNAME" || l.rec.Type == "CNAME") }) {
			l.claimed = true
			changes = append(changes, Change{Zone: name, Action: Delete, ID: l.rec.ID, Record: fromLive(l.rec), conflict: true,
				Reason: fmt.Sprintf("a CNAME cannot share its name: removed for the new %s record", d.Type)})
		}
		changes = append(changes, Change{Zone: name, Action: Create, Record: fromConfig(d)})
	}

	for _, l := range leftover(func(*liveRec) bool { return true }) {
		switch {
		case l.protected != "":
		case prune:
			changes = append(changes, Change{Zone: name, Action: Delete, ID: l.rec.ID, Record: fromLive(l.rec), Reason: "not in the file"})
		default:
			p.Unmanaged = append(p.Unmanaged, Note{Zone: name, ID: l.rec.ID, Record: fromLive(l.rec), Reason: "not in the file; kept because prune is off"})
		}
	}

	count := len(z.Live)
	for _, c := range changes {
		switch c.Action {
		case Create:
			count++
		case Delete:
			count--
		}
	}
	if count > config.MaxRecords {
		p.Warnings = append(p.Warnings, fmt.Sprintf("%s would hold %d records, over the limit of %d per domain", name, count, config.MaxRecords))
	}
	slices.SortStableFunc(changes, func(a, b Change) int {
		return cmp.Or(cmp.Compare(rank(&a), rank(&b)), cmp.Compare(a.Record.Host, b.Record.Host), cmp.Compare(a.Record.Type, b.Record.Type))
	})
	p.Changes = append(p.Changes, changes...)
}

// rootMXOwner names what owns the apex MX, or "". Email forwarding's MX is system-managed; a
// mailbox domain's points at OpenSRS Hosted Email (mx.<domain>.cust.<cluster>hostedemail.com).
func rootMXOwner(live []certping.Record) string {
	owner := ""
	for i := range live {
		r := &live[i]
		if r.Type != "MX" || r.Host != config.ApexHost {
			continue
		}
		if r.SystemManaged {
			return "email forwarding"
		}
		if strings.HasSuffix(strings.ToLower(strings.TrimSuffix(r.Value, ".")), "hostedemail.com") {
			owner = "mailboxes"
		}
	}
	return owner
}

func match(cands []*liveRec, d *config.Record) *liveRec {
	var fallback *liveRec
	for _, l := range cands {
		if l.claimed {
			continue
		}
		if sameFields(l.rec, d) {
			return l
		}
		if fallback == nil {
			fallback = l
		}
	}
	return fallback
}

func eqInt(a, b *int) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func sameFields(l *certping.Record, d *config.Record) bool {
	return l.TTL == d.TTL && eqInt(l.Priority, d.Priority) && eqInt(l.Weight, d.Weight) && eqInt(l.Port, d.Port) && eqInt(l.CAAFlag, d.CAAFlag)
}

func diffReason(l *certping.Record, d *config.Record) string {
	var parts []string
	add := func(field string, a, b *int) {
		if !eqInt(a, b) {
			parts = append(parts, fmt.Sprintf("%s %s to %s", field, show(a), show(b)))
		}
	}
	if l.TTL != d.TTL {
		parts = append(parts, fmt.Sprintf("ttl %d to %d", l.TTL, d.TTL))
	}
	add("priority", l.Priority, d.Priority)
	add("weight", l.Weight, d.Weight)
	add("port", l.Port, d.Port)
	add("caa_flag", l.CAAFlag, d.CAAFlag)
	return strings.Join(parts, ", ")
}

func show(v *int) string {
	if v == nil {
		return "none"
	}
	return fmt.Sprint(*v)
}

func replaces(l *liveRec, d *config.Record) bool {
	if l.rec.Host != d.Host || l.rec.Type != d.Type {
		return false
	}
	if d.Type == "CNAME" {
		return true
	}
	pol := d.Policy()
	return pol != config.PolicyNone && config.PolicyOf(l.rec.Type, l.rec.Host, l.rec.Value) == pol
}

func kindOf(d *config.Record) string {
	if d.Type == "CNAME" {
		return "CNAME"
	}
	return d.Policy().String()
}

func first(ls []*liveRec) *liveRec {
	if len(ls) == 0 {
		return nil
	}
	return ls[0]
}
