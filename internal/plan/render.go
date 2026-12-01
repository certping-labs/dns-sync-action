package plan

import (
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"unicode/utf8"
)

const maxShownValue = 64

// Text writes the plan as a table for the job log.
func (p *Plan) Text(w io.Writer) {
	if len(p.Changes) == 0 {
		fmt.Fprintf(w, "No changes. %d zone(s) in sync.\n", len(p.Zones))
	} else {
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "ACTION\tZONE\tTYPE\tHOST\tVALUE\tTTL\tNOTE")
		for _, c := range p.Changes {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%d\t%s\n", c.Action, c.Zone, c.Record.Type, c.Record.Host,
				shorten(valueText(c.Record)), c.Record.TTL, c.Reason)
		}
		tw.Flush()
		fmt.Fprintf(w, "\n%d to create, %d to update, %d to delete.\n", p.Creates, p.Updates, p.Deletes)
	}
	for _, s := range p.Skipped {
		fmt.Fprintf(w, "Skipped %s %s %s: %s\n", s.Zone, s.Record.Type, s.Record.Host, s.Reason)
	}
	if n := len(p.Unmanaged); n > 0 {
		fmt.Fprintf(w, "%d live record(s) not in the file, kept because prune is off.\n", n)
	}
	for _, m := range p.Warnings {
		fmt.Fprintln(w, "Warning: "+m)
	}
	if p.Blocked != "" {
		fmt.Fprintln(w, "Blocked: "+p.Blocked)
	}
}

// Markdown is the plan for the job summary and the pull request comment.
func (p *Plan) Markdown(title string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "### %s\n\n", title)
	if len(p.Changes) == 0 {
		fmt.Fprintf(&b, "No changes: %s in sync.\n", plural(len(p.Zones), "zone is", "zones are"))
	} else {
		fmt.Fprintf(&b, "**%d to create, %d to update, %d to delete** across %s.\n\n", p.Creates, p.Updates, p.Deletes,
			plural(len(p.Zones), "zone", "zones"))
		b.WriteString("| Action | Zone | Type | Host | Value | TTL | Note |\n|---|---|---|---|---|---|---|\n")
		for _, c := range p.Changes {
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %d | %s |\n", c.Action, cell(c.Zone), c.Record.Type,
				cell(c.Record.Host), code(valueText(c.Record)), c.Record.TTL, cell(c.Reason))
		}
	}
	if p.Blocked != "" {
		fmt.Fprintf(&b, "\n> [!CAUTION]\n> Apply is blocked: %s.\n", p.Blocked)
	}
	for _, m := range p.Warnings {
		fmt.Fprintf(&b, "\n> [!WARNING]\n> %s\n", m)
	}
	if len(p.Skipped) > 0 {
		b.WriteString("\n<details><summary>Records in the file left alone (" + fmt.Sprint(len(p.Skipped)) + ")</summary>\n\n")
		b.WriteString("| Zone | Type | Host | Value | Why |\n|---|---|---|---|---|\n")
		for _, s := range p.Skipped {
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n", cell(s.Zone), s.Record.Type, cell(s.Record.Host), code(valueText(s.Record)), cell(s.Reason))
		}
		b.WriteString("\n</details>\n")
	}
	if len(p.Unmanaged) > 0 {
		b.WriteString("\n<details><summary>Live records not in the file, kept because prune is off (" + fmt.Sprint(len(p.Unmanaged)) + ")</summary>\n\n")
		b.WriteString("| Zone | Type | Host | Value | TTL |\n|---|---|---|---|---|\n")
		for _, u := range p.Unmanaged {
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %d |\n", cell(u.Zone), u.Record.Type, cell(u.Record.Host), code(valueText(u.Record)), u.Record.TTL)
		}
		b.WriteString("\n</details>\n")
	}
	return b.String()
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

func valueText(r Rec) string {
	switch r.Type {
	case "MX":
		return fmt.Sprintf("%s %s", show(r.Priority), r.Value)
	case "SRV":
		return fmt.Sprintf("%s %s %s %s", show(r.Priority), show(r.Weight), show(r.Port), r.Value)
	case "CAA":
		tag := ""
		if r.CAATag != nil {
			tag = *r.CAATag
		}
		return fmt.Sprintf("%s %s %s", show(r.CAAFlag), tag, r.Value)
	}
	return r.Value
}

func shorten(s string) string {
	if utf8.RuneCountInString(s) <= maxShownValue {
		return s
	}
	return string([]rune(s)[:maxShownValue-1]) + "…"
}

func cell(s string) string {
	return strings.NewReplacer("|", `\|`, "\n", " ", "\r", "").Replace(s)
}

func code(s string) string {
	s = strings.ReplaceAll(shorten(s), "`", "'")
	return "`" + cell(s) + "`"
}
