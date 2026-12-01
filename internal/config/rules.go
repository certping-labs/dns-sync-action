package config

import (
	"fmt"
	"strings"
)

// MatchKey is what pairs a file record with a live one: type, host and value, and the tag of a CAA
// record, whose value alone does not say what it grants. TTL, priority, weight, port and flag
// differences are updates.
func MatchKey(t, host, value string, caaTag *string) string {
	k := t + "\x01" + host + "\x01" + ValueKey(t, value)
	if t == "CAA" && caaTag != nil {
		k += "\x01" + strings.ToLower(*caaTag)
	}
	return k
}

func (r *Record) MatchKey() string { return MatchKey(r.Type, r.Host, r.Value, r.CAATag) }

func (r *Record) Policy() MailPolicy { return PolicyOf(r.Type, r.Host, r.Value) }

func sameInt(a, b *int) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

// sameData is the API's duplicate rule: the same record in DNS, TTL aside.
func sameData(a, b *Record) bool {
	return a.MatchKey() == b.MatchKey() && sameInt(a.Priority, b.Priority) && sameInt(a.Weight, b.Weight) &&
		sameInt(a.Port, b.Port) && sameInt(a.CAAFlag, b.CAAFlag)
}

func display(zone, host string) string {
	if host == ApexHost {
		return zone
	}
	return host + "." + zone
}

// checkZone holds the zone's records to the rules the API applies across records, judged on the
// file as a whole.
func checkZone(z *Zone) Errors {
	var errs Errors
	if len(z.Records) > MaxRecords {
		errs = append(errs, fmt.Errorf("%s: %d records, over the limit of %d per domain", z.Name, len(z.Records), MaxRecords))
	}
	byHost := map[string][]*Record{}
	var hosts []string
	for i := range z.Records {
		r := &z.Records[i]
		if _, ok := byHost[r.Host]; !ok {
			hosts = append(hosts, r.Host)
		}
		byHost[r.Host] = append(byHost[r.Host], r)
	}
	for _, h := range hosts {
		at := byHost[h]
		name := display(z.Name, h)
		types := map[string]int{}
		policies := map[MailPolicy]int{}
		aliases := map[string]bool{}
		for i, r := range at {
			types[r.Type]++
			policies[r.Policy()]++
			if (r.Type == "HTTPS" || r.Type == "SVCB") && strings.HasPrefix(r.Value, "0 ") {
				aliases[r.Type] = true
			}
			for _, o := range at[:i] {
				if sameData(r, o) {
					errs = append(errs, fmt.Errorf("line %d: %s: a %s record at %s with this value is listed twice (first at line %d)",
						r.Line, z.Name, r.Type, name, o.Line))
				}
			}
		}
		if types["CNAME"] > 0 && len(at) > 1 {
			errs = append(errs, fmt.Errorf("%s: a CNAME record at %s cannot share its name with other records", z.Name, name))
		}
		if policies[PolicySPF] > 1 {
			errs = append(errs, fmt.Errorf("%s: %s has %d SPF records (v=spf1); a name can have only one, so merge them", z.Name, name, policies[PolicySPF]))
		}
		if policies[PolicyDMARC] > 1 {
			errs = append(errs, fmt.Errorf("%s: %s has %d DMARC records (v=DMARC1); a name can have only one", z.Name, name, policies[PolicyDMARC]))
		}
		if types["DS"] > 0 && types["NS"] == 0 {
			errs = append(errs, fmt.Errorf("%s: the DS records at %s need an NS record there", z.Name, name))
		}
		for _, t := range []string{"HTTPS", "SVCB"} {
			if aliases[t] && types[t] > 1 {
				errs = append(errs, fmt.Errorf("%s: a %s record with priority 0 (alias mode) must be the only %s record at %s", z.Name, t, t, name))
			}
		}
	}
	return errs
}
