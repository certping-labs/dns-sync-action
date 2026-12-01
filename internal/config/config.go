// Package config reads certping-dns.yaml and holds its records in the form the API stores them.
package config

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// ErrDomainsDisabled refuses a domains: section until the API has its routes.
var ErrDomainsDisabled = errors.New("Domain management through the API is not enabled yet")

// File is a parsed and validated config. AllZones is zones: "*" or no zones key: every domain
// the key covers, with no records declared.
type File struct {
	AllZones bool
	Zones    []Zone
}

type Zone struct {
	Name    string
	Records []Record
}

// Record is canonical: Type upper case, Host relative ("@" for the apex), Value as the API stores
// it, TTL set, and only the fields its type uses.
type Record struct {
	Type     string
	Host     string
	Value    string
	TTL      int
	Priority *int
	Weight   *int
	Port     *int
	CAAFlag  *int
	CAATag   *string
	Line     int
}

// Errors is every problem found in a file.
type Errors []error

func (e Errors) Error() string {
	parts := make([]string, len(e))
	for i, err := range e {
		parts[i] = err.Error()
	}
	return strings.Join(parts, "\n")
}

type rawRecord struct {
	Type     string  `yaml:"type"`
	Host     *string `yaml:"host"`
	Value    *string `yaml:"value"`
	TTL      *int64  `yaml:"ttl"`
	Priority *int64  `yaml:"priority"`
	Weight   *int64  `yaml:"weight"`
	Port     *int64  `yaml:"port"`
	CAAFlag  *int64  `yaml:"caa_flag"`
	CAATag   *string `yaml:"caa_tag"`
}

var recordKeys = []string{"type", "host", "value", "ttl", "priority", "weight", "port", "caa_flag", "caa_tag"}

// Parse reads and validates data. The error is Errors when the file is well formed YAML with
// invalid content, so every problem is reported at once.
func Parse(data []byte) (*File, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parse YAML: %w", err)
	}
	f := &File{AllZones: true}
	if len(doc.Content) == 0 {
		return f, nil
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("line %d: the file must be a mapping with a zones key", root.Line)
	}
	var errs Errors
	for i := 0; i < len(root.Content); i += 2 {
		key, val := root.Content[i], root.Content[i+1]
		switch key.Value {
		case "zones":
			errs = append(errs, f.parseZones(val)...)
		case "domains":
			return nil, fmt.Errorf("line %d: %w", key.Line, ErrDomainsDisabled)
		default:
			errs = append(errs, fmt.Errorf("line %d: unknown key %q, expected zones", key.Line, key.Value))
		}
	}
	if len(errs) > 0 {
		return nil, errs
	}
	return f, nil
}

func (f *File) parseZones(n *yaml.Node) Errors {
	switch {
	case n.Kind == yaml.ScalarNode && n.Value == "*":
		return nil
	case n.Kind == yaml.ScalarNode && n.Tag == "!!null":
		return nil
	case n.Kind != yaml.MappingNode:
		return Errors{fmt.Errorf("line %d: zones must be \"*\" or a mapping of domain names", n.Line)}
	}
	f.AllZones = false
	var errs Errors
	seen := map[string]int{}
	for i := 0; i < len(n.Content); i += 2 {
		key, val := n.Content[i], n.Content[i+1]
		name, err := ParseName(key.Value)
		if err != nil || name == "" || !strings.Contains(name, ".") {
			errs = append(errs, fmt.Errorf("line %d: zone %q is not a domain name", key.Line, key.Value))
			continue
		}
		if line, dup := seen[name]; dup {
			errs = append(errs, fmt.Errorf("line %d: zone %s is listed twice (first at line %d)", key.Line, name, line))
			continue
		}
		seen[name] = key.Line
		z, zerrs := parseZone(name, val)
		errs = append(errs, zerrs...)
		f.Zones = append(f.Zones, z)
	}
	slices.SortFunc(f.Zones, func(a, b Zone) int { return strings.Compare(a.Name, b.Name) })
	return errs
}

func parseZone(name string, n *yaml.Node) (Zone, Errors) {
	z := Zone{Name: name}
	if n.Tag == "!!null" {
		return z, nil
	}
	if n.Kind != yaml.MappingNode {
		return z, Errors{fmt.Errorf("line %d: %s must be a mapping with a records key", n.Line, name)}
	}
	var errs Errors
	for i := 0; i < len(n.Content); i += 2 {
		key, val := n.Content[i], n.Content[i+1]
		if key.Value != "records" {
			errs = append(errs, fmt.Errorf("line %d: %s: unknown key %q, expected records", key.Line, name, key.Value))
			continue
		}
		if val.Tag == "!!null" {
			continue
		}
		if val.Kind != yaml.SequenceNode {
			errs = append(errs, fmt.Errorf("line %d: %s: records must be a list", val.Line, name))
			continue
		}
		for _, item := range val.Content {
			rec, err := parseRecord(name, item)
			if err != nil {
				errs = append(errs, fmt.Errorf("line %d: %s: %w", item.Line, name, err))
				continue
			}
			z.Records = append(z.Records, rec)
		}
	}
	errs = append(errs, checkZone(&z)...)
	return z, errs
}

func parseRecord(zone string, n *yaml.Node) (Record, error) {
	if n.Kind != yaml.MappingNode {
		return Record{}, errors.New("a record must be a mapping")
	}
	for i := 0; i < len(n.Content); i += 2 {
		if k := n.Content[i].Value; !slices.Contains(recordKeys, k) {
			return Record{}, fmt.Errorf("unknown record field %q, expected one of %s", k, strings.Join(recordKeys, ", "))
		}
	}
	var raw rawRecord
	if err := n.Decode(&raw); err != nil {
		return Record{}, err
	}
	rec, err := Normalize(zone, &raw)
	rec.Line = n.Line
	return rec, err
}
