package inventory

import (
	"slices"
	"strconv"
	"strings"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// PolicySources declares the exact Kubernetes API versions used by the
// configuration collectors. The only allowed operation is list. No adapter
// follows an endpoint, a key reference, or a reference to another namespace.
func PolicySources() []Source {
	return slices.Concat(networkSources(), controlPlaneSources())
}

// A field path is defined by the collector, never by a manifest. Malformed
// fields yield no observation. Read-only views avoid copying large CRDs.
type policyFields map[string]any

func (o policyFields) at(path string) any {
	v, _, _ := unstructured.NestedFieldNoCopy(o, strings.Split(path, ".")...)
	return v
}
func (o policyFields) object(path string) policyFields { v, _ := o.at(path).(map[string]any); return v }
func (o policyFields) text(path string) string         { v, _ := o.at(path).(string); return v }
func (o policyFields) list(path string) []any          { v, _ := o.at(path).([]any); return v }
func (o policyFields) each(path string, fn func(policyFields)) {
	for _, raw := range o.list(path) {
		if item, ok := raw.(map[string]any); ok {
			fn(item)
		}
	}
}

// Report explicit enums, counts, validated Kubernetes Service references
// and canonical algorithm names. Never copy a policy body or endpoint.
type policyRecord struct{ Record }

func policySource(group, version, resource string, cluster bool, domain, kind, component string, inspect func(*policyRecord, policyFields)) Source {
	return Source{Group: group, Version: version, Resource: resource, Cluster: cluster, Inspect: func(u *unstructured.Unstructured) []Record {
		p := newPolicyRecord(domain, kind, u.GetNamespace(), u.GetName(), component)
		inspect(&p, u.Object)
		return []Record{p.Record}
	}}
}

func newPolicyRecord(domain, kind, namespace, name, component string) policyRecord {
	return policyRecord{Record: Record{Domain: domain, Kind: kind, Namespace: namespace, Name: name, Component: component, State: "inventory", Properties: map[string]string{}}}
}

// Keep distinct values when several rules or listeners share a resource.
func (p *policyRecord) note(field, value string) {
	if value == "" {
		return
	}
	p.State = "configured"
	if prev := p.Properties[field]; prev != "" {
		values := strings.Split(prev, ", ")
		if slices.Contains(values, value) {
			return
		}
		values = append(values, value)
		slices.Sort(values)
		value = strings.Join(values, ", ")
	}
	p.Properties[field] = value
}
func (p *policyRecord) count(field string, n int) {
	if n > 0 {
		p.note(field, strconv.Itoa(n))
	}
}
func (p *policyRecord) enum(field, raw string, allowed ...string) {
	for _, a := range allowed {
		if strings.EqualFold(a, raw) {
			p.note(field, a)
			return
		}
	}
}
func (p *policyRecord) flag(field string, raw any) {
	switch v := raw.(type) {
	case bool:
		p.note(field, strconv.FormatBool(v))
	case string:
		p.enum(field, v, "true", "false")
	}
}
func (p *policyRecord) action(action string) {
	if !slices.Contains(p.Actions, action) {
		p.Actions = append(p.Actions, action)
	}
}
func (p *policyRecord) algorithms(raw any) {
	switch v := raw.(type) {
	case []any:
		for _, item := range v {
			if token, ok := item.(string); ok {
				p.algorithms(token)
			}
		}
	case string:
		if len(v) > 4096 {
			return
		}
		for _, name := range Algorithms(v) {
			if !slices.Contains(p.Algorithms, name) {
				p.Algorithms = append(p.Algorithms, name)
				p.State = "configured"
			}
		}
		slices.Sort(p.Algorithms)
	}
}
