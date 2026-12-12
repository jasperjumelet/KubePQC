package main

import (
	"cmp"
	"maps"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/util/validation"
)

// A reference describes a declaration in one listing, never live usage.
// Only namespaced identifiers, explicit Ingress TLS hosts and selected
// cert-manager status fields are retained. The index never fetches a Secret.
type certificateRef struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
}

type certificateUse struct {
	Kind        string     `json:"kind"`
	Namespace   string     `json:"namespace"`
	Name        string     `json:"name"`
	Host        string     `json:"host,omitempty"`
	Ready       string     `json:"ready,omitempty"`
	RenewalTime *time.Time `json:"renewalTime,omitempty"`
	NotAfter    *time.Time `json:"notAfter,omitempty"`
}

type useKey struct{ kind, name, host string }

type certificateRefs struct {
	bySecret map[certificateRef]map[useKey]certificateUse
	tls      map[certificateRef]struct{}
}

func newCertificateRefs() *certificateRefs {
	return &certificateRefs{
		bySecret: make(map[certificateRef]map[useKey]certificateUse),
		tls:      make(map[certificateRef]struct{}),
	}
}

func (x *certificateRefs) link(secret string, use certificateUse) {
	if len(validation.IsDNS1123Label(use.Namespace)) != 0 || len(validation.IsDNS1123Subdomain(use.Name)) != 0 || len(validation.IsDNS1123Subdomain(secret)) != 0 {
		return
	}
	ref := certificateRef{Namespace: use.Namespace, Name: secret}
	if x.bySecret[ref] == nil {
		x.bySecret[ref] = make(map[useKey]certificateUse)
	}
	x.bySecret[ref][useKey{use.Kind, use.Name, use.Host}] = use
	// A Pod volume alone cannot tell us whether this is a TLS Secret.
	if use.Kind != "pod" {
		x.tls[ref] = struct{}{}
	}
}

// declared is the complete list of explicitly referenced TLS Secrets.
// Pod-only references must never generate missing-certificate findings.
func (x *certificateRefs) declared() []certificateRef {
	return slices.SortedFunc(maps.Keys(x.tls), func(a, b certificateRef) int {
		return cmp.Or(cmp.Compare(a.Namespace, b.Namespace), cmp.Compare(a.Name, b.Name))
	})
}

// consumers returns all same-namespace associations for a known TLS Secret.
func (x *certificateRefs) consumers(namespace, name string) []certificateUse {
	return slices.SortedFunc(maps.Values(x.bySecret[certificateRef{Namespace: namespace, Name: name}]), func(a, b certificateUse) int {
		return cmp.Or(cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Name, b.Name), cmp.Compare(a.Host, b.Host))
	})
}

func (x *certificateRefs) addPod(p *corev1.Pod) {
	mounted := make(map[string]bool)
	addMounts := func(mounts []corev1.VolumeMount) {
		for _, mount := range mounts {
			if mount.Name != "" {
				mounted[mount.Name] = true
			}
		}
	}
	for _, c := range p.Spec.Containers {
		addMounts(c.VolumeMounts)
	}
	for _, c := range p.Spec.InitContainers {
		addMounts(c.VolumeMounts)
	}
	for _, c := range p.Spec.EphemeralContainers {
		addMounts(c.VolumeMounts)
	}
	use := certificateUse{Kind: "pod", Namespace: p.Namespace, Name: p.Name}
	for _, v := range p.Spec.Volumes {
		if !mounted[v.Name] {
			continue
		}
		if v.Secret != nil {
			x.link(v.Secret.SecretName, use)
		}
		if v.Projected != nil {
			for _, source := range v.Projected.Sources {
				if source.Secret != nil {
					x.link(source.Secret.Name, use)
				}
			}
		}
	}
}

func (x *certificateRefs) addIngress(ing *networkingv1.Ingress) {
	for _, entry := range ing.Spec.TLS {
		if entry.SecretName == "" {
			continue
		}
		use := certificateUse{Kind: "ingress", Namespace: ing.Namespace, Name: ing.Name}
		// Never substitute spec.rules hosts here. The association comes
		// solely from the specific TLS entry which named this Secret.
		for _, host := range entry.Hosts {
			host = strings.ToLower(host)
			if isRawIP(host) || (len(validation.IsDNS1123Subdomain(host)) != 0 && len(validation.IsWildcardDNS1123Subdomain(host)) != 0) {
				continue
			}
			use.Host = host
			x.link(entry.SecretName, use)
		}
		if use.Host == "" {
			x.link(entry.SecretName, use)
		}
	}
}

func (x *certificateRefs) addGateway(item *unstructured.Unstructured) {
	use := certificateUse{Kind: "gateway", Namespace: item.GetNamespace(), Name: item.GetName()}
	raw, _, _ := unstructured.NestedFieldNoCopy(item.Object, "spec", "listeners")
	listeners, _ := raw.([]any)
	for _, raw := range listeners {
		listener, ok := raw.(map[string]any)
		if !ok || (listener["protocol"] != "TLS" && listener["protocol"] != "HTTPS") {
			continue
		}
		tls, _ := listener["tls"].(map[string]any)
		if mode, set := tls["mode"]; set && mode != "Terminate" {
			continue
		}
		refs, _ := tls["certificateRefs"].([]any)
		for _, raw := range refs {
			ref, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			if group, set := ref["group"]; set && group != "" {
				continue
			}
			if kind, set := ref["kind"]; set && kind != "Secret" {
				continue
			}
			// A bare cross-namespace reference is insufficient without a
			// ReferenceGrant check. Keep it out even in a cluster-wide scan.
			if ns, set := ref["namespace"]; set && ns != use.Namespace {
				continue
			}
			name, _ := ref["name"].(string)
			x.link(name, use)
		}
	}
}

func (x *certificateRefs) addCertificate(item *unstructured.Unstructured) (string, string) {
	secret, _, _ := unstructured.NestedString(item.Object, "spec", "secretName")
	if len(validation.IsDNS1123Subdomain(secret)) != 0 {
		secret = ""
	}
	use := certificateUse{Kind: "certificate", Namespace: item.GetNamespace(), Name: item.GetName()}
	status, _ := item.Object["status"].(map[string]any)
	conditions, _ := status["conditions"].([]any)
	stale := false
	for _, raw := range conditions {
		condition, _ := raw.(map[string]any)
		if condition["type"] != "Ready" {
			continue
		}
		if observed, set := condition["observedGeneration"]; set && observed != item.GetGeneration() {
			stale = true
			continue
		}
		stale = false
		switch value, _ := condition["status"].(string); value {
		case "True", "False", "Unknown":
			use.Ready = value
		}
		break
	}
	// After a spec change the old ready condition and dates may refer to a different Secret.
	if !stale {
		use.NotAfter = certificateStatusTime(status["notAfter"])
		use.RenewalTime = certificateStatusTime(status["renewalTime"])
	}
	x.link(secret, use)
	return secret, use.Ready
}

func certificateStatusTime(raw any) *time.Time {
	value, ok := raw.(string)
	if !ok || len(value) > 40 {
		return nil
	}
	when, err := time.Parse(time.RFC3339, value)
	if err != nil || when.IsZero() {
		return nil
	}
	when = when.UTC()
	if when.Year() < 1 || when.Year() > 9999 {
		return nil
	}
	return &when
}
