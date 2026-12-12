package main

import (
	"cmp"
	"context"
	"errors"
	"slices"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/dynamic"
)

// Mesh policy metadata describes a declaration. It cannot establish the
// effective setting for a port or a TLS connection between two workloads.
type meshPolicy struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	Kind      string `json:"kind"`
	Mode      string `json:"mode"`
	Selector  string `json:"selector"`
}

var meshSources = []schema.GroupVersionResource{
	{Group: "security.istio.io", Version: "v1", Resource: "peerauthentications"},
	{Group: "policy.linkerd.io", Version: "v1alpha1", Resource: "meshtlsauthentications"},
}

func collectMesh(ctx context.Context, dyn dynamic.Interface, ns string, listed map[string]int, record func(string, error)) ([]meshPolicy, []string) {
	if dyn == nil {
		record("mesh-policies", errors.New("dynamic API unavailable"))
		return nil, nil
	}
	var rows []meshPolicy
	var unavailable []string
	for _, gvr := range meshSources {
		key := gvr.GroupResource().String()
		err := pages(ctx, metav1.ListOptions{}, dyn.Resource(gvr).Namespace(ns).List, func(p *unstructured.UnstructuredList) string {
			listed[key] += len(p.Items)
			for i := range p.Items {
				item := &p.Items[i]
				if ns != "" && item.GetNamespace() != ns || len(validation.IsDNS1123Label(item.GetNamespace())) > 0 || len(validation.IsDNS1123Subdomain(item.GetName())) > 0 {
					continue
				}
				rows = append(rows, meshDeclaration(gvr.Resource, item))
			}
			return p.GetContinue()
		})
		if apierrors.IsNotFound(err) {
			unavailable = append(unavailable, key+"/"+gvr.Version)
		} else if err != nil {
			record(key, err)
		}
		if ctx.Err() != nil {
			break
		}
	}
	slices.SortFunc(rows, func(a, b meshPolicy) int {
		return cmp.Or(cmp.Compare(a.Namespace, b.Namespace), cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Name, b.Name))
	})
	return rows, unavailable
}

func meshDeclaration(resource string, item *unstructured.Unstructured) meshPolicy {
	row := meshPolicy{Namespace: item.GetNamespace(), Name: item.GetName(), Mode: "UNKNOWN", Selector: "unknown"}
	if resource == "meshtlsauthentications" {
		// A Linkerd identity set needs a separate AuthorizationPolicy to select
		// a target. No service account names or identity strings leave the scan.
		row.Kind = "MeshTLSAuthentication"
		for _, field := range []string{"identityRefs", "identities"} {
			value, _, _ := unstructured.NestedFieldNoCopy(item.Object, "spec", field)
			if entries, ok := value.([]any); ok && len(entries) > 0 {
				row.Mode = "IDENTITIES"
			}
		}
		return row
	}
	row.Kind = "PeerAuthentication"
	mode, found, err := unstructured.NestedString(item.Object, "spec", "mtls", "mode")
	if !found && err == nil {
		row.Mode = "UNSET"
	}
	switch mode {
	case "STRICT", "PERMISSIVE", "DISABLE", "UNSET":
		row.Mode = mode
	}
	// Report only the presence of a selector. The mesh root namespace,
	// inheritance, per-port overrides and the matched Pods are unassessed.
	selector, found, err := unstructured.NestedFieldNoCopy(item.Object, "spec", "selector")
	if err == nil && !found {
		row.Selector = "namespace"
	} else if fields, ok := selector.(map[string]any); ok {
		labels, valid := fields["matchLabels"].(map[string]any)
		switch {
		case len(fields) == 0 || valid && len(labels) == 0:
			row.Selector = "namespace"
		case valid && len(labels) > 0:
			row.Selector = "workload"
		}
	}
	return row
}
