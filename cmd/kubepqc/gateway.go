package main

import (
	"fmt"
	"strings"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// Gateway addresses may be shared, unassigned, or external. Only inventory
// configuration here. A reference does not authorize any cross-namespace
// read and says nothing about which certificate was served.
func gatewayInventory(item unstructured.Unstructured) []finding {
	var rows []finding
	listeners, _, _ := unstructured.NestedSlice(item.Object, "spec", "listeners")
	for _, raw := range listeners {
		listener, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		protocol, _, _ := unstructured.NestedString(listener, "protocol")
		if protocol != "HTTPS" && protocol != "TLS" {
			continue
		}
		name, _, _ := unstructured.NestedString(listener, "name")
		port, _, _ := unstructured.NestedInt64(listener, "port")
		mode, _, _ := unstructured.NestedString(listener, "tls", "mode")
		target := "gateway/" + item.GetNamespace() + "/" + item.GetName() + "/" + name
		f := inventoryEntry("gateway", target, fmt.Sprintf("Configured %s listener %s on port %d. Live TLS was not assessed", protocol, name, port))
		if mode == "Passthrough" {
			f.Reasons = append(f.Reasons, "TLS passthrough. Check termination at the backend")
		} else {
			refs, _, _ := unstructured.NestedSlice(listener, "tls", "certificateRefs")
			for _, raw := range refs {
				ref, ok := raw.(map[string]any)
				if !ok {
					continue
				}
				group, _, _ := unstructured.NestedString(ref, "group")
				kind, _, _ := unstructured.NestedString(ref, "kind")
				name, _, _ := unstructured.NestedString(ref, "name")
				ns, _, _ := unstructured.NestedString(ref, "namespace")
				if group != "" || (kind != "" && kind != "Secret") || name == "" || strings.Contains(name, "/") {
					continue
				}
				if ns == "" {
					ns = item.GetNamespace()
				}
				f.Reasons = append(f.Reasons, "Configured certificate reference: secret/"+ns+"/"+name)
			}
		}
		rows = append(rows, f)
	}
	return rows
}
