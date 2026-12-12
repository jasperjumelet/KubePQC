package main

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	ktest "k8s.io/client-go/testing"
)

func fakeMesh(objects ...runtime.Object) *dynamicfake.FakeDynamicClient {
	kinds := map[schema.GroupVersionResource]string{
		{Group: "security.istio.io", Version: "v1", Resource: "peerauthentications"}:          "PeerAuthenticationList",
		{Group: "policy.linkerd.io", Version: "v1alpha1", Resource: "meshtlsauthentications"}: "MeshTLSAuthenticationList",
	}
	return dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), kinds, objects...)
}

func TestMeshScopeAndRedaction(t *testing.T) {
	peer := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "security.istio.io/v1", "kind": "PeerAuthentication",
		"metadata": map[string]any{"name": "inbound", "namespace": "shop", "annotations": map[string]any{"redact": "redact-me"}},
		"spec": map[string]any{
			"mtls":          map[string]any{"mode": "STRICT"},
			"selector":      map[string]any{"matchLabels": map[string]any{"redact": "redact-me"}},
			"portLevelMtls": map[string]any{"9999": map[string]any{"mode": "DISABLE"}},
		},
	}}
	other := peer.DeepCopy()
	other.SetNamespace("other")
	link := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "policy.linkerd.io/v1alpha1", "kind": "MeshTLSAuthentication",
		"metadata": map[string]any{"name": "required", "namespace": "shop"},
		"spec":     map[string]any{"identities": []any{"redact-me"}, "identityRefs": []any{map[string]any{"name": "redact-me"}}},
	}}
	client := fakeMesh(peer, other, link)
	listed := map[string]int{}
	out, missing := collectMesh(t.Context(), client, "shop", listed, func(key string, err error) {
		if err != nil {
			t.Fatal(key)
		}
	})
	expected := []meshPolicy{
		{Namespace: "shop", Name: "required", Kind: "MeshTLSAuthentication", Mode: "IDENTITIES", Selector: "unknown"},
		{Namespace: "shop", Name: "inbound", Kind: "PeerAuthentication", Mode: "STRICT", Selector: "workload"},
	}
	if !slices.Equal(out, expected) || len(missing) > 0 || len(client.Actions()) != 2 || listed["peerauthentications.security.istio.io"] != 1 || listed["meshtlsauthentications.policy.linkerd.io"] != 1 {
		t.Fatal("incorrect mesh policy projection")
	}
	raw, err := json.Marshal(out)
	if err != nil || strings.Contains(string(raw), "redact-me") || strings.Contains(string(raw), "9999") {
		t.Fatal("unexpected raw policy data")
	}
	for _, a := range client.Actions() {
		if a.GetVerb() != "list" || a.GetNamespace() != "shop" {
			t.Fatal("unexpected API scope")
		}
	}
}

func TestMeshDeclarationUnknown(t *testing.T) {
	for _, tc := range []struct {
		spec           map[string]any
		mode, selector string
	}{
		{map[string]any{}, "UNSET", "namespace"},
		{map[string]any{"mtls": map[string]any{"mode": "PERMISSIVE"}}, "PERMISSIVE", "namespace"},
		{map[string]any{"mtls": map[string]any{"mode": "DISABLE"}}, "DISABLE", "namespace"},
		{map[string]any{"mtls": map[string]any{"mode": "redact-me"}, "selector": "redact-me"}, "UNKNOWN", "unknown"},
	} {
		got := meshDeclaration("peerauthentications", &unstructured.Unstructured{Object: map[string]any{"spec": tc.spec}})
		if got.Mode != tc.mode || got.Selector != tc.selector {
			t.Fatalf("incorrect mode or selector %+v", got)
		}
	}
}

func TestMeshCoverageErrors(t *testing.T) {
	client := fakeMesh()
	client.PrependReactor("list", "peerauthentications", func(a ktest.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewNotFound(a.GetResource().GroupResource(), "excluded")
	})
	client.PrependReactor("list", "meshtlsauthentications", func(a ktest.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(a.GetResource().GroupResource(), "excluded", errors.New("denied"))
	})
	var failures []string
	record := func(key string, err error) {
		if err != nil {
			failures = append(failures, key)
		}
	}
	out, missing := collectMesh(t.Context(), client, "", map[string]int{}, record)
	if len(out) != 0 || !slices.Equal(missing, []string{"peerauthentications.security.istio.io/v1"}) || !slices.Equal(failures, []string{"meshtlsauthentications.policy.linkerd.io"}) {
		t.Fatal("unavailable resource confused with access denied")
	}
	collectMesh(t.Context(), nil, "", map[string]int{}, record)
	if !slices.Contains(failures, "mesh-policies") {
		t.Fatal("missing client incorrectly reported success")
	}
}
