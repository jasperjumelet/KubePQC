package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"maps"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"
	ktest "k8s.io/client-go/testing"
)

// The fake requires a list kind even for optional CRDs with no objects.
// Each group/version/resource gets a distinct list, including both Gateways.
func inventoryDynamic(objects ...runtime.Object) *dynamicfake.FakeDynamicClient {
	kinds := map[schema.GroupVersionResource]string{
		{Group: "gateway.networking.k8s.io", Version: "v1", Resource: "gateways"}: "GatewayList",
		{Group: "cert-manager.io", Version: "v1", Resource: "certificates"}:       "CertificateList",
	}
	for _, src := range extendedSources() {
		gvr := schema.GroupVersionResource{Group: src.Group, Version: src.Version, Resource: src.Resource}
		kinds[gvr] = "Fake" + src.Resource + "List"
	}
	return dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), kinds, objects...)
}

func inventoryObject(version, kind, ns, name string) *unstructured.Unstructured {
	obj := &unstructured.Unstructured{}
	obj.SetAPIVersion(version)
	obj.SetKind(kind)
	obj.SetNamespace(ns)
	obj.SetName(name)
	return obj
}

func TestInventoryExtendedScope(t *testing.T) {
	var objects, pods []runtime.Object
	for ns, role := range map[string]string{"shop": "worker", "ops": "control-plane"} {
		node := inventoryObject("v1", "Node", "", "node-"+ns)
		node.SetLabels(map[string]string{"node-role.kubernetes.io/" + role: ""})
		deploy := inventoryObject("apps/v1", "Deployment", ns, "api")
		containers := []any{map[string]any{"name": "web", "image": "web:v1"}}
		if err := unstructured.SetNestedSlice(deploy.Object, containers, "spec", "template", "spec", "containers"); err != nil {
			t.Fatal(err)
		}
		objects = append(objects, node, inventoryObject("v1", "Namespace", "", ns), deploy, inventoryObject("cert-manager.io/v1", "Certificate", ns, "api"))
		pods = append(pods, &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "api-1", Namespace: ns},
			Spec:       corev1.PodSpec{NodeName: node.GetName(), Containers: []corev1.Container{{Name: "web", Image: "web:v1"}}},
		})
	}
	for _, tc := range []struct {
		name, ns string
		count    int
	}{
		{"cluster", "", 2}, {"namespace", "shop", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, dyn := fake.NewSimpleClientset(pods...), inventoryDynamic(objects...)
			cfg := dashboardConfig{Namespace: tc.ns, inventoryOptions: inventoryOptions{Extended: true}}
			found, stats := discoverCluster(t.Context(), client, dyn, cfg)
			if stats.Scheduled != 0 || len(stats.Issues)+len(stats.Unavailable) != 0 {
				t.Fatalf("unexpected probe or discovery gap: %+v", stats)
			}
			for _, k := range []string{"pods", "deployments.apps", "certificates"} {
				if stats.Listed[k] != tc.count {
					t.Errorf("%s count = %d, want %d", k, stats.Listed[k], tc.count)
				}
			}
			requests := map[schema.GroupVersionResource]int{}
			for _, a := range append(client.Actions(), dyn.Actions()...) {
				if a.GetVerb() != "list" || a.GetNamespace() != tc.ns || a.GetResource().Resource == "secrets" || a.GetResource().Resource == "configmaps" {
					t.Fatalf("unexpected %s on %s in %q", a.GetVerb(), a.GetResource(), a.GetNamespace())
				}
				requests[a.GetResource()]++
			}
			for _, src := range extendedSources() {
				gvr := schema.GroupVersionResource{Group: src.Group, Version: src.Version, Resource: src.Resource}
				want := 1
				if src.Cluster && tc.ns != "" {
					want = 0
				}
				if requests[gvr] != want {
					t.Errorf("%s lists = %d, want %d", gvr, requests[gvr], want)
				}
			}
			r := buildReport(found)
			roles := map[string]string{}
			var namespaces []string
			byKind := map[string]int{}
			for _, f := range r.Findings {
				if f.Inventory == nil || tc.ns != "" && f.Resource.Namespace != tc.ns || f.PQC.Status == "validated" {
					t.Fatalf("incorrect scope or evidence for %s", f.Target)
				}
				byKind[f.Resource.Kind]++
				switch f.Resource.Kind {
				case "node":
					roles[f.Resource.Name] = f.Inventory.Properties["Role labels"]
				case "namespace":
					namespaces = append(namespaces, f.Resource.Namespace)
				case "pod":
					if f.Inventory.Properties["Node"] != "node-"+f.Resource.Namespace {
						t.Fatal("wrong pod to node mapping")
					}
				}
			}
			if byKind["pod"] != tc.count || byKind["deployment"] != tc.count || byKind["certificate"] != tc.count || r.Score != nil {
				t.Fatalf("incorrect inventory counts or TLS score: %v", byKind)
			}
			if tc.ns == "" {
				slices.Sort(namespaces)
				if !slices.Equal(namespaces, []string{"ops", "shop"}) || !maps.Equal(roles, map[string]string{"node-shop": "worker", "node-ops": "control-plane"}) {
					t.Fatalf("missing cluster coverage: namespaces %v, node roles %v", namespaces, roles)
				}
			} else if len(roles)+len(namespaces) > 0 {
				t.Fatal("namespace scan included cluster resources")
			}
		})
	}
}

func TestInventoryOptionalAPIStatus(t *testing.T) {
	dyn := inventoryDynamic(inventoryObject("cert-manager.io/v1", "Certificate", "shop", "api"))
	dyn.PrependReactor("list", "*", func(a ktest.Action) (bool, runtime.Object, error) {
		gr := a.GetResource().GroupResource()
		switch gr.String() {
		case "issuers.cert-manager.io", "serviceaccounts":
			return true, nil, apierrors.NewNotFound(gr, "redact-me")
		case "peerauthentications.security.istio.io":
			return true, nil, apierrors.NewForbidden(gr, "redact-me", errors.New("redact-me"))
		}
		return false, nil, nil
	})
	cfg := dashboardConfig{Namespace: "shop", inventoryOptions: inventoryOptions{Extended: true}}
	found, stats := discoverCluster(t.Context(), fake.NewSimpleClientset(), dyn, cfg)
	if len(found) != 1 || found[0].Source != "cert-manager" || !slices.Equal(stats.Unavailable, []string{"issuers.cert-manager.io/v1"}) {
		t.Fatalf("optional API failure obscured other inventory: %+v", stats)
	}
	gaps := map[string]string{}
	for _, issue := range stats.Issues {
		if issue.Namespace != "shop" || strings.Contains(issue.Reason, "redact-me") {
			t.Fatal("unscoped issue or raw API error")
		}
		gaps[issue.Resource] = issue.Reason
	}
	if len(stats.Issues) != 2 || gaps["serviceaccounts"] == "" || !strings.Contains(gaps["peerauthentications.security.istio.io"], "Access denied") {
		t.Fatalf("missing core API or forbidden optional API hidden: %+v", gaps)
	}
}

func TestInventorySecretAndConfigMapScope(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "redact-me"},
		IsCA: true, BasicConstraintsValid: true,
		NotBefore: time.Unix(1, 0), NotAfter: time.Unix(2400000000, 0),
	}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	var objects []runtime.Object
	for _, ns := range []string{"ops", "shop"} {
		objects = append(objects,
			&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "bundle", Namespace: ns}, Type: corev1.SecretTypeOpaque, Data: map[string][]byte{"redact-me": der}},
			&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "tls", Namespace: ns}, Type: corev1.SecretTypeTLS},
			&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "redact-me", Namespace: ns}, Type: corev1.SecretTypeServiceAccountToken, Data: map[string][]byte{"redact-me": der}},
			&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "bundle", Namespace: ns}, Data: map[string]string{"redact-me": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))}},
		)
	}
	cfg := dashboardConfig{Scan: scanConfig{IncludeSecrets: true}, SecretNamespaces: []string{"shop"}, inventoryOptions: inventoryOptions{Opaque: true, ConfigMaps: true}}
	client := fake.NewSimpleClientset(objects...)
	found, stats := discoverCluster(t.Context(), client, nil, cfg)
	if len(stats.Issues) > 0 || stats.Listed["opaqueSecrets"] != 1 || stats.Listed["tlsSecrets"] != 1 || stats.Listed["configmaps"] != 2 {
		t.Fatalf("secret scope changed or interfered with ConfigMaps: %+v", stats)
	}
	var selectors []string
	for _, a := range client.Actions() {
		if a.GetResource().Resource == "secrets" {
			if a.GetNamespace() != "shop" {
				t.Fatalf("unapproved Secret namespace %q", a.GetNamespace())
			}
			selectors = append(selectors, a.(ktest.ListAction).GetListRestrictions().Fields.String())
		}
	}
	slices.Sort(selectors)
	if !slices.Equal(selectors, []string{"type=Opaque", "type=kubernetes.io/tls"}) {
		t.Fatalf("unexpected Secret selectors %q", selectors)
	}
	r := buildReport(found)
	data, err := json.Marshal(r)
	if err != nil || strings.Contains(string(data), "redact-me") || strings.Contains(string(data), "BEGIN CERTIFICATE") {
		t.Fatal("unsanitized public certificate inventory")
	}
	var assets []string
	for _, f := range r.Findings {
		assets = append(assets, f.Resource.Kind+"/"+f.Resource.Namespace+"/"+f.Resource.Name)
		if f.Source != "tls-secret" && (len(f.CertificateChain) != 1 || f.CertificateType != "ca" || !strings.HasPrefix(f.CertificateIssuer, "sha256:") || f.CertificateChain[0].Issuer != f.CertificateIssuer) {
			t.Fatalf("missing redacted CA evidence on %s", f.Target)
		}
	}
	slices.Sort(assets)
	if !slices.Equal(assets, []string{"configmap/ops/bundle", "configmap/shop/bundle", "secret/shop/bundle", "secret/shop/tls"}) {
		t.Fatalf("wrong inventory %q", assets)
	}

	client.ClearActions()
	cfg.Scan.IncludeSecrets = false
	cfg.SecretNamespaces = nil
	cfg.Namespace = "ops"
	found, stats = discoverCluster(t.Context(), client, nil, cfg)
	for _, a := range client.Actions() {
		if a.GetResource().Resource == "secrets" {
			t.Fatal("Opaque collector bypassed disabled Secret access")
		}
	}
	if len(found) != 1 || found[0].Resource.Namespace != "ops" || stats.Listed["configmaps"] != 1 {
		t.Fatal("namespace-scoped ConfigMap evidence lost")
	}
}

func TestInventoryOpaqueDenial(t *testing.T) {
	client := fake.NewSimpleClientset(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "bundle", Namespace: "shop"},
		Type:       corev1.SecretTypeOpaque,
		Data:       map[string][]byte{"key": []byte("-----BEGIN PRIVATE KEY-----")},
	})
	var requested []string
	client.PrependReactor("list", "secrets", func(a ktest.Action) (bool, runtime.Object, error) {
		requested = append(requested, a.GetNamespace())
		if a.(ktest.ListAction).GetListRestrictions().Fields.String() != "type=Opaque" {
			t.Fatal("missing Opaque selector")
		}
		if a.GetNamespace() == "ops" {
			return true, nil, apierrors.NewForbidden(a.GetResource().GroupResource(), "", errors.New("denied"))
		}
		return false, nil, nil
	})
	cfg := dashboardConfig{Scan: scanConfig{IncludeSecrets: true}, SecretNamespaces: []string{"ops", "shop"}, inventoryOptions: inventoryOptions{Opaque: true}}
	listed := map[string]int{}
	var unavailable []string
	var denied []string
	record := func(ns, resource string, err error) {
		if err != nil {
			if !apierrors.IsForbidden(err) {
				t.Fatalf("unexpected error: %v", err)
			}
			denied = append(denied, ns+"/"+resource)
		}
	}
	found := cfg.collectInventory(t.Context(), client, nil, nil, listed, &unavailable, record)
	if !slices.Equal(requested, cfg.SecretNamespaces) || !slices.Equal(denied, []string{"ops/opaqueSecrets"}) || len(unavailable) != 0 {
		t.Fatalf("access denial lost or scope broadened: requests %q, denials %q", requested, denied)
	}
	if len(found) != 1 || found[0].Resource.Namespace != "shop" || listed["opaqueSecrets"] != 1 {
		t.Fatal("access denial prevented other namespace inventory")
	}
}

func TestInventoryHistoryIsolation(t *testing.T) {
	t.Setenv("KUBEPQC_INPUT_SCOPE", "input-a")
	base := dashboardConfig{Discover: true, Scan: scanConfig{IncludeSecrets: true}, inventoryOptions: inventoryOptions{Extended: true}}
	seen := map[string]string{base.historyNamespace(): "base"}
	for name, change := range map[string]func(*dashboardConfig){
		"legacy":             func(c *dashboardConfig) { c.Extended = false },
		"discovery":          func(c *dashboardConfig) { c.Discover = false },
		"namespace":          func(c *dashboardConfig) { c.Namespace = "shop" },
		"restricted Secrets": func(c *dashboardConfig) { c.SecretNamespaces = []string{"shop"} },
		"disabled Secrets":   func(c *dashboardConfig) { c.Scan.IncludeSecrets = false },
		"Opaque":             func(c *dashboardConfig) { c.Opaque = true },
		"ConfigMaps":         func(c *dashboardConfig) { c.ConfigMaps = true },
		"nodes":              func(c *dashboardConfig) { c.Nodes = "/node-reports" },
		"artifacts":          func(c *dashboardConfig) { c.Artifacts = "/reports" },
		"pod endpoints":      func(c *dashboardConfig) { c.IncludePodEndpoints = true },
		"endpoints":          func(c *dashboardConfig) { c.Endpoints = endpointList{"api.example:443", "web.example:443"} },
	} {
		cfg := base
		change(&cfg)
		key := cfg.historyNamespace()
		if previous, exists := seen[key]; exists {
			t.Fatalf("%s and %s share scan history", previous, name)
		}
		seen[key] = name
		if len(cfg.Endpoints) > 0 {
			slices.Reverse(cfg.Endpoints)
			if cfg.historyNamespace() != key {
				t.Fatal("endpoint order changed history scope")
			}
		}
	}
	t.Setenv("KUBEPQC_INPUT_SCOPE", "input-b")
	if _, exists := seen[base.historyNamespace()]; exists {
		t.Fatal("input sources shared scan history")
	}
}
