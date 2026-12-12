package inventory

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// Ensure configuration adapters never copy user-controlled values that
// happen to be present next to the explicit settings being inspected.
func assertPolicySafe(t *testing.T, records []Record) {
	t.Helper()
	payload, err := json.Marshal(records)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(payload), "omit-me") || strings.Contains(string(payload), "BEGIN PUBLIC KEY") {
		t.Fatal("configuration contents leaked")
	}
	for _, r := range records {
		if r.State != "inventory" && r.State != "configured" {
			t.Fatal("configuration overclaimed")
		}
	}
}

func policyInspectJSON(t *testing.T, resource, payload string) Record {
	t.Helper()
	for _, src := range PolicySources() {
		if src.Resource != resource {
			continue
		}
		u := &unstructured.Unstructured{}
		if err := json.Unmarshal([]byte(payload), &u.Object); err != nil {
			t.Fatal(err)
		}
		u.SetName("sample")
		if !src.Cluster {
			u.SetNamespace("apps")
		}
		results := src.Inspect(u)
		assertPolicySafe(t, results)
		if len(results) != 1 || results[0].Name != "sample" || results[0].Kind == "" || results[0].Component == "" || results[0].Namespace != u.GetNamespace() {
			t.Fatal("missing resource identity")
		}
		return results[0]
	}
	t.Fatalf("no adapter for %s", resource)
	return Record{}
}

func TestPolicyAdaptersRejectArbitraryValues(t *testing.T) {
	seen := map[string]bool{}
	for _, src := range PolicySources() {
		key := src.Group + "/" + src.Version + "/" + src.Resource
		if seen[key] || src.Resource == "secrets" || src.Version == "" {
			t.Fatalf("invalid policy source %s", key)
		}
		seen[key] = true
		record := policyInspectJSON(t, src.Resource, `{"spec":{"driver":"omit-me","mtls":"omit-me","parameters":"omit-me","rules":[null,1,"omit-me"],"provider":"omit-me","url":"omit-me","controller":"omit-me","configPatches":[{"patch":{"value":{"tls_params":"omit-me"}}}]},"data":{"token":"omit-me ML-DSA-65"}}`)
		if len(record.Algorithms) > 0 {
			t.Errorf("%s matched unrelated configuration", key)
		}
	}
}

func TestPolicyEvidence(t *testing.T) {
	for _, test := range []struct {
		resource, raw, key, expected string
	}{
		{"ingressclasses", `{"spec":{"controller":"k8s.io/ingress-nginx"}}`, "Controller", "k8s.io/ingress-nginx"},
		{"gatewayclasses", `{"spec":{"controllerName":"omit-me"}}`, "Controller", "Other implementation"},
		{"httproutes", `{"spec":{"rules":[{"backendRefs":[{"name":"omit-me"}]}]}}`, "Backend TLS", "Unknown from route"},
		{"backendtlspolicies", `{"spec":{"validation":{"caCertificateRefs":[{"name":"omit-me"}]}}}`, "Backend CA references", "1"},
		{"peerauthentications", `{"spec":{"mtls":{"mode":"STRICT"},"portLevelMtls":{"998":{"mode":"DISABLE"},"999":{"mode":"PERMISSIVE"}}}}`, "Overrides", "DISABLE, PERMISSIVE"},
		{"destinationrules", `{"spec":{"host":"omit-me","trafficPolicy":{"tls":{"mode":"SIMPLE"}},"subsets":[{"trafficPolicy":{"tls":{"mode":"ISTIO_MUTUAL"}}}]}}`, "Subset TLS mode", "ISTIO_MUTUAL"},
		{"gateways", `{"spec":{"servers":[{"tls":{"mode":"MUTUAL","credentialName":"omit-me","minProtocolVersion":"TLSV1_2"}}]}}`, "TLS minimum", "1.2"},
		{"envoyfilters", `{"spec":{"configPatches":[{"patch":{"value":{"common_tls_context":{"tls_params":{"tls_minimum_protocol_version":"TLSv1_3"}}}}}]}}`, "TLS minimum", "1.3"},
		{"clienttrafficpolicies", `{"spec":{"tls":{"maxVersion":"1.3"}}}`, "TLS maximum", "1.3"},
		{"meshtlsauthentications", `{"spec":{"identities":["omit-me"]}}`, "Identity matches", "1"},
		{"servers", `{"spec":{"accessPolicy":"all-unauthenticated"}}`, "Access policy", "all-unauthenticated"},
		{"meshes", `{"spec":{"mtls":{"enabledBackend":"omit-me","backends":[{"name":"omit-me","type":"provided"}]}}}`, "CA type", "provided"},
		{"servicedefaults", `{"spec":{"mutualTLSMode":"strict"}}`, "mTLS mode", "strict"},
		{"ciliumnetworkpolicies", `{"spec":{"ingress":[{"authentication":{"mode":"required"}}]}}`, "Data encryption", "Unknown from network policy"},
	} {
		t.Run(test.resource, func(t *testing.T) {
			r := policyInspectJSON(t, test.resource, test.raw)
			if r.Properties[test.key] != test.expected {
				t.Errorf("missing %s evidence", test.key)
			}
		})
	}
}

func TestScopedPolicyObservations(t *testing.T) {
	p := policyInspectJSON(t, "peerauthentications", `{"spec":{"mtls":{"mode":"STRICT"},"portLevelMtls":{"443":{"mode":"DISABLE"}}}}`)
	if p.Properties["Inbound mTLS"] != "STRICT" || p.Properties["Overrides"] != "DISABLE" || len(p.Actions) == 0 || len(p.Algorithms) > 0 {
		t.Fatal("inbound and port policy conflated")
	}
	tls := policyInspectJSON(t, "clienttrafficpolicies", `{"spec":{"tls":{"ecdhCurves":["X25519MLKEM768","omit-me"],"ciphers":["TLS_AES_256_GCM_SHA384"]}}}`)
	if tls.State != "configured" || !slices.Contains(tls.Algorithms, "AES-256") || !slices.Contains(tls.Algorithms, "X25519ML-KEM-768") {
		t.Fatalf("missing algorithm indicator %v", tls.Algorithms)
	}
}

func TestPolicyConfigSources(t *testing.T) {
	cm := corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "cilium-config", Namespace: "system"}, Data: map[string]string{
		"enable-ipsec": "true", "enable-wireguard": "false", "irrelevant": "omit-me ML-KEM-1024",
		"envoy.yaml": `static_resources:
  listeners:
  - common_tls_context:
      tls_params:
        ecdh_curves: [X25519MLKEM768]
      private_key: omit-me`,
		"storage.yaml": `apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
- resources: [secrets]
  providers:
  - kms:
      apiVersion: v2
      endpoint: omit-me
  - aescbc:
      keys:
      - name: omit-me
        secret: omit-me
  - identity: {}`,
	}}
	rows := PolicyConfigRecords(&cm)
	assertPolicySafe(t, rows)
	if len(rows) != 3 || rows[0].Properties["enable-ipsec"] != "true" || len(rows[0].Algorithms) > 0 || !slices.Contains(rows[1].Algorithms, "X25519ML-KEM-768") {
		t.Fatal("config format detection failed")
	}
	if rows[2].Properties["First providers"] != "kms" || rows[2].Properties["Additional providers"] != "aescbc, identity" || rows[2].Properties["KMS API"] != "v2" || len(rows[2].Actions) != 1 {
		t.Fatal("KMS provider ordering lost")
	}
	cm.Name = "proxy"
	cm.Data = map[string]string{"envoy.yaml": strings.Repeat("x", 130*1024)}
	if skipped := PolicyConfigRecords(&cm); len(skipped) != 1 || len(skipped[0].Actions) == 0 {
		t.Fatal("oversized config processed or silently skipped")
	}
}

func TestServiceHints(t *testing.T) {
	s := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "broker"}, Spec: corev1.ServiceSpec{Type: corev1.ServiceTypeExternalName, ExternalName: "omit-me", Ports: []corev1.ServicePort{{Name: "kafka-tls"}}}}
	rows := ServiceRecords(s)
	assertPolicySafe(t, rows)
	if len(rows) != 1 || rows[0].Domain != "network" || rows[0].Properties["Protocol hints"] != "kafka, tls" || rows[0].Properties["Application transport"] != "Unverified" {
		t.Fatal("service metadata treated as traffic")
	}
}
