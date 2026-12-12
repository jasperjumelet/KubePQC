package inventory

import (
	"encoding/base64"
	"encoding/pem"
	"slices"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

func TestControlPlanePodEvidence(t *testing.T) {
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "demo", Namespace: "kube-system"}, Spec: corev1.PodSpec{Containers: []corev1.Container{
		{Name: "kube-apiserver", Command: []string{"kube-apiserver", "--tls-min-version=VersionTLS13", "--etcd-servers=https://omit-me", "--encryption-provider-config=/omit-me", "--kubelet-certificate-authority=/omit-me", "--authorization-mode=Node,RBAC", "--tls-curve-preferences=X25519MLKEM768", "--service-account-signing-key-file=omit-me", "--authentication-config=omit-me", "--", "--anonymous-auth=true"}},
		{Name: "database", Image: "registry.local:5000/etcd:v3.6", Args: []string{"--listen-client-urls=http://omit-me", "--listen-peer-urls=https://omit-me", "--peer-client-cert-auth", "--trusted-ca-file=omit-me"}, Env: []corev1.EnvVar{{Name: "ETCD_PEER_CERT_FILE", Value: "omit-me"}, {Name: "ETCD_LISTEN_METRICS_URLS", Value: "https://omit-me"}}},
		{Name: "scheduler", Command: []string{"/usr/bin/kube-scheduler"}, Args: []string{"--kubeconfig", "/omit-me"}},
		{Name: "kube-controller-manager", Args: []string{"--cluster-signing-cert-file=omit-me", "--service-account-private-key-file=omit-me"}},
		{Name: "kubelet", Args: []string{"--rotate-certificates", "--rotate-server-certificates=false"}},
		{Name: "unrelated", Args: []string{"--kubeconfig=omit-me"}},
	}}}
	rows := ControlPlaneRecords(pod)
	assertPolicySafe(t, rows)
	if len(rows) != 5 {
		t.Fatal("unexpected control plane container count", len(rows))
	}
	for i, r := range rows {
		if r.Domain != "control-plane" || r.Component != pod.Spec.Containers[i].Name || r.Namespace != pod.Namespace || r.Properties["Runtime TLS"] != "Unconfirmed" {
			t.Fatal("control plane identity or TLS attribution lost")
		}
	}
	api := rows[0].Properties
	if api["Kubernetes object encryption"] != "Provider file referenced" || api["etcd disk encryption"] != "Unknown" || api["Minimum TLS version"] != "TLS 1.3" || api["Authorization mode"] != "Node, RBAC" || api["anonymous-auth"] != "" || api["kubelet-certificate-authority"] != "referenced" || !slices.Contains(rows[0].Algorithms, "X25519ML-KEM-768") {
		t.Fatal("incorrect API server evidence")
	}
	db := rows[1].Properties
	if db["listen-client-urls"] != "HTTP" || db["listen-peer-urls"] != "HTTPS" || db["peer-client-cert-auth"] != "true" || db["listen-metrics-urls"] != "HTTPS" || db["peer-cert-file"] != "referenced" || len(rows[1].Actions) == 0 {
		t.Fatal("etcd client, peer and metrics paths conflated")
	}
	if rows[2].Properties["kubeconfig"] != "referenced" || rows[3].Properties["cluster-signing-cert-file"] != "referenced" || rows[4].Properties["rotate-server-certificates"] != "false" {
		t.Fatal("component configuration lost")
	}
	pod.Namespace = "apps"
	if len(ControlPlaneRecords(pod)) != 0 {
		t.Fatal("ordinary etcd workload mistaken for Kubernetes infrastructure")
	}
	pod.Annotations = map[string]string{"kubernetes.io/config.mirror": "omit-me"}
	if len(ControlPlaneRecords(pod)) != 5 {
		t.Fatal("missing mirror pod hint")
	}
}

func TestControlPlaneConfiguration(t *testing.T) {
	cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "configuration", Namespace: "kube-system"}, Data: map[string]string{
		"auth": `apiVersion: apiserver.config.k8s.io/v1
kind: AuthenticationConfiguration
jwt:
- issuer:
    url: https://omit-me
    certificateAuthority: omit-me
anonymous:
  enabled: false`,
		"cluster": `apiVersion: kubeadm.k8s.io/v1beta4
kind: ClusterConfiguration
encryptionAlgorithm: ECDSA-P256
etcd:
  external:
    endpoints: [https://omit-me]
    caFile: omit-me`,
		"crypto": `apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
- resources: [secrets]
  providers:
  - identity: {}
  - kms: {name: omit-me, endpoint: omit-me, apiVersion: v2}`,
		"kubelet": `apiVersion: kubelet.config.k8s.io/v1beta1
kind: KubeletConfiguration
tlsMinVersion: VersionTLS12
tlsCipherSuites: [TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384]
tlsPrivateKeyFile: omit-me
serverTLSBootstrap: true
authorization:
  mode: AlwaysAllow`,
		"unrelated": `apiVersion: example.org/v1
kind: KubeletConfiguration
tlsMinVersion: VersionTLS10`,
	}}
	rows := PolicyConfigRecords(cm)
	assertPolicySafe(t, rows)
	if len(rows) != 4 {
		t.Fatalf("expected four scoped configurations, got %d", len(rows))
	}
	for _, r := range rows {
		if r.Domain != "control-plane" || r.Kind != "configmap" || r.Namespace != "kube-system" || r.State != "configured" {
			t.Fatal("unexpected configuration scope")
		}
	}
	if rows[0].Properties["Issuer CA"] != "Provided" || rows[0].Properties["Anonymous authentication"] != "false" || rows[1].Properties["Requested PKI keys"] != "ECDSA-P256" || rows[1].Properties["External etcd transport"] != "HTTPS" {
		t.Fatal("missing API login or etcd connection configuration")
	}
	if rows[2].Properties["First providers"] != "identity" || len(rows[2].Actions) < 2 || rows[2].Properties["Use by API server"] != "Unconfirmed" || rows[2].Properties["etcd disk encryption"] != "Unknown" {
		t.Fatal("unconfirmed encryption incorrectly assessed")
	}
	if rows[3].Properties["TLS minimum"] != "1.2" || !slices.Contains(rows[3].Algorithms, "AES-256") || len(rows[3].Actions) == 0 {
		t.Fatal("incomplete kubelet configuration")
	}
}

func TestControlPlaneServiceReferences(t *testing.T) {
	for _, test := range []struct{ resource, raw, wantPort string }{
		{"apiservices", `{"spec":{"service":{"name":"metrics","namespace":"apps","port":9443},"insecureSkipTLSVerify":true}}`, "9443"},
		{"validatingwebhookconfigurations", `{"webhooks":[{"name":"omit-me","clientConfig":{"service":{"name":"metrics","namespace":"apps","path":"/omit-me"}}}]}`, "443"},
		{"mutatingwebhookconfigurations", `{"webhooks":[{"clientConfig":{"url":"https://omit-me"}}]}`, ""},
		{"mutatingwebhookconfigurations", `{"webhooks":[{"clientConfig":{"service":{"name":"metrics","namespace":"apps"},"url":"https://omit-me"}}]}`, ""},
		{"apiservices", `{"spec":{"service":{"name":"omit-me.invalid","namespace":"apps"}}}`, ""},
		{"apiservices", `{"spec":{"service":{"name":"metrics","namespace":"apps","port":443.5}}}`, ""},
		{"apiservices", `{"spec":{"service":{"name":"metrics","namespace":"apps","port":65536}}}`, ""},
		{"apiservices", `{"spec":{"service":{"name":"metrics","namespace":"omit-me/invalid"}}}`, ""},
	} {
		r := policyInspectJSON(t, test.resource, test.raw)
		if r.Namespace != "" || r.Domain != "control-plane" || r.Properties["Service port"] != test.wantPort {
			t.Fatal("invalid cluster registration or untrusted service reference")
		}
		if test.wantPort == "" {
			if len(r.Actions) == 0 || r.Properties["Service name"] != "" || r.Properties["Service namespace"] != "" {
				t.Fatal("retained partial Service reference")
			}
		} else if r.Properties["Service name"] != "metrics" || r.Properties["Service namespace"] != "apps" {
			t.Fatal("incomplete Service reference")
		}
		if test.wantPort == "9443" && (len(r.Actions) == 0 || r.Properties["Skip TLS verification"] != "true") {
			t.Fatal("missing TLS bypass warning")
		}
	}
	if r := policyInspectJSON(t, "apiservices", `{"spec":{"group":"omit-me"}}`); r.Properties["Route"] != "Local API server" || r.Properties["Service port"] != "" {
		t.Fatal("local API mistaken for a remote dependency")
	}
}

func TestControlPlaneCertificateBundles(t *testing.T) {
	der, _ := publicFixtures(t)
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	service := map[string]any{"namespace": "apps", "name": "admit", "port": int64(8443)}
	client := map[string]any{"service": service, "caBundle": base64.StdEncoding.EncodeToString(data)}
	u := &unstructured.Unstructured{Object: map[string]any{
		"spec":     client,
		"webhooks": []any{map[string]any{"clientConfig": client}},
	}}
	u.SetName("registration")
	for _, source := range controlPlaneSources() {
		rows := source.Inspect(u)
		assertPolicySafe(t, rows)
		assertSanitized(t, rows)
		if !source.Cluster || len(rows) != 2 || rows[0].Certificate != nil || rows[1].Certificate == nil || rows[1].Properties["Service port"] != "8443" || rows[1].Component != rows[0].Component+" / Certificate set 1" {
			t.Fatal("lost cluster trust relationship", source.Resource)
		}
	}
	client["caBundle"] = "omit-me"
	if rows := apiRegistration(u); len(rows) != 2 || !rows[1].Incomplete || len(rows[1].Actions) == 0 {
		t.Fatal("malformed aggregation bundle lost")
	}
	cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "extension-apiserver-authentication", Namespace: "kube-system"}, Data: map[string]string{"requestheader-client-ca-file": string(data), "client-ca-file": string(data)}}
	rows := PolicyConfigRecords(cm)
	assertSanitized(t, rows)
	if len(rows) != 4 || rows[1].Certificate == nil || rows[3].Certificate == nil || rows[1].Component == rows[3].Component {
		t.Fatal("client and front proxy CAs conflated")
	}
	cm.Namespace = "apps"
	if len(PolicyConfigRecords(cm)) != 0 {
		t.Fatal("custom ConfigMap incorrectly assigned to API aggregation")
	}
}

func TestControlPlaneWebhookLimit(t *testing.T) {
	u := &unstructured.Unstructured{Object: map[string]any{"webhooks": make([]any, 257)}}
	rows := admissionHooks("validatingwebhookconfiguration")(u)
	if len(rows) != 257 || rows[256].Properties["Inspection"] != "Limit reached" || len(rows[256].Actions) == 0 {
		t.Fatal("large webhook configuration silently truncated")
	}
}
