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

func TestWorkloadSourceBoundaries(t *testing.T) {
	var cluster, scoped []string
	for _, s := range WorkloadSources() {
		if s.Cluster {
			cluster = append(cluster, s.Resource)
			continue
		}
		scoped = append(scoped, s.Group+"/"+s.Resource)
		spec := map[string]any{"containers": []any{map[string]any{"name": "app", "image": "private.invalid/repo/app:tag", "args": []any{"--tls-min-version=VersionTLS13"}}}}
		template := map[string]any{"template": map[string]any{"spec": spec}}
		if s.Resource == "cronjobs" {
			template = map[string]any{"jobTemplate": map[string]any{"spec": template}}
		}
		obj := &unstructured.Unstructured{Object: map[string]any{"spec": template}}
		obj.SetName("worker")
		obj.SetNamespace("dev")
		rows := s.Inspect(obj)
		if len(rows) != 1 || rows[0].Kind+"s" != s.Resource || rows[0].Namespace != "dev" || rows[0].Name != "worker" || rows[0].Component != "app" || rows[0].Properties["Minimum TLS version"] != "TLS 1.3" || rows[0].Properties["Runtime image digest"] != "" {
			t.Fatalf("invalid template handling for %s", s.Resource)
		}
		delete(obj.Object, "spec")
		missing := s.Inspect(obj)
		if len(missing) != 1 || len(missing[0].Actions) != 1 || missing[0].State != "inventory" {
			t.Error("empty template disappeared")
		}
	}
	if !slices.Equal(cluster, []string{"nodes", "namespaces"}) || !slices.Equal(scoped, []string{"/replicationcontrollers", "apps/deployments", "apps/replicasets", "apps/statefulsets", "apps/daemonsets", "batch/jobs", "batch/cronjobs"}) {
		t.Fatalf("unexpected RBAC scope: %v %v", cluster, scoped)
	}
}

func TestNodeAndNamespaceEvidence(t *testing.T) {
	obj := &unstructured.Unstructured{Object: map[string]any{"status": map[string]any{"nodeInfo": map[string]any{"osImage": "Debian GNU/Linux 12 (bookworm)", "kernelVersion": "6.8.1-generic", "containerRuntimeVersion": "containerd://2.3.4", "machineID": "REDACT", "architecture": "REDACT://ignore"}}}}
	obj.SetName("node-a")
	if nodeRecords(obj)[0].Properties["Role labels"] != "Unspecified" {
		t.Fatal("unlabelled node was assigned a role")
	}
	obj.SetLabels(map[string]string{"node-role.kubernetes.io/worker": "", "node-role.kubernetes.io/control-plane": ""})
	node := nodeRecords(obj)[0]
	if node.State != "inventory" || node.Namespace != "" || node.Properties["Role labels"] != "control-plane, worker" || node.Properties["Runtime"] != "containerd 2.3.4" || node.Properties["OS image"] != "Debian GNU/Linux 12 (bookworm)" || node.Properties["Kernel version"] != "6.8.1-generic" || len(node.Algorithms) != 0 {
		t.Fatal("wrong node inventory")
	}
	raw, _ := json.Marshal(node)
	if strings.Contains(string(raw), "REDACT") {
		t.Fatal("non-inventory node metadata leaked")
	}
	ns := &unstructured.Unstructured{}
	ns.SetName("empty")
	if item := namespaceRecords(ns)[0]; item.Namespace != "empty" || item.State != "inventory" {
		t.Fatal("empty namespace lost")
	}
	ns.SetAnnotations(map[string]string{"linkerd.io/inject": "enabled"})
	ns.SetLabels(map[string]string{"istio.io/dataplane-mode": "ambient"})
	if item := namespaceRecords(ns)[0]; item.State != "configured" || item.Properties["Istio dataplane"] != "ambient" || item.Properties["Linkerd injection"] != "enabled" || len(item.Algorithms) > 0 {
		t.Fatal("mesh flags misrepresented")
	}
}

func TestPodContainerIdentityAndRedaction(t *testing.T) {
	pinned := "sha256:" + strings.Repeat("a", 64)
	pulled := "sha256:" + strings.Repeat("b", 64)
	always := corev1.ContainerRestartPolicyAlways
	owner := true
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: "dev", OwnerReferences: []metav1.OwnerReference{{Controller: &owner, Kind: "ReplicaSet", Name: "api-controller"}}},
		Spec: corev1.PodSpec{NodeName: "node-a", ServiceAccountName: "api-sa",
			Containers: []corev1.Container{{
				Name: "api", Image: "REDACT.invalid/REDACT/kube-apiserver:REDACT@" + pinned,
				Command:      []string{"kube-apiserver", "--etcd-servers=https://REDACT", "--service-account-signing-key-file=/REDACT"},
				Args:         []string{"--tls-cipher-suites=TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "--oidc-signing-algs", "RS256", "--tls-curve-preferences=X25519MLKEM768", "--password=REDACT-SLH-DSA", "--tls-min-version=VersionTLS12", "--", "--enable-ipsec=true"},
				Env:          []corev1.EnvVar{{Name: "OPENSSL_CONF", Value: "/REDACT"}, {Name: "PASSWORD", Value: "REDACT-ML-DSA-65"}},
				VolumeMounts: []corev1.VolumeMount{{Name: "trust", MountPath: "/REDACT"}},
			}},
			InitContainers:      []corev1.Container{{Name: "init"}, {Name: "istio-proxy", RestartPolicy: &always}},
			EphemeralContainers: []corev1.EphemeralContainer{{EphemeralContainerCommon: corev1.EphemeralContainerCommon{Name: "diag"}}},
			Volumes:             []corev1.Volume{{Name: "trust", VolumeSource: corev1.VolumeSource{Projected: &corev1.ProjectedVolumeSource{Sources: []corev1.VolumeProjection{{ServiceAccountToken: &corev1.ServiceAccountTokenProjection{Path: "REDACT"}}}}}}},
		},
		Status: corev1.PodStatus{ContainerStatuses: []corev1.ContainerStatus{{Name: "api", ImageID: "docker-pullable://REDACT/api@" + pulled}}, InitContainerStatuses: []corev1.ContainerStatus{{Name: "init", ImageID: "REDACT"}}},
	}
	rows := PodRecords(pod)
	if len(rows) != 4 {
		t.Fatalf("expected four containers, got %d", len(rows))
	}
	for i, role := range []string{"regular", "init", "native sidecar", "ephemeral"} {
		p := rows[i].Properties
		if p["Container type"] != role || p["Controller"] != "ReplicaSet api-controller" || p["Node"] != "node-a" || p["Service account"] != "api-sa" {
			t.Errorf("invalid association for %s", role)
		}
		if i > 0 && (rows[i].State != "inventory" || p["Service account token"] != "" || p["Runtime image digest"] != "" || len(rows[i].Algorithms) != 0) {
			t.Errorf("cross-container evidence on %s", role)
		}
	}
	p := rows[0].Properties
	if rows[0].State != "configured" || p["Service account token"] != "projected" || p["Runtime image digest"] != pulled || p["Pinned image digest"] != pinned || p["enable-ipsec"] != "" || p["etcd HTTPS endpoint"] != "configured" || rows[2].Properties["Component hint"] != "Istio proxy" {
		t.Fatal("missing or ambiguous evidence")
	}
	for _, want := range []string{"RSA", "AES-128", "RS256", "X25519ML-KEM-768"} {
		if !slices.Contains(rows[0].Algorithms, want) {
			t.Errorf("missing configured %s: %v", want, rows[0].Algorithms)
		}
	}
	raw, _ := json.Marshal(rows)
	for _, forbidden := range []string{"REDACT", "ML-DSA", "SLH-DSA", "://"} {
		if strings.Contains(string(raw), forbidden) {
			t.Error("sensitive source content or false positive")
		}
	}
}

func TestWorkloadAvoidWeakTLSFalsePositives(t *testing.T) {
	pod := &corev1.Pod{Spec: corev1.PodSpec{Containers: []corev1.Container{
		{Name: "app", Args: []string{"--kubelet-insecure-tls=false", "--enable-wireguard=false", "--tls-min-version=invalid"}},
		{Name: "agent", Args: []string{"--kubelet-insecure-tls=true", "--etcd-servers=http://example.invalid", "--tls-min-version=VersionTLS11"}},
	}}}
	rows := PodRecords(pod)
	if len(rows[0].Actions) > 0 || rows[0].Properties["enable-wireguard"] != "false" || len(rows[1].Actions) != 3 {
		t.Fatal("explicit negative flags or legacy settings mishandled")
	}
}

func TestWorkloadBooleanFlags(t *testing.T) {
	keys := []string{"kubelet-insecure-tls", "enable-wireguard", "enable-ipsec", "enable-node-encryption", "client-cert-auth", "peer-client-cert-auth"}
	var bare, disabled []string
	for _, key := range keys {
		bare = append(bare, "--"+key)
		disabled = append(disabled, "--"+key+"=false")
	}
	rows := PodRecords(&corev1.Pod{Spec: corev1.PodSpec{Containers: []corev1.Container{
		{Name: "bare", Args: bare},
		{Name: "disabled", Command: disabled},
		{Name: "invalid", Args: []string{"--unknown", "--tls-min-version", "--client-cert-auth=", "--enable-ipsec=invalid", "--kubelet-insecure-tls="}},
		{Name: "last", Args: []string{"--kubelet-insecure-tls"}},
	}}})
	for _, key := range keys {
		if rows[0].Properties[key] != "true" || rows[1].Properties[key] != "false" {
			t.Errorf("wrong boolean evidence for %s", key)
		}
	}
	if rows[2].State != "inventory" || len(rows[2].Actions) > 0 {
		t.Error("an invalid value or unknown flag was treated as enabled")
	}
	if len(rows[0].Actions) != 1 || len(rows[1].Actions) != 0 || len(rows[3].Actions) != 1 {
		t.Error("kubelet verification warning did not follow actual boolean setting")
	}
}

func TestWorkloadApplicationSettings(t *testing.T) {
	pod := &corev1.Pod{Spec: corev1.PodSpec{Containers: []corev1.Container{
		{Name: "app", Args: []string{"--key-wrap-algorithm=RSA-OAEP", "--tls-provider=oqsprovider"},
			Env: []corev1.EnvVar{{Name: "ENCRYPTION_ALGORITHM", Value: "AES-256-GCM"}, {Name: "TLS_GROUP", Value: "X25519MLKEM768"},
				{Name: "PGSSLMODE", Value: "prefer"}, {Name: "NODE_TLS_REJECT_UNAUTHORIZED", Value: "0"}, {Name: "AWS_KMS_KEY_ID", Value: "REDACT"},
				{Name: "OPENSSL_MODULES", Value: "/REDACT"}}},
		{Name: "other", Env: []corev1.EnvVar{{Name: "PGSSLMODE", Value: "verify-full"}, {Name: "VAULT_SKIP_VERIFY", Value: "false"},
			{Name: "ENCRYPTION_ALGORITHM", Value: "REDACT-ML-DSA-65"}, {Name: "JWT_ALGORITHM", ValueFrom: &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{Key: "REDACT"}}},
			{Name: "TLS_PROVIDER", Value: "REDACT"}, {Name: "PRIVATE", Value: "SLH-DSA"}}},
	}}}
	rows := PodRecords(pod)
	if len(rows[0].Actions) != 2 || rows[0].Properties["Provider hint"] != "oqsprovider" || rows[0].Properties["KMS key"] != "environment reference" || rows[0].State != "configured" {
		t.Error("missing scoped application settings")
	}
	for _, algorithm := range []string{"AES-256", "RSA-OAEP", "X25519ML-KEM-768"} {
		if !slices.Contains(rows[0].Algorithms, algorithm) {
			t.Errorf("missing application algorithm %s", algorithm)
		}
	}
	if len(rows[1].Algorithms) != 0 || len(rows[1].Actions) != 0 {
		t.Error("false claim from ignored settings")
	}
	raw, _ := json.Marshal(rows)
	if strings.Contains(string(raw), "REDACT") {
		t.Error("sensitive settings exported")
	}
}

func TestWorkloadDataProtectionSettings(t *testing.T) {
	pod := &corev1.Pod{Spec: corev1.PodSpec{Containers: []corev1.Container{
		{Name: "app", Args: []string{"--key-wrap-algorithm=ECDH-ES+A256KW", "--kdf-algorithm=PBKDF2-HMAC-SHA256", "--crypto-provider=openssl"},
			Env: []corev1.EnvVar{{Name: "HASH_ALGORITHM", Value: "SHA3-512"}, {Name: "KMS_PROVIDER", Value: "aws-kms"},
				{Name: "DEK_ID", Value: "REDACT"}, {Name: "KEY_ENCRYPTION_KEY_ID", Value: "REDACT"},
				{Name: "ENVELOPE_ENCRYPTION_ENABLED", Value: "true"}, {Name: "KAFKA_SECURITY_PROTOCOL", Value: "SASL_PLAINTEXT"}}},
		{Name: "other", Env: []corev1.EnvVar{{Name: "HASH_ALGORITHM", Value: "REDACT-SHA256"}, {Name: "KDF_ALGORITHM", Value: "PBKDF2-REDACT"},
			{Name: "KEY_WRAP_ALGORITHM", Value: "REDACT-ECDH-ES+A128KW"}, {Name: "KAFKA_SECURITY_PROTOCOL", Value: "SASL_SSL"}}},
	}}}
	rows := PodRecords(pod)
	props := rows[0].Properties
	if props["Key wrapping"] != "AES-KW" || props["Provider hint"] != "aws-kms, openssl" || props["Envelope encryption"] != "true" || props["Key encryption key"] == "" || props["Data encryption key"] == "" || len(rows[0].Actions) != 1 {
		t.Error("missing application or transport settings")
	}
	for _, algorithm := range []string{"AES-256", "ECDH", "PBKDF2", "HMAC", "SHA-256", "SHA3-512"} {
		if !slices.Contains(rows[0].Algorithms, algorithm) {
			t.Errorf("missing algorithm %s", algorithm)
		}
	}
	raw, _ := json.Marshal(rows)
	if len(rows[1].Algorithms) != 0 || len(rows[1].Actions) != 0 || strings.Contains(string(raw), "REDACT") {
		t.Error("false claim or leak from ignored settings")
	}
}
