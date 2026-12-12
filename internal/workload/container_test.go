package workload

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/jasperjumelet/kubepqc/internal/evidence"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestImageMetadata(t *testing.T) {
	a := "sha256:" + strings.Repeat("a", 64)
	b := "sha256:" + strings.Repeat("b", 64)
	for _, tc := range []struct{ ref, id, name, digest, source string }{
		{"registry.test:5000/internal/api:latest@" + a, "docker-pullable://mirror.test/api@" + b, "api", b, "image-id"},
		{"team/api@" + a, b, "api", a, "pinned"},
		{"api:1.0", "containerd://" + b, "api", b, "runtime-id"},
		{"app:2", "", "app", "", ""},
		{"app@" + a, "", "app", a, "pinned"},
		{"https://redact-me/path:tag", "https://redact-me@" + b, "", "", ""},
		{"team/redact-me@sha256:abc", "abc", "", "", ""},
		{"api:stable", "docker://" + a + "?redact-me", "api", "", ""},
		{"team/api:release", "team/api@" + b, "api", b, "image-id"},
		{"team/image@" + strings.ToUpper(a), "", "", "", ""},
	} {
		name, digest, source := image(tc.ref, tc.id)
		if name != tc.name || digest != tc.digest || source != tc.source {
			t.Errorf("unexpected image identity for example %q: %q, %q, %q", tc.ref, name, digest, source)
		}
	}
}

func TestPodAndTemplateState(t *testing.T) {
	always := corev1.ContainerRestartPolicyAlways
	p := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "web-x"},
		Spec: corev1.PodSpec{
			Containers:          []corev1.Container{{Name: "api", Image: "private/team/ui:latest"}, {Name: "linkerd-proxy", Image: "proxy"}},
			InitContainers:      []corev1.Container{{Name: "prepare", Image: "init"}, {Name: "agent", Image: "mesh/proxyv2:v1", RestartPolicy: &always}},
			EphemeralContainers: []corev1.EphemeralContainer{{EphemeralContainerCommon: corev1.EphemeralContainerCommon{Name: "debug", Image: "admin"}}},
		},
		Status: corev1.PodStatus{
			ContainerStatuses: []corev1.ContainerStatus{
				{Name: "api", State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}, ImageID: "registry/ui@sha256:" + strings.Repeat("a", 64)},
				{Name: "prepare", ImageID: "sha256:" + strings.Repeat("b", 64)},
			},
			InitContainerStatuses:      []corev1.ContainerStatus{{Name: "prepare", State: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{}}}},
			EphemeralContainerStatuses: []corev1.ContainerStatus{{Name: "debug", State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{}}}},
		},
	}
	in := Inspector{}
	got := in.Pod(p)
	if len(got) != 5 || got[0].Role != "app" || got[0].Status != "running" || got[0].DigestSource != "image-id" || got[0].Pod != "web-x" || got[0].State != evidence.InventoryOnly {
		t.Fatal("missing pod metadata")
	}
	if got[1].Status != "unknown" || got[1].Mesh != "Linkerd" || got[2].Role != "init" || got[2].Status != "terminated" || got[2].Digest != "" {
		t.Fatal("role metadata crossed status groups")
	}
	if got[3].Role != "sidecar" || got[3].Mesh != "Istio" || got[4].Role != "ephemeral" || got[4].Status != "waiting" {
		t.Fatal("lost native sidecar or ephemeral container")
	}
	tmpl := in.Template("deployment", "shop", "web", &p.Spec)
	if tmpl[0].Pod != "" || tmpl[0].Status != "template" || tmpl[0].Digest != "" {
		t.Fatal("projected live status onto a template")
	}
}

func TestConfigAllowsOnlyFixedLabels(t *testing.T) {
	c := corev1.Container{
		Name: "api", Image: "redact-me.example/redact-me/app:redact-me",
		Args: []string{"--tls-min-version=VersionTLS12", "--mtls-mode", "STRICT", "--tls-curves=X25519MLKEM768,redact-me", "--secret=redact-me", "--", "--jwt-algorithm=PS512"},
		Env: []corev1.EnvVar{
			{Name: "JWT_ALGORITHM", Value: "RS256,rs256"},
			{Name: "JWT_ALG", Value: "redact-me ES256"},
			{Name: "MTLS_MODE", Value: "redact-me"},
			{Name: "TOKEN", Value: "redact-me"},
			{Name: "JWT_SIGNING_ALGORITHM", ValueFrom: &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{Key: "redact-me"}}},
			{Name: "SSH_KEX_ALGORITHMS", Value: "curve25519-sha256,redact-me"},
		},
	}
	spec := corev1.PodSpec{Containers: []corev1.Container{c}}
	row := Inspector{}.Template("job", "shop", "app", &spec)[0]
	if row.SSH || row.State != evidence.Configured || !slices.Equal(row.Config, []string{"JWT RS256", "TLS 1.2 minimum", "TLS group X25519MLKEM768", "mTLS required"}) {
		t.Fatalf("incorrect configuration %v", row.Config)
	}
	row = Inspector{SSH: true}.Template("job", "shop", "app", &spec)[0]
	if !row.SSH || !slices.Contains(row.Config, "SSH KEX curve25519-sha256") {
		t.Fatal("missing configured SSH algorithm")
	}
	raw, err := json.Marshal(row)
	if err != nil || strings.Contains(string(raw), "redact-me") {
		t.Fatal("raw workload data escaped projection")
	}
}

func TestSSHPortHintsRequireOptIn(t *testing.T) {
	for _, tc := range []struct {
		name     string
		port     int32
		protocol corev1.Protocol
		want     bool
	}{
		{"web", 22, corev1.ProtocolUDP, false}, {"sftp", 2222, "", true}, {"ssh", 2222, corev1.ProtocolTCP, true}, {"port", 22, corev1.ProtocolTCP, true}, {"ssh-test", 2222, "", false},
	} {
		c := corev1.Container{Name: "web", Ports: []corev1.ContainerPort{{Name: tc.name, ContainerPort: tc.port, Protocol: tc.protocol}}}
		p := &corev1.Pod{Spec: corev1.PodSpec{Containers: []corev1.Container{c}}}
		for _, enabled := range []bool{false, true} {
			got := Inspector{SSH: enabled}.Pod(p)[0]
			if got.SSH != (enabled && tc.want) || got.State != evidence.InventoryOnly {
				t.Fatal("port hint was elevated or not gated")
			}
		}
	}
}

func TestScopedCertificateMounts(t *testing.T) {
	spec := corev1.PodSpec{
		Volumes: []corev1.Volume{
			{Name: "full", VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: "full"}}},
			{Name: "other", VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: "unrelated"}}},
			{Name: "unmounted", VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: "not-mounted"}}},
			{Name: "restricted", VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: "full", Items: []corev1.KeyToPath{{Key: "tls.key", Path: "private"}}}}},
			{Name: "projected", VolumeSource: corev1.VolumeSource{Projected: &corev1.ProjectedVolumeSource{Sources: []corev1.VolumeProjection{
				{Secret: &corev1.SecretProjection{LocalObjectReference: corev1.LocalObjectReference{Name: "chain"}, Items: []corev1.KeyToPath{{Key: "tls.crt", Path: "certs/app.crt"}}}},
				{Secret: &corev1.SecretProjection{LocalObjectReference: corev1.LocalObjectReference{Name: "redact me"}, Items: []corev1.KeyToPath{{Key: "tls.crt", Path: "certs/app.crt"}}}},
				{ClusterTrustBundle: &corev1.ClusterTrustBundleProjection{}},
			}}}},
		},
		Containers: []corev1.Container{
			{Name: "api", VolumeMounts: []corev1.VolumeMount{{Name: "full"}, {Name: "other"}, {Name: "projected", SubPath: "certs"}}},
			{Name: "worker", VolumeMounts: []corev1.VolumeMount{{Name: "projected", SubPath: "other"}, {Name: "full", SubPath: "tls.key"}, {Name: "restricted"}}},
		},
	}
	in := Inspector{HasTLSSecret: func(ns, name string) bool { return ns == "shop" && (name == "full" || name == "not-mounted") }}
	rows := in.Template("job", "shop", "test", &spec)
	if !slices.Equal(rows[0].Secrets, []string{"chain", "full"}) || len(rows[1].Secrets) != 0 {
		t.Fatal("misattributed certificate mounts")
	}
	other := in.Template("job", "different", "test", &spec)
	if !slices.Equal(other[0].Secrets, []string{"chain"}) {
		t.Fatal("TLS secret lookup crossed namespace")
	}
}
