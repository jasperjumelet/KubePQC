package main

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

func TestCertificateRefsPodVolumes(t *testing.T) {
	mounts := func(name string) []corev1.VolumeMount {
		return []corev1.VolumeMount{{Name: name, MountPath: "/redact-me"}}
	}
	direct := func(name string) corev1.Volume {
		return corev1.Volume{Name: name, VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: name}}}
	}
	projection := func(name string) corev1.VolumeProjection {
		return corev1.VolumeProjection{Secret: &corev1.SecretProjection{LocalObjectReference: corev1.LocalObjectReference{Name: name}}}
	}
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "store", Namespace: "shop"},
		Spec: corev1.PodSpec{
			Containers:          []corev1.Container{{Name: "web", VolumeMounts: mounts("server"), Env: []corev1.EnvVar{{Name: "redact-me", Value: "redact-me"}}}},
			InitContainers:      []corev1.Container{{Name: "init", VolumeMounts: mounts("merged")}},
			EphemeralContainers: []corev1.EphemeralContainer{{EphemeralContainerCommon: corev1.EphemeralContainerCommon{VolumeMounts: mounts("debug")}}},
			Volumes: []corev1.Volume{
				direct("server"), direct("unused"), direct("debug"),
				{Name: "merged", VolumeSource: corev1.VolumeSource{Projected: &corev1.ProjectedVolumeSource{Sources: []corev1.VolumeProjection{
					projection("client"), projection("server"),
					{ConfigMap: &corev1.ConfigMapProjection{LocalObjectReference: corev1.LocalObjectReference{Name: "unrelated"}}},
				}}}},
			},
		},
	}
	x := newCertificateRefs()
	x.addPod(pod)
	x.addPod(pod)
	// In isolation even an actively mounted Secret could contain anything.
	if len(x.declared()) != 0 || len(x.consumers("other", "server")) != 0 || len(x.consumers("shop", "unused")) != 0 || len(x.consumers("shop", "unrelated")) != 0 {
		t.Fatal("incorrect Pod association or namespace")
	}
	for _, name := range []string{"client", "server", "debug"} {
		uses := x.consumers("shop", name)
		if !slices.Equal(uses, []certificateUse{{Namespace: "shop", Name: "store", Kind: "pod"}}) {
			t.Errorf("unexpected consumers for %s", name)
		}
		output, err := json.Marshal(uses)
		if err != nil || strings.Contains(string(output), "redact-me") {
			t.Error("unexpected Pod metadata")
		}
	}
}

func TestCertificateRefsIngress(t *testing.T) {
	x := newCertificateRefs()
	ing := &networkingv1.Ingress{
		ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "web"},
		Spec: networkingv1.IngressSpec{
			Rules: []networkingv1.IngressRule{{Host: "unrelated.example"}},
			TLS: []networkingv1.IngressTLS{
				{SecretName: "web", Hosts: []string{"shop.example", "*.shop.example", "shop.example", "192.0.2.1", "redact-me/invalid"}},
				{SecretName: "default"},
				{SecretName: "unset", Hosts: []string{"redact-me/invalid"}},
				{SecretName: "bad/name"}, {Hosts: []string{"no-secret.example"}},
			},
		},
	}
	x.addIngress(ing)
	x.addIngress(ing)
	ing.Namespace = "ops"
	ing.Spec.TLS = ing.Spec.TLS[:1]
	x.addIngress(ing)
	got := x.declared()
	want := []certificateRef{{"ops", "web"}, {"shop", "default"}, {"shop", "unset"}, {"shop", "web"}}
	if !slices.Equal(got, want) {
		t.Fatal("unexpected declarations")
	}
	uses := x.consumers("shop", "web")
	if !slices.Equal(uses, []certificateUse{
		{Kind: "ingress", Namespace: "shop", Name: "web", Host: "*.shop.example"},
		{Kind: "ingress", Namespace: "shop", Name: "web", Host: "shop.example"},
	}) {
		t.Fatal("TLS host mapping, validation or deduplication failed")
	}
	for _, secret := range []string{"default", "unset"} {
		if consumers := x.consumers("shop", secret); len(consumers) != 1 || consumers[0].Host != "" {
			t.Error("expected a hostless declaration")
		}
	}
}

func TestCertificateRefsGateway(t *testing.T) {
	x := newCertificateRefs()
	custom := map[string]any{"name": "custom", "group": "example.org"}
	local := map[string]any{"name": "local", "kind": "Secret", "group": "", "namespace": "shop"}
	tls := func(protocol, mode string, refs ...any) any {
		fields := map[string]any{"certificateRefs": refs}
		if mode != "" {
			fields["mode"] = mode
		}
		return map[string]any{"protocol": protocol, "tls": fields}
	}
	gateway := &unstructured.Unstructured{Object: map[string]any{
		"metadata": map[string]any{"name": "edge", "namespace": "shop"},
		"spec": map[string]any{"listeners": []any{
			tls("HTTPS", "", local, map[string]any{"name": "default-kind"}, map[string]any{"name": "cross", "namespace": "other"}, custom, nil),
			tls("TLS", "Terminate", local, map[string]any{"name": "bad-kind", "kind": "ConfigMap"}, map[string]any{"name": "bad-namespace", "namespace": true}),
			tls("TLS", "Passthrough", map[string]any{"name": "passthr"}),
			tls("HTTP", "", map[string]any{"name": "bad-protocol"}), nil,
		}},
	}}
	x.addGateway(gateway)
	if !slices.Equal(x.declared(), []certificateRef{{"shop", "default-kind"}, {"shop", "local"}}) {
		t.Fatal("unexpected gateway association")
	}
	if !slices.Equal(x.consumers("shop", "local"), []certificateUse{{Kind: "gateway", Namespace: "shop", Name: "edge"}}) {
		t.Fatal("duplicate or incorrect gateway")
	}
}

func TestCertificateRefsManager(t *testing.T) {
	x := newCertificateRefs()
	status := map[string]any{
		"notAfter": "2030-10-12T23:59:59Z", "renewalTime": "2030-09-12T23:59:59+01:00",
		"conditions": []any{
			map[string]any{"type": "Ready", "status": "False", "observedGeneration": int64(1)},
			map[string]any{"type": "Ready", "status": "True", "observedGeneration": int64(2), "message": "redact-me"},
		},
	}
	certificate := &unstructured.Unstructured{Object: map[string]any{
		"metadata": map[string]any{"name": "issuer-managed", "namespace": "shop", "generation": int64(2)},
		"spec":     map[string]any{"secretName": "chain"},
		"status":   status,
	}}
	x.addCertificate(certificate)
	x.addCertificate(certificate)
	if !slices.Equal(x.declared(), []certificateRef{{"shop", "chain"}}) {
		t.Fatal("missing certificate association")
	}
	uses := x.consumers("shop", "chain")
	if len(uses) != 1 || uses[0].Kind != "certificate" || uses[0].Ready != "True" || uses[0].RenewalTime == nil || uses[0].NotAfter == nil ||
		uses[0].RenewalTime.Format(time.RFC3339) != "2030-09-12T22:59:59Z" || uses[0].NotAfter.Format(time.RFC3339) != "2030-10-12T23:59:59Z" {
		t.Fatal("invalid Ready, expiry or renewal projection")
	}
	certificate.SetGeneration(3)
	secret, ready := x.addCertificate(certificate)
	got := x.consumers("shop", "chain")[0]
	if secret != "chain" || ready != "" || got.Ready != "" || got.NotAfter != nil || got.RenewalTime != nil {
		t.Fatal("stale cert-manager status attached to new declaration")
	}
	certificate.Object["spec"] = map[string]any{"secretName": "invalid name"}
	if name, _ := x.addCertificate(certificate); name != "" {
		t.Fatal("unsafe name in report")
	}
	certificate.Object["spec"] = map[string]any{"secretName": "chain"}
	status["conditions"] = []any{map[string]any{"type": "Ready", "status": "redact-me"}}
	status["notAfter"] = "redact-me"
	status["renewalTime"] = "9999-12-31T23:58:00-03:00"
	x.addCertificate(certificate)
	sanitized, err := json.Marshal(x.consumers("shop", "chain"))
	if err != nil || string(sanitized) != `[{"kind":"certificate","namespace":"shop","name":"issuer-managed"}]` {
		t.Fatal("invalid status data surfaced")
	}
}
