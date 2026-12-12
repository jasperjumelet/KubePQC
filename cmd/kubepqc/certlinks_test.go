package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/jasperjumelet/kubepqc/internal/certinventory"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func certificateLinkRefs(host string) *certificateRefs {
	refs := newCertificateRefs()
	refs.addIngress(&networkingv1.Ingress{
		ObjectMeta: metav1.ObjectMeta{Name: "edge", Namespace: "shop"},
		Spec:       networkingv1.IngressSpec{TLS: []networkingv1.IngressTLS{{SecretName: "web", Hosts: []string{host}}}},
	})
	return refs
}

func TestLinkCertificatesExactIngressLeaf(t *testing.T) {
	const host, route, target = "app.example", "ingress/shop/edge", "app.example:443"
	active, renewed := strings.Repeat("a", 64), strings.Repeat("b", 64)
	key := strings.Repeat("c", 64)
	for _, tc := range []struct {
		name, declared, source, target, version, leaf, want string
	}{
		{"same leaf", host, route, target, "TLS 1.3", active, "match"},
		{"case independent", host, route, "APP.EXAMPLE:443", "TLS 1.2", active, "match"},
		{"same key reissued", host, route, target, "TLS 1.3", renewed, "different"},
		{"different hostname", host, route, "other.example:443", "TLS 1.3", active, "unknown"},
		{"different namespace", host, "ingress/other/edge", target, "TLS 1.3", active, "unknown"},
		{"different ingress", host, "ingress/shop/other", target, "TLS 1.3", active, "unknown"},
		{"service with same name", host, "service/shop/edge", target, "TLS 1.3", active, "unknown"},
		{"different port", host, route, "app.example:8443", "TLS 1.3", active, "unknown"},
		{"invalid target", host, route, host, "TLS 1.3", active, "unknown"},
		{"unconfirmed handshake", host, route, target, "", active, "unknown"},
		{"missing fingerprint", host, route, target, "TLS 1.3", "", "unknown"},
		{"wildcard cannot imply host", "*.example", route, target, "TLS 1.3", active, "unknown"},
		{"no declared host", "", route, target, "TLS 1.3", active, "unknown"},
		{"empty target host", "", route, ":443", "TLS 1.3", active, "unknown"},
		{"literal wildcard target", "*.example", route, "*.example:443", "TLS 1.3", active, "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Identical public key, and the same certificate elsewhere in the
			// chain, cannot stand in for the fingerprint at position zero.
			first := certinventory.ChainEntry{Fingerprint: active, SPKISHA256: key}
			probe := finding{Source: tc.source, Target: tc.target, TLSVersion: tc.version, CertificateChain: []certinventory.ChainEntry{{Fingerprint: tc.leaf, SPKISHA256: key}, first}}
			secret := finding{Source: "tls-secret", Target: "secret/shop/web", CertificateChain: []certinventory.ChainEntry{first}}
			found := []finding{secret, probe}
			refs := certificateLinkRefs(tc.declared)
			gaps := linkCertificates(found, refs, dashboardConfig{Scan: scanConfig{IncludeSecrets: true}}, nil)
			if len(gaps) != 0 || len(found[0].CertificateUses) != 1 || len(found[1].CertificateUses) != 0 {
				t.Fatal("wrong number of links or gaps")
			}
			use := found[0].CertificateUses[0]
			expectedID := tc.leaf
			if tc.want == "unknown" {
				expectedID = ""
			}
			if use.Host != tc.declared || use.Served != tc.want || use.ServedFingerprint != expectedID {
				t.Errorf("wrong certificate comparison: got %q, want %q", use.Served, tc.want)
			}
		})
	}
}

func TestLinkCertificatesMalformedSecret(t *testing.T) {
	refs := certificateLinkRefs("app.example")
	malformed := inspectSecret(corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "shop"},
		Type:       corev1.SecretTypeTLS,
		Data:       map[string][]byte{corev1.TLSCertKey: []byte("redact-me"), corev1.TLSPrivateKeyKey: []byte("redact-me")},
	})
	probe := finding{Source: "ingress/shop/edge", Target: "app.example:443", TLSVersion: "TLS 1.3", CertificateChain: []certinventory.ChainEntry{{Fingerprint: strings.Repeat("a", 64)}}}
	found := []finding{probe, malformed}
	gaps := linkCertificates(found, refs, dashboardConfig{Scan: scanConfig{IncludeSecrets: true}}, nil)
	if len(gaps) != 0 || !found[1].CertificateIncomplete || len(found[1].CertificateUses) != 1 {
		t.Fatal("a malformed, present Secret still has a configured consumer")
	}
	if link := found[1].CertificateUses[0]; link.Served != "unknown" || link.ServedFingerprint != "" {
		t.Fatal("malformed Secret used to assert a certificate comparison")
	}
	output, err := json.Marshal(found)
	if err != nil || strings.Contains(string(output), "redact-me") {
		t.Fatal("unexpected Secret data in report")
	}
}

func TestLinkCertificatesCoverageGaps(t *testing.T) {
	refs := certificateLinkRefs("app.example")
	refs.addPod(&corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "worker"},
		Spec: corev1.PodSpec{
			Volumes: []corev1.Volume{
				{Name: "identity", VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: "web"}}},
				{Name: "config", VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: "unrelated"}}},
			},
			Containers: []corev1.Container{{VolumeMounts: []corev1.VolumeMount{{Name: "identity"}, {Name: "config"}}}},
		},
	})
	for _, tc := range []struct {
		name       string
		enabled    bool
		namespaces []string
		issues     []scanIssue
		want       string
	}{
		{"disabled", false, nil, nil, "outside-scope"},
		{"unselected namespace", true, []string{"other"}, []scanIssue{{Resource: "secrets", Namespace: "other"}}, "outside-scope"},
		{"secret absent in selected namespace", true, []string{"shop"}, nil, "not-listed"},
		{"all namespaces", true, nil, nil, "not-listed"},
		{"denied namespace", true, []string{"shop"}, []scanIssue{{Resource: "secrets", Namespace: "shop"}}, "list-failed"},
		{"denied full list", true, nil, []scanIssue{{Resource: "secrets"}}, "list-failed"},
		{"unrelated failures", true, nil, []scanIssue{{Resource: "secrets", Namespace: "other"}, {Resource: "pods", Namespace: "shop"}}, "not-listed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := dashboardConfig{Scan: scanConfig{IncludeSecrets: tc.enabled}, SecretNamespaces: tc.namespaces}
			// The same Secret name in a different namespace cannot close the gap.
			found := []finding{{Source: "tls-secret", Target: "secret/other/web"}}
			gaps := linkCertificates(found, refs, cfg, tc.issues)
			if len(gaps) != 1 || gaps[0].Name != "web" || gaps[0].Namespace != "shop" || gaps[0].Reason != tc.want {
				t.Fatalf("expected one shop/web gap with reason %q", tc.want)
			}
			uses := gaps[0].Uses
			if len(uses) != 2 || uses[0].Kind != "ingress" || uses[1].Kind != "pod" || len(found[0].CertificateUses) != 0 {
				t.Fatal("missing or cross-namespace consumers")
			}
		})
	}
	// A mounted Secret warrants an association once known to be TLS, even
	// when it wasn't declared as an Ingress or managed certificate.
	found := []finding{{Source: "tls-secret", Target: "secret/shop/unrelated"}}
	linkCertificates(found, refs, dashboardConfig{Scan: scanConfig{IncludeSecrets: true}}, nil)
	if uses := found[0].CertificateUses; len(uses) != 1 || uses[0].Kind != "pod" || uses[0].Name != "worker" || uses[0].Served != "" {
		t.Fatal("missing Pod-only association or inferred live usage")
	}
}
