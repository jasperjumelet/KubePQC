package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

func TestFirstCertificateParsesPEM(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}, &x509.Certificate{SerialNumber: big.NewInt(1)}, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := firstCertificate(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	if err != nil {
		t.Fatal(err)
	}
	if cert.Subject.CommonName != "test" {
		t.Fatalf("got %q", cert.Subject.CommonName)
	}
}

func TestEvaluatePQCTransportPolicy(t *testing.T) {
	policy := unstructured.Unstructured{Object: map[string]interface{}{
		"metadata": map[string]interface{}{"namespace": "payments", "generation": int64(3)},
		"spec":     map[string]interface{}{},
	}}
	hybrid, classical, tls12 := true, false, false
	status := evaluatePQCTransportPolicy(policy, []finding{{
		Target: "payments.example:443", Source: "ingress/payments/public", HybridKEXSupported: &hybrid,
		ClassicalKEXFallback: &classical, TLS12Fallback: &tls12,
	}}, time.Now())
	if status["phase"] != "Compliant" || status["checkedTargets"] != int64(1) {
		t.Fatalf("unexpected status: %#v", status)
	}

	classical = true
	status = evaluatePQCTransportPolicy(policy, []finding{{
		Target: "payments.example:443", Source: "ingress/payments/public", HybridKEXSupported: &hybrid,
		ClassicalKEXFallback: &classical, TLS12Fallback: &tls12,
	}}, time.Now())
	if status["phase"] != "NonCompliant" {
		t.Fatalf("unexpected status: %#v", status)
	}

	status = evaluatePQCTransportPolicy(policy, []finding{{
		Target: "payments.example:443", Source: "ingress/payments/public",
	}}, time.Now())
	if status["phase"] != "Unknown" {
		t.Fatalf("unexpected status: %#v", status)
	}
}

func TestBuildReport(t *testing.T) {
	r := buildReport([]finding{{Classification: hybridReady}, {Classification: quantumVulnerable}})
	if r.Score != 37 || r.Summary.HybridReady != 1 || r.Summary.QuantumVulnerable != 1 {
		t.Fatalf("unexpected report: %#v", r)
	}
}

func TestLoadTrustedRoots(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
	}, &x509.Certificate{SerialNumber: big.NewInt(2), IsCA: true, BasicConstraintsValid: true}, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	path := t.TempDir() + "/ca.pem"
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := loadTrustedRoots(path); err != nil {
		t.Fatal(err)
	}
	if trustedRoots == nil {
		t.Fatal("trusted roots were not set")
	}
	if err := loadTrustedRoots(""); err != nil {
		t.Fatal(err)
	}
}

func TestEvaluateLiveClassifiesHybridRequired(t *testing.T) {
	cert := &x509.Certificate{NotAfter: time.Now().Add(time.Hour), PublicKeyAlgorithm: x509.RSA, SignatureAlgorithm: x509.SHA256WithRSA}
	class, _, reasons := evaluateLive(cert, 2048, tls.VersionTLS13, true, false, false, nil, false)
	if class != hybridRequired {
		t.Fatalf("got %q, want %q", class, hybridRequired)
	}
	if len(reasons) == 0 || reasons[len(reasons)-1] == "" {
		t.Fatalf("expected strictness evidence, got %#v", reasons)
	}
}

func TestCertificateReadyCondition(t *testing.T) {
	object := map[string]interface{}{"status": map[string]interface{}{"conditions": []interface{}{
		map[string]interface{}{"type": "Issuing", "status": "False"},
		map[string]interface{}{"type": "Ready", "status": "True"},
	}}}
	if got := certificateReadyCondition(object); got != "True" {
		t.Fatalf("got %q", got)
	}
}

func TestCiliumPolicyRequiresAuthentication(t *testing.T) {
	policy := map[string]interface{}{"spec": map[string]interface{}{"ingress": []interface{}{
		map[string]interface{}{"authentication": map[string]interface{}{"mode": "required"}},
	}}}
	if !ciliumPolicyRequiresAuthentication(policy) {
		t.Fatal("expected required Cilium authentication policy to be detected")
	}
	if ciliumPolicyRequiresAuthentication(map[string]interface{}{"spec": map[string]interface{}{"egress": []interface{}{
		map[string]interface{}{"authentication": map[string]interface{}{"mode": "disabled"}},
	}}}) {
		t.Fatal("did not expect disabled authentication to be detected")
	}
}
