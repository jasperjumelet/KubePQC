package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jasperjumelet/kubepqc/internal/assessment"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

func TestValidateScanFlags(t *testing.T) {
	for _, tc := range []struct {
		concurrency, retries    int
		timeout, interval       time.Duration
		serve                   bool
		domain, namespace, want string
	}{
		{0, 1, time.Second, 0, false, "cluster.local", "", "--max-concurrency"},
		{1, 6, time.Second, 0, false, "cluster.local", "", "--retry-attempts"},
		{1, 1, 0, 0, false, "cluster.local", "", "--timeout"},
		{1, 1, time.Second, 0, true, "cluster.local", "", "--scan-interval"},
		{1, 1, time.Second, 0, false, "BAD", "", "--cluster-domain"},
		{1, 1, time.Second, 0, false, "cluster.local", "BAD", "--namespace"},
		{1, 0, time.Second, 0, false, "cluster.local", "", ""},
		{128, 5, time.Minute, time.Second, true, "cluster.local", "default", ""},
	} {
		err := validateScanFlags(tc.concurrency, tc.retries, tc.timeout, tc.interval, tc.serve, tc.domain, tc.namespace)
		if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.HasPrefix(err.Error(), tc.want+" ")) {
			t.Errorf("expected flag %q, got %v", tc.want, err)
		}
	}
}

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

func TestInspectSecretRecordsIndependentCertificateInventory(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(7),
		Subject:      pkix.Name{CommonName: "workload.default.svc"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}, &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "workload.default.svc"}}, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	finding := inspectSecret(corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "workload-tls"},
		Data:       map[string][]byte{corev1.TLSCertKey: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})},
	})
	if finding.CertificatePublicKeyAlgorithm != "RSA" || finding.CertificatePublicKeyStatus != "classical" || finding.CertificateSignatureAlgorithm != "SHA256-RSA" || finding.CertificateSignatureStatus != "classical" {
		t.Fatalf("unexpected algorithm inventory: %#v", finding)
	}
	if finding.CertificatePublicKeyOID != "1.2.840.113549.1.1.1" || finding.CertificateSignatureOID != "1.2.840.113549.1.1.11" {
		t.Fatalf("unexpected OIDs: %#v", finding)
	}
	if finding.CertificatePublicKeyRecognition != "recognized" || finding.CertificateSignatureRecognition != "recognized" || finding.CertificatePublicKeyX509Support != "supported" || finding.CertificateSignatureX509Support != "supported" {
		t.Fatalf("unexpected certificate recognition or X.509 support: %#v", finding)
	}
	if finding.CertificatePublicKeyNISTStandards != nil || finding.CertificateSignatureNISTStandards != nil {
		t.Fatalf("classical certificate has NIST PQC mappings: %#v", finding)
	}
	if finding.CertificateIssuer == "" || finding.CertificateSubject != "CN=workload.default.svc" || finding.CertificateNotBefore == nil || finding.CertificateExpiresAt == nil {
		t.Fatalf("missing identity or validity inventory: %#v", finding)
	}
	if finding.CertificateChainAssessment == nil || finding.CertificateChainAssessment.Posture != assessment.CertificateChainClassical || finding.CertificateChainAssessment.TrustValidation != assessment.TrustNotAssessed {
		t.Fatalf("unexpected chain assessment: %#v", finding.CertificateChainAssessment)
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
	truth := true
	falsehood := false
	r := buildReport([]finding{
		{Source: "ingress/default/edge", Classification: hybridReady, HybridKEXSupported: &truth, ClassicalKEXFallback: &truth, TLS12Fallback: &falsehood},
		{Source: "service/default/api", Classification: quantumVulnerable, HybridKEXSupported: &falsehood, ClassicalKEXFallback: &truth, TLS12Fallback: &truth},
		{Source: "tls-secret", Classification: quantumVulnerable},
	})
	if r.SchemaVersion != "v1alpha1" || r.EvidenceVersion != "v1alpha1" || r.NISTCatalogVersion == "" || r.Score == nil || *r.Score != 37 || r.Readiness.EligiblePaths != 2 || r.Readiness.AssessedPaths != 2 || r.Readiness.CoveragePercent != 100 || r.Summary.HybridReady != 1 || r.Summary.QuantumVulnerable != 2 {
		t.Fatalf("unexpected report: %#v", r)
	}
	for _, finding := range r.Findings {
		if finding.Classification == hybridReady {
			if got := finding.HybridKEXNISTStandards; len(got) != 1 || got[0].ID != "FIPS-203" {
				t.Fatalf("hybrid standards = %#v", got)
			}
		}
	}
}

func TestBuildReportAddsNormalizedEvidence(t *testing.T) {
	hybrid, fallback, tls12 := true, false, false
	r := buildReport([]finding{{
		Target: "api.default.svc.cluster.local:443", Source: "service/default/api",
		Classification: hybridRequired, TLSVersion: "TLS 1.3", HybridProbeGroup: "X25519MLKEM768", HybridKEXSupported: &hybrid,
		ClassicalKEXFallback: &fallback, TLS12Fallback: &tls12,
	}})
	got := r.Findings[0].Evidence
	if len(got) != 2 || got[0].Asset.Kind != "service" || got[0].Asset.Namespace != "default" || got[0].Asset.Name != "api" || got[0].State != "negotiated" || got[0].Confidence != "high" || got[0].ObservedAt.IsZero() || got[1].State != "advertised" || got[1].Description != "Forced X25519MLKEM768 handshake accepted" {
		t.Fatalf("unexpected normalized evidence: %#v", got)
	}
}

func TestBuildReportDoesNotRateInventoryOrUnassessedPaths(t *testing.T) {
	r := buildReport([]finding{
		{Source: "tls-secret", Classification: quantumVulnerable},
		{Source: "cert-manager", Classification: managedCertificate},
		{Source: "service/default/api", Classification: unknown},
	})
	if r.Score != nil {
		t.Fatalf("score = %d, want nil", *r.Score)
	}
	if r.Readiness.EligiblePaths != 1 || r.Readiness.AssessedPaths != 0 || r.Readiness.UnassessedPaths != 1 || r.Readiness.CoveragePercent != 0 {
		t.Fatalf("unexpected readiness: %#v", r.Readiness)
	}
}

func TestBuildReportCountsPartialCoverage(t *testing.T) {
	truth := true
	falsehood := false
	r := buildReport([]finding{
		{Source: "explicit-endpoint", Classification: hybridRequired, HybridKEXSupported: &truth, ClassicalKEXFallback: &falsehood, TLS12Fallback: &falsehood},
		{Source: "ingress/default/edge", Classification: unknown},
	})
	if r.Score == nil || *r.Score != 100 || r.Readiness.CoveragePercent != 50 || r.Readiness.UnassessedPaths != 1 {
		t.Fatalf("unexpected readiness: %#v, score: %#v", r.Readiness, r.Score)
	}
}

func TestReadinessMetricIsOmittedWhenUnrated(t *testing.T) {
	recorder := httptest.NewRecorder()
	writeMetrics(recorder, buildReport([]finding{{Source: "tls-secret", Classification: quantumVulnerable}}))
	output := recorder.Body.String()
	if strings.Contains(output, "kubepqc_readiness_score 0") {
		t.Fatalf("unrated report must not publish a zero score: %s", output)
	}
	if !strings.Contains(output, "kubepqc_readiness_eligible_paths 0") {
		t.Fatalf("missing readiness scope metric: %s", output)
	}
}

func TestIsLikelyTLSPort(t *testing.T) {
	service := corev1.Service{}
	for _, test := range []struct {
		name string
		port corev1.ServicePort
		want bool
	}{
		{name: "conventional HTTPS", port: corev1.ServicePort{Port: 443}, want: true},
		{name: "TLS name", port: corev1.ServicePort{Port: 15012, Name: "tls-xds"}, want: true},
		{name: "metrics", port: corev1.ServicePort{Port: 8082, Name: "metrics"}, want: false},
		{name: "database", port: corev1.ServicePort{Port: 6379, Name: "redis"}, want: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := isLikelyTLSPort(service, test.port); got != test.want {
				t.Fatalf("isLikelyTLSPort(%#v) = %t, want %t", test.port, got, test.want)
			}
		})
	}
	annotated := corev1.Service{ObjectMeta: metav1.ObjectMeta{Annotations: map[string]string{tlsPortsAnnotation: "8444, 10443"}}}
	if !isLikelyTLSPort(annotated, corev1.ServicePort{Port: 8444}) {
		t.Fatal("annotated non-standard TLS port was not selected")
	}
}

func TestMergeInventoryFindingsByPod(t *testing.T) {
	findings := mergeInventoryFindings([]finding{
		{Target: "pod/default/api (10.0.0.1)", Source: "pod/default/api", Classification: unknown, OpenPorts: []int{8443, 8080}},
		{Target: "pod/default/api (10.0.0.2)", Source: "pod/default/api", Classification: unknown, OpenPorts: []int{8080, 443}},
		{Target: "api.default.svc.cluster.local:443", Source: "service/default/api", Classification: hybridReady},
	})
	if len(findings) != 2 {
		t.Fatalf("got %d findings, want 2: %#v", len(findings), findings)
	}
	for _, finding := range findings {
		if finding.Source != "pod/default/api" {
			continue
		}
		if finding.Target != "pod/default/api" || !finding.HasPort443 || len(finding.OpenPorts) != 3 || finding.OpenPorts[0] != 443 || finding.OpenPorts[2] != 8443 {
			t.Fatalf("unexpected merged finding: %#v", finding)
		}
		return
	}
	t.Fatal("merged Pod inventory finding missing")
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

func TestProbeErrorCategory(t *testing.T) {
	if got := probeErrorCategory(context.DeadlineExceeded); got != "timeout" {
		t.Fatalf("got %q", got)
	}
	if got := probeErrorCategory(context.Canceled); got != "canceled" {
		t.Fatalf("got %q", got)
	}
}
