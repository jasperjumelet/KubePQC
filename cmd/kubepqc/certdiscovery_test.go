package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jasperjumelet/kubepqc/internal/assessment"
	"github.com/jasperjumelet/kubepqc/internal/evidence"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"
	ktest "k8s.io/client-go/testing"
)

func certificateDiscoveryClient(objects ...runtime.Object) *dynamicfake.FakeDynamicClient {
	kinds := map[schema.GroupVersionResource]string{
		{Group: "gateway.networking.k8s.io", Version: "v1", Resource: "gateways"}: "GatewayList",
		{Group: "cert-manager.io", Version: "v1", Resource: "certificates"}:       "CertificateList",
	}
	for _, gvr := range publicCertificateSources {
		kinds[gvr] = "Fake" + gvr.Resource + "List"
	}
	return dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), kinds, objects...)
}

func certificateAPIService(t *testing.T) *unstructured.Unstructured {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Unix(1_750_000_000, 0)
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(4),
		Subject:      pkix.Name{CommonName: "redact-identity"},
		IsCA:         true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		NotBefore: start, NotAfter: start.AddDate(5, 0, 0),
	}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	encoded := base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "apiregistration.k8s.io/v1", "kind": "APIService",
		"metadata": map[string]any{"name": "v1.example.com"},
		"spec":     map[string]any{"caBundle": encoded},
	}}
}

func TestCollectPublicPKI(t *testing.T) {
	dyn := certificateDiscoveryClient(certificateAPIService(t))
	listed := map[string]int{}
	var issues []string
	record := func(name string, err error) {
		if err != nil {
			issues = append(issues, name)
		}
	}
	initial := []finding{{Source: "existing"}}
	out, unavailable := collectPublicPKI(t.Context(), dyn, initial, listed, record)
	if len(issues) != 0 || len(unavailable) != 0 || len(out) != 2 || out[0].Source != "existing" || listed["apiservices.apiregistration.k8s.io"] != 1 {
		t.Fatal("failed to append cluster PKI evidence")
	}
	f := out[1]
	if f.CertificateIncomplete || len(f.CertificateChain) != 1 || f.CertificateSubject != "" || !strings.HasPrefix(f.CertificateIssuer, "sha256:") || f.CertificateChainAssessment == nil || f.CertificateChainAssessment.TrustValidation != assessment.TrustNotAssessed {
		t.Fatal("unexpected trust or identity disclosure")
	}
	if len(dyn.Actions()) != len(publicCertificateSources) {
		t.Fatal("missing or duplicate lists")
	}
	for _, a := range dyn.Actions() {
		if a.GetVerb() != "list" || a.GetNamespace() != "" || !slices.Contains(publicCertificateSources, a.GetResource()) {
			t.Fatal("unexpected API access")
		}
	}
	out, _ = collectPublicPKI(t.Context(), nil, initial, listed, record)
	if len(out) != 1 || !slices.Equal(issues, []string{"cluster-certificates"}) {
		t.Fatal("nil client should preserve previous results and record the coverage gap")
	}
}

func TestClusterCertificateDiscoveryScope(t *testing.T) {
	fixture := certificateAPIService(t)
	for _, tc := range []struct {
		name, namespace string
		enabled, expect bool
	}{
		{"off", "", false, false},
		{"namespaced", "shop", false, false},
		{"namespace guard", "shop", true, false},
		{"on", "", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dyn := certificateDiscoveryClient(fixture)
			client := fake.NewSimpleClientset()
			cfg := dashboardConfig{Namespace: tc.namespace, ClusterCertificates: tc.enabled}
			found, stats := discoverCluster(t.Context(), client, dyn, cfg)
			if len(stats.Issues) > 0 || stats.Scheduled != 0 || len(stats.Unavailable) > 0 {
				t.Fatal("unexpected partial scan or network task")
			}
			for _, a := range client.Actions() {
				if a.GetVerb() != "list" || a.GetNamespace() != tc.namespace || a.GetResource().Resource == "secrets" {
					t.Fatal("typed API scope expanded")
				}
			}
			var count int
			for _, a := range dyn.Actions() {
				if a.GetVerb() != "list" || a.GetNamespace() != tc.namespace {
					t.Fatal("dynamic API scope expanded")
				}
				if slices.Contains(publicCertificateSources, a.GetResource()) {
					count++
				}
			}
			if !tc.expect {
				if count != 0 || len(found) != 0 {
					t.Fatal("cluster inventory ignored scope")
				}
				return
			}
			if count != len(publicCertificateSources) || len(found) != 1 {
				t.Fatal("cluster inventory absent")
			}
			r := buildReport(found)
			if len(r.Findings) != 1 || len(r.Findings[0].Evidence) == 0 {
				t.Fatal("cluster inventory missing from report")
			}
			f := r.Findings[0]
			if r.Score != nil || r.Readiness.EligiblePaths != 0 || f.CertTrusted != nil || isEligibleTLSPath(f) || f.Evidence[0].State != evidence.InventoryOnly {
				t.Fatal("CA inventory became transport or trust evidence")
			}
			if f.Source != "cluster-pki" || f.Resource.Kind != "apiservice" || f.Resource.Name != "v1.example.com" || f.Resource.Namespace != "" {
				t.Fatal("lost cluster-scoped asset")
			}
		})
	}
}

func TestClusterCertificateDiscoveryPartialResults(t *testing.T) {
	dyn := certificateDiscoveryClient(certificateAPIService(t))
	dyn.PrependReactor("list", "clustertrustbundles", func(a ktest.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewNotFound(a.GetResource().GroupResource(), "redact-absence")
	})
	dyn.PrependReactor("list", "certificatesigningrequests", func(a ktest.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(a.GetResource().GroupResource(), "redact-name", errors.New("redact-cause"))
	})
	found, stats := discoverCluster(t.Context(), fake.NewSimpleClientset(), dyn, dashboardConfig{ClusterCertificates: true})
	if len(found) != 1 || found[0].Resource.Kind != "apiservice" || !slices.Equal(stats.Unavailable, []string{"clustertrustbundles.certificates.k8s.io/v1"}) {
		t.Fatal("missing optional API lost independent work")
	}
	if len(stats.Issues) != 1 || stats.Issues[0].Resource != "certificatesigningrequests.certificates.k8s.io" || !strings.Contains(stats.Issues[0].Reason, "Access denied") {
		t.Fatal("authorization error suppressed or misclassified")
	}
	r := buildReport(found)
	r.Scan = stats
	raw, err := json.Marshal(r)
	if err != nil || strings.Contains(string(raw), "redact-") || strings.Contains(string(raw), "BEGIN CERTIFICATE") || strings.Contains(string(raw), "LS0tLS1CRUdJ") {
		t.Fatal("sensitive diagnostic or certificate exported")
	}
}

func TestClusterCertificateHistoryIsolation(t *testing.T) {
	withSecrets := scanConfig{IncludeSecrets: true}
	scopes := []dashboardConfig{
		{}, {Scan: withSecrets}, {ClusterCertificates: true}, {ClusterCertificates: true, Scan: withSecrets},
		{ClusterCertificates: true, Scan: withSecrets, SecretNamespaces: []string{"shop"}},
		{ClusterCertificates: true, Scan: withSecrets, SecretNamespaces: []string{"ops"}},
		{ClusterCertificates: true, IncludePodEndpoints: true},
		{ClusterCertificates: true, Endpoints: endpointList{"sample.example"}},
		{ClusterCertificates: true, Scan: scanConfig{ClusterDomain: "company.example"}},
	}
	seen := map[string]bool{}
	for _, cfg := range scopes {
		key := cfg.historyNamespace()
		if seen[key] || cfg.historyNamespace() != key {
			t.Fatal("overlapping or unstable history scopes")
		}
		seen[key] = true
	}
}
