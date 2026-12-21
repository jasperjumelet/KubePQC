package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jasperjumelet/kubepqc/internal/certinventory"
	"github.com/jasperjumelet/kubepqc/internal/evidence"
	"github.com/jasperjumelet/kubepqc/internal/tlsprobe"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	ktest "k8s.io/client-go/testing"
)

func TestRealTLSHandshakes(t *testing.T) {
	for _, tc := range []struct {
		name     string
		curves   []tls.CurveID
		min, max uint16
		want     classification
		status   string
	}{
		{"p256-hybrid", []tls.CurveID{tls.SecP256r1MLKEM768}, tls.VersionTLS13, tls.VersionTLS13, hybridRequired, "validated"},
		{"p384-hybrid", []tls.CurveID{tls.SecP384r1MLKEM1024}, tls.VersionTLS13, tls.VersionTLS13, hybridRequired, "validated"},
		{"strict", []tls.CurveID{tls.X25519MLKEM768}, tls.VersionTLS13, tls.VersionTLS13, hybridRequired, "validated"},
		{"mixed", []tls.CurveID{tls.X25519MLKEM768, tls.X25519}, tls.VersionTLS12, tls.VersionTLS13, hybridReady, "validated"},
		{"classical", []tls.CurveID{tls.CurveP256}, tls.VersionTLS13, tls.VersionTLS13, quantumVulnerable, "not-observed"},
		{"tls12", []tls.CurveID{tls.CurveP256}, tls.VersionTLS12, tls.VersionTLS12, quantumVulnerable, "not-observed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewUnstartedServer(nil)
			server.Config.ErrorLog = log.New(io.Discard, "", 0)
			server.TLS = &tls.Config{MinVersion: tc.min, MaxVersion: tc.max, CurvePreferences: tc.curves}
			server.StartTLS()
			defer server.Close()
			f, ok := probe(context.Background(), server.URL, "explicit-endpoint", 3*time.Second, false, true, true)
			if !ok {
				t.Fatal("missing report")
			}
			r := buildReport([]finding{f})
			got := r.Findings[0]
			if got.Classification != tc.want || got.PQC.Status != tc.status || r.Readiness.AssessedPaths != 1 {
				t.Fatalf("got %s %s group=%s reasons=%v", got.Classification, got.PQC.Status, got.NegotiatedGroup, got.Reasons)
			}
			if got.PQC.ModuleValidation != "unknown" || got.CertTrusted == nil || *got.CertTrusted || len(got.PQC.Actions) == 0 {
				t.Fatal("untrusted classical certificate was masked")
			}
			if got.PQC.Status == "validated" && len(got.Evidence) != 2 {
				t.Fatal("missing separate forced observation")
			}
		})
	}
}

func TestFailedProbeAndPartialEvidence(t *testing.T) {
	f := failedProbeFinding("web:443", "service/shop/web", errors.New("sensitive TLS peer error"))
	yes := true
	small := finding{Target: "api", Source: "service/shop/api", TLSVersion: "TLS 1.3", NegotiatedGroup: "X25519", HybridProbeGroup: "X25519MLKEM768", HybridKEXSupported: &yes}
	r := buildReport([]finding{f, small})
	b, _ := json.Marshal(r)
	if strings.Contains(string(b), "sensitive") {
		t.Fatal("raw error published")
	}
	if r.Findings[1].Evidence[0].State != evidence.Unknown || r.Findings[0].PQC.Status != "discovered" || r.Score != nil || r.NamespaceReadiness["shop"].Readiness.UnassessedPaths != 2 {
		t.Fatal("inconclusive probe upgraded")
	}
}

func TestStatusPerAlgorithmAndScope(t *testing.T) {
	yes, no := true, false
	k := certinventory.Algorithm{Family: "ml-kem", Name: "ML-KEM-768"}
	sig := certinventory.Algorithm{Family: "slh-dsa", Name: "SLH-DSA-SHA2-128s"}
	f := finding{Source: "tls-secret", Target: "secret/ops/config", CertificateChain: []certinventory.ChainEntry{{PublicKey: k, Signature: sig, SignatureVerification: certinventory.Verification{Status: certinventory.VerificationVerified}}}}
	r := buildReport([]finding{f, {Source: "service/shop/web", Target: "web", HybridKEXSupported: &yes, ClassicalKEXFallback: &no, TLS12Fallback: &no, Classification: hybridRequired, TLSVersion: "TLS 1.3", NegotiatedGroup: tlsprobe.HybridName(tls.X25519MLKEM768)}})
	if r.NamespaceReadiness["shop"].Score == nil || *r.NamespaceReadiness["shop"].Score != 100 || r.NamespaceReadiness["ops"].Score != nil {
		t.Fatal("readiness leaked between namespaces")
	}
	p := r.Findings[0].PQC
	if len(p.Checks) != 2 || p.Checks[0].Status != "discovered" || p.Checks[1].Status != "validated" || len(p.Actions) == 0 {
		t.Fatalf("signature evidence leaked to public key: %+v", p)
	}
	f.CertificateChain[0].SignatureVerification.Status = certinventory.VerificationInvalid
	if assessPQC(f, time.Now()).Status != "invalid" {
		t.Fatal("invalid signature hidden")
	}
}

func TestOfflineNamespaceDiscoveryContinuesAfterDeniedSecrets(t *testing.T) {
	meta := metav1.ObjectMeta{Name: "metrics", Namespace: "shop"}
	fakeClient := fake.NewSimpleClientset(&corev1.Service{ObjectMeta: meta}, &corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "other", Namespace: "private"}}, &networkingv1.Ingress{ObjectMeta: meta})
	fakeClient.PrependReactor("list", "secrets", func(a ktest.Action) (bool, runtime.Object, error) {
		if selector := a.(ktest.ListAction).GetListRestrictions().Fields.String(); selector != "type=kubernetes.io/tls" {
			t.Fatalf("selector %q", selector)
		}
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "secrets"}, "hidden", errors.New("sensitive"))
	})
	cfg := dashboardConfig{Namespace: "shop", Scan: scanConfig{IncludeSecrets: true}}
	found, stats := discoverCluster(context.Background(), fakeClient, nil, cfg)
	if len(found) != 2 || stats.Listed["services"] != 1 || len(stats.Issues) != 1 || stats.Issues[0].Resource != "secrets" || strings.Contains(stats.Issues[0].Reason, "sensitive") {
		t.Fatalf("missing partial inventory: %+v", stats)
	}
	r := buildReport(found)
	for _, f := range r.Findings {
		if f.Resource.Namespace != "shop" || f.PQC.Status != "inventory-only" || isEligibleTLSPath(f) {
			t.Fatal("scope or inventory lost")
		}
	}
	fakeClient.ClearActions()
	cfg.Scan.IncludeSecrets = false
	_, stats = discoverCluster(context.Background(), fakeClient, nil, cfg)
	if len(stats.Issues) != 0 {
		t.Fatal("disabled Secret adapter attempted discovery")
	}
	for _, a := range fakeClient.Actions() {
		if a.GetVerb() != "list" || a.GetNamespace() != "shop" || a.GetResource().Resource == "secrets" {
			t.Fatalf("unexpected API call %s", a.GetResource().Resource)
		}
	}
}

func TestSecretNamespaceSelection(t *testing.T) {
	for _, raw := range []string{"", ",shop", "shop,", "shop,,ops", "ops,shop,ops", "shop,PAY", "a.b", "ops, shop", "*", strings.Repeat("a", 64)} {
		if validateSecretNamespaces(strings.Split(raw, ","), "", true) == nil {
			t.Errorf("accepted invalid namespace list %q", raw)
		}
	}
	if validateSecretNamespaces([]string{"ops"}, "shop", true) == nil || validateSecretNamespaces([]string{"ops"}, "", false) == nil {
		t.Fatal("accepted conflicting Secret scope")
	}
	if validateSecretNamespaces(nil, "shop", false) != nil {
		t.Fatal("unfiltered single namespace config rejected")
	}
	cfg := dashboardConfig{SecretNamespaces: []string{"shop", "ops"}, Scan: scanConfig{IncludeSecrets: true}}
	if err := validateSecretNamespaces(cfg.SecretNamespaces, "", true); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(cfg.SecretNamespaces, []string{"ops", "shop"}) {
		t.Fatal("scope must be independent of argument order")
	}
	old := cfg.historyNamespace()
	cfg.SecretNamespaces = []string{"ops"}
	if old == cfg.historyNamespace() || old == "" || cfg.historyNamespace() == "ops" {
		t.Fatal("distinct Secret scopes may not share history")
	}
	cfg.SecretNamespaces = nil
	cfg.Namespace = "ops"
	if cfg.historyNamespace() != "ops" {
		t.Fatal("existing namespace history key changed")
	}
	cfg.Scan.IncludeSecrets = false
	limited := cfg.historyNamespace()
	cfg.Namespace = ""
	if limited == "ops" || limited == cfg.historyNamespace() || cfg.historyNamespace() == "" || cfg.historyNamespace() == old {
		t.Fatal("disabling Secrets exposed broader history")
	}
}

func TestSecretNamespaceDenialNeverExpandsReads(t *testing.T) {
	client := fake.NewSimpleClientset(&corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "other", Namespace: "private"}})
	var requested []string
	client.PrependReactor("list", "secrets", func(a ktest.Action) (bool, runtime.Object, error) {
		requested = append(requested, a.GetNamespace())
		if a.(ktest.ListAction).GetListRestrictions().Fields.String() != "type=kubernetes.io/tls" {
			t.Fatal("missing TLS selector")
		}
		if a.GetNamespace() == "ops" {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "secrets"}, "", errors.New("sensitive"))
		}
		return true, &corev1.SecretList{Items: []corev1.Secret{{
			ObjectMeta: metav1.ObjectMeta{Name: "tls", Namespace: "shop"}, Type: corev1.SecretTypeTLS,
		}}}, nil
	})
	cfg := dashboardConfig{SecretNamespaces: []string{"ops", "shop"}, Scan: scanConfig{IncludeSecrets: true}}
	found, stats := discoverCluster(context.Background(), client, nil, cfg)
	if !slices.Equal(requested, []string{"ops", "shop"}) {
		t.Fatalf("unexpected Secret requests %q", requested)
	}
	if len(stats.Issues) != 1 || stats.Issues[0].Namespace != "ops" || strings.Contains(stats.Issues[0].Reason, "sensitive") {
		t.Fatalf("expected a redacted namespace-specific error, got %+v", stats.Issues)
	}
	if len(found) != 2 || stats.Listed["services"] != 1 || stats.Listed["tlsSecrets"] != 1 {
		t.Fatal("lost other namespaces or cluster-wide Service discovery")
	}
}

func TestNormalizeOnlyDNSAndRedactInputs(t *testing.T) {
	for _, raw := range []string{"https://user:token@example.org", "http://example.org", "https://example.org/foo", "example.org:0", "example.org:808080", "127.0.0.1:443", "https://example.org/?token"} {
		if _, _, err := normalizeEndpoint(raw, false); err == nil || strings.Contains(err.Error(), "token") {
			t.Fatal("invalid input accepted or reflected")
		}
	}
	url, host, err := normalizeEndpoint("https://example.org:9443", false)
	if err != nil || url != "example.org:9443" || host != "example.org" {
		t.Fatal(url, host, err)
	}
}

func FuzzNormalizeEndpoint(f *testing.F) {
	for _, seed := range []string{"example.org", "https://example.org:9443/", "127.0.0.1:443", "[::1]:443", "https://user@example.org", "svc:0"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		address, host, err := normalizeEndpoint(raw, false)
		if err != nil {
			// Invalid inputs may contain credentials. Only return fixed messages.
			if address != "" || host != "" || (err.Error() != "invalid endpoint" && err.Error() != "raw IP endpoints are ignored") {
				t.Fatal("invalid endpoint returned input-dependent details")
			}
			return
		}
		if host == "" || isRawIP(host) || strings.ContainsAny(host, "@/\\?#") {
			t.Fatal("expected a DNS name")
		}
		second, name, err := normalizeEndpoint(address, false)
		if err != nil || second != address || name != host {
			t.Fatal("normalizing a canonical endpoint changed the target")
		}
	})
}

func TestMalformedSecretDoesNotExposeContent(t *testing.T) {
	s := corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "tls", Namespace: "shop"}, Data: map[string][]byte{"tls.crt": []byte("bad-sensitive-cert"), "tls.key": []byte("sensitive-key")}}
	r := buildReport([]finding{inspectSecret(s)})
	b, _ := json.Marshal(r)
	if strings.Contains(string(b), "sensitive") || r.Findings[0].PQC.Status != "unknown" || len(r.Findings[0].PQC.Actions) == 0 {
		t.Fatal("malformed Secret lost or leaked")
	}
}

func TestGatewayReferencesAreConfigurationOnly(t *testing.T) {
	gateway := unstructured.Unstructured{Object: map[string]any{"metadata": map[string]any{"namespace": "ops", "name": "edge"}, "spec": map[string]any{"listeners": []any{
		map[string]any{"protocol": "HTTP"},
		map[string]any{"name": "public", "protocol": "HTTPS", "port": int64(443), "tls": map[string]any{"certificateRefs": []any{map[string]any{"namespace": "other", "name": "issuer"}}}},
	}}}}
	r := buildReport(gatewayInventory(gateway))
	if len(r.Findings) != 1 || r.Score != nil {
		t.Fatal("Gateway incorrectly scored")
	}
	f := r.Findings[0]
	if f.Resource.Name != "edge" || f.Resource.Namespace != "ops" || f.Evidence[0].State != evidence.Configured || !strings.Contains(f.Evidence[0].Description, "secret/other/issuer") || len(f.PQC.Checks) != 0 {
		t.Fatal("gateway evidence incorrect")
	}
}

func TestStandaloneMLKEMDoesNotClaimDefaultNegotiation(t *testing.T) {
	if !pureKEMAvailable {
		t.Skip("Standalone ML-KEM requires Go 1.27")
	}
	server := httptest.NewUnstartedServer(nil)
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tlsprobe.MLKEM1024}}
	server.StartTLS()
	defer server.Close()
	f, _ := probe(context.Background(), server.URL, "explicit-endpoint", 3*time.Second, false, true, true)
	r := buildReport([]finding{f})
	got := r.Findings[0]
	if r.Score != nil || got.PQC.Status != "discovered" || got.PureKEMProbeGroup != "MLKEM1024" || got.Evidence[0].State != evidence.Unknown || len(got.Evidence) != 2 || got.Evidence[1].State != evidence.Advertised {
		t.Fatalf("standalone group confused with default handshake: %v %v", got.PQC, got.Evidence)
	}
}
