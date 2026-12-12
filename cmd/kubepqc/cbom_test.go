package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jasperjumelet/kubepqc/internal/bominput"
	"github.com/jasperjumelet/kubepqc/internal/cbom"
	"github.com/jasperjumelet/kubepqc/internal/certinventory"
	"github.com/jasperjumelet/kubepqc/internal/evidence"
	"github.com/jasperjumelet/kubepqc/internal/nodeinventory"
	"github.com/jasperjumelet/kubepqc/internal/workload"
)

var (
	sharedImage = "sha256:" + strings.Repeat("a", 64)
	hiddenImage = "sha256:" + strings.Repeat("b", 64)
	sharedCert  = strings.Repeat("c", 64)
	otherCert   = strings.Repeat("d", 64)
)

func cbomReport() report {
	namedSecret := func(ns, fingerprint string) finding {
		return finding{
			Resource: evidence.Asset{Kind: "secret", Namespace: ns, Name: "edge"},
			Source:   "tls-secret", Target: "secret/" + ns + "/edge",
			CertificateSubject: "redact-me", CertificateIssuer: "redact-me", Reasons: []string{"redact-me"},
			CertificateChain: []certinventory.ChainEntry{{
				Fingerprint: fingerprint, SPKISHA256: strings.Repeat("e", 64), PublicKeyBits: 2048,
				PublicKey: certinventory.Algorithm{Name: "RSA"}, Signature: certinventory.Algorithm{Name: "SHA256-RSA"},
				Issuer: "redact-me", CertificateType: "server", Classification: "classical",
			}},
		}
	}
	container := func(ns, pod, digest string) workload.Container {
		return workload.Container{Kind: "deployment", Namespace: ns, Name: "api", Pod: pod, Container: "app", Role: "app",
			Image: "same-image:latest", Digest: digest, Secrets: []string{"edge", "edge"}, Config: []string{"JWT RS256"}, State: evidence.Configured}
	}
	endpoint := namedSecret("shop", sharedCert)
	endpoint.Source = "service/shop/api"
	endpoint.Resource = evidence.Asset{Kind: "service", Namespace: "shop", Name: "api"}
	endpoint.Target = "api.shop.svc:443"
	endpoint.TLSVersion = "TLS 1.3"
	endpoint.NegotiatedGroup = "X25519MLKEM768"
	return report{
		GeneratedAt: time.Date(2030, 1, 1, 12, 30, 45, 345600000, time.UTC),
		Scope:       scanScope{Kubernetes: true, BOMInventory: true},
		Findings:    []finding{namedSecret("shop", sharedCert), namedSecret("billing", otherCert), endpoint},
		Workloads: &workloadReview{
			Policies: []meshPolicy{{Namespace: "shop", Kind: "PeerAuthentication", Name: "default", Mode: "STRICT"}, {Namespace: "billing", Kind: "PeerAuthentication", Name: "default", Mode: "PERMISSIVE"}},
			Containers: []workload.Container{
				container("shop", "api-one", sharedImage), container("shop", "api-two", sharedImage),
				container("billing", "api-one", hiddenImage), container("billing", "api-shared", sharedImage),
			},
			Images: []bominput.Inventory{
				{Digest: sharedImage, Libraries: []bominput.Library{{Name: "OpenSSL", Version: "3.5.0"}, {Name: "OpenSSL", Version: "3.5.0"}},
					Algorithms: []string{"ML-KEM-768", "ML-KEM-768"}, Protocols: []string{"TLS 1.3"}, CertificateDigests: []string{"sha256:" + sharedCert}},
				{Digest: hiddenImage, Libraries: []bominput.Library{{Name: "liboqs"}}},
				{Digest: "sha256:" + strings.Repeat("f", 64), Libraries: []bominput.Library{{Name: "redact-me"}}},
			},
		},
		Nodes: &nodeReview{Items: []nodeinventory.Node{{Name: "worker-one", SSH: &nodeinventory.SSH{KEX: []string{"curve25519-sha256"}}}}},
	}
}

func checkCBOMLinks(t *testing.T, doc cbom.Document) map[string]string {
	t.Helper()
	references := map[string]bool{}
	names := map[string]string{}
	for _, c := range doc.Components {
		if c.Ref == "" || references[c.Ref] {
			t.Fatal("empty or duplicate component reference")
		}
		references[c.Ref] = true
		if _, ok := names[c.Name]; ok {
			t.Fatalf("expected one instance of fixture component %s", c.Name)
		}
		names[c.Name] = c.Ref
	}
	parents := map[string]bool{}
	for _, edge := range doc.Dependencies {
		if !references[edge.Ref] || parents[edge.Ref] {
			t.Fatal("unresolved or repeated dependency source")
		}
		parents[edge.Ref] = true
		seen := map[string]bool{}
		for _, ref := range edge.DependsOn {
			if !references[ref] || ref == edge.Ref || seen[ref] {
				t.Fatal("unresolved or duplicate dependency target")
			}
			seen[ref] = true
		}
	}
	for _, c := range doc.Components {
		for _, field := range []string{"certificateProperties", "relatedCryptoMaterialProperties"} {
			if properties, ok := c.Crypto[field].(map[string]any); ok {
				for key, value := range properties {
					if ref, ok := value.(string); ok && strings.HasSuffix(key, "Ref") && !references[ref] {
						t.Fatal("dangling cryptographic reference")
					}
				}
			}
		}
	}
	return names
}

func TestCBOMNamespaceClosure(t *testing.T) {
	r := cbomReport()
	ns := "shop"
	doc := buildCBOM(r, &ns)
	if doc.Format != "CycloneDX" || doc.Spec != "1.6" || doc.Version != 1 || !doc.Metadata.Timestamp.Equal(r.GeneratedAt) {
		t.Fatal("missing CBOM identity")
	}
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatal("invalid CBOM")
	}
	for _, blocked := range []string{"billing", "worker-one", "liboqs", "redact-me", hiddenImage, otherCert, "curve25519-sha256"} {
		if bytes.Contains(data, []byte(blocked)) {
			t.Fatal("hidden or raw data in scoped export")
		}
	}
	names := checkCBOMLinks(t, doc)
	if names["shop/PeerAuthentication/default"] == "" || bytes.Contains(data, []byte("PERMISSIVE")) {
		t.Fatal("mesh policy namespace mismatch")
	}
	expectLink := func(from, to string) {
		t.Helper()
		for _, edge := range doc.Dependencies {
			if edge.Ref == names[from] && slices.Contains(edge.DependsOn, names[to]) {
				return
			}
		}
		t.Fatalf("missing link from %s to %s", from, to)
	}
	cert := "X.509 " + sharedCert
	key := "Public key " + strings.Repeat("e", 64)
	expectLink("secret/shop/edge", cert)
	expectLink("api.shop.svc:443", cert)
	expectLink("api.shop.svc:443", "X25519MLKEM768")
	expectLink("api.shop.svc:443", "TLS 1.3")
	expectLink(cert, key)
	expectLink(key, "RSA")
	expectLink(cert, "SHA256-RSA")
	expectLink(sharedImage, "OpenSSL")
	expectLink(sharedImage, "ML-KEM-768")
	expectLink(sharedImage, "TLS 1.3")
	expectLink(sharedImage, cert)
	for _, pod := range []string{"api-one", "api-two"} {
		ref := "shop/deployment/api/pod/" + pod + "/app/app"
		expectLink("shop/deployment/api", ref)
		expectLink(ref, sharedImage)
		expectLink(ref, "secret/shop/edge")
		expectLink(ref, "RS256")
	}
	for _, c := range doc.Components {
		if c.Name == cert {
			p, ok := c.Crypto["certificateProperties"].(map[string]any)
			if !ok || p["signatureAlgorithmRef"] != names["SHA256-RSA"] || p["subjectPublicKeyRef"] != names[key] {
				t.Fatal("digest-only import overwrote inspected certificate evidence")
			}
		}
	}
	slices.Reverse(r.Workloads.Containers)
	slices.Reverse(r.Findings)
	reversed, err := json.Marshal(buildCBOM(r, &ns))
	if err != nil || !bytes.Equal(data, reversed) {
		t.Fatal("result depends on input order")
	}
	all := checkCBOMLinks(t, buildCBOM(r, nil))
	if all["worker-one"] == "" || all["billing/deployment/api"] == "" || all["liboqs"] == "" || all["redact-me"] != "" {
		t.Fatal("missing in-scope or unreferenced inventory")
	}
}

func TestCBOMDownload(t *testing.T) {
	d := &dashboard{}
	handler := d.handler()
	download := func(query string, status int) cbom.Document {
		t.Helper()
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/cbom"+query, nil))
		if rec.Code != status || rec.Header().Get("Cache-Control") != "no-store" || strings.Contains(rec.Body.String(), "redact-me") {
			t.Fatalf("unexpected or unsafe response for %q, got %d want %d", query, rec.Code, status)
		}
		if status != http.StatusOK {
			if strings.Contains(rec.Body.String(), "CycloneDX") {
				t.Fatal("error returned CBOM data")
			}
			return cbom.Document{}
		}
		var doc cbom.Document
		if rec.Header().Get("Content-Type") != "application/vnd.cyclonedx+json" || !strings.Contains(rec.Header().Get("Content-Disposition"), "attachment") ||
			json.Unmarshal(rec.Body.Bytes(), &doc) != nil || doc.Format != "CycloneDX" {
			t.Fatal("unexpected download format")
		}
		return doc
	}
	download("", http.StatusServiceUnavailable)
	r := cbomReport()
	d.publish(t.Context(), r)
	at := r.GeneratedAt.Format(time.RFC3339Nano)
	current := download("?namespace=shop&at="+at, http.StatusOK)
	if !current.Metadata.Timestamp.Equal(r.GeneratedAt) {
		t.Fatal("unknown scan time")
	}
	for _, query := range []string{"?namespace=", "?namespace=Shop", "?namespace=../foo", "?namespace=shop&namespace=billing", "?namespace=%zz", "?namespace=shop;bad", "?namespce=shop", "?at=t&at=t", "?id=7&id=7"} {
		download(query, http.StatusBadRequest)
	}
	if empty := download("?namespace=absent", http.StatusOK); len(empty.Components) != 0 || len(empty.Dependencies) != 0 {
		t.Fatal("missing namespace fell back to the full scan")
	}
	bare := checkCBOMLinks(t, download("?namespace=_unscoped", http.StatusOK))
	if bare["worker-one"] == "" || bare["SSH"] == "" || bare[sharedImage] != "" || bare["secret/shop/edge"] != "" {
		t.Fatal("unscoped inventory leaked namespace data")
	}
	download("?at=older", http.StatusConflict)
	download("?id=7", http.StatusNotFound)
	// The persisted scan is older than the current, in-memory report.
	prior := r
	prior.GeneratedAt = r.GeneratedAt.Add(-time.Hour)
	prior.Workloads = nil
	saved, err := json.Marshal(prior)
	if err != nil {
		t.Fatal("cannot prepare archive")
	}
	store := &fakeArchive{payload: saved}
	d.store = store
	download("?id=7&at="+at, http.StatusConflict)
	history := download("?id=7&namespace=shop&at="+prior.GeneratedAt.Format(time.RFC3339Nano), http.StatusOK)
	old := checkCBOMLinks(t, history)
	if !history.Metadata.Timestamp.Equal(prior.GeneratedAt) || old[sharedImage] != "" || old["secret/shop/edge"] == "" || old["secret/billing/edge"] != "" {
		t.Fatal("wrong saved scan or scope")
	}
	download("?id=8", http.StatusNotFound)
	store.err = errors.New("redact-me")
	download("?id=7", http.StatusNotFound)
}

func TestCBOMCoverage(t *testing.T) {
	r := cbomReport()
	r.AssessmentVersion = "policy-fixture"
	r.NISTCatalogVersion = "catalog-fixture"
	r.Scan.Issues = []scanIssue{{Resource: "services", Reason: "redact-me"}}
	ns := "shop"
	doc := buildCBOM(r, &ns)
	props := map[string]string{}
	for _, p := range doc.Metadata.Properties {
		props[p.Name] = p.Value
	}
	for key, want := range map[string]string{
		"export": "cbom/v1", "namespace": "shop", "scanHasGaps": "true", "assessment": "policy-fixture", "catalog": "catalog-fixture",
	} {
		if props["kubepqc:"+key] != want {
			t.Errorf("missing reproducible scope or assessment metadata: %s", key)
		}
	}
	raw, err := json.Marshal(doc)
	if err != nil || bytes.Contains(raw, []byte("redact-me")) {
		t.Fatal("raw scan warning escaped projection")
	}
}
