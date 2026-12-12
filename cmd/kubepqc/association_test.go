package main

import (
	"github.com/jasperjumelet/kubepqc/internal/inventory"
	"strings"
	"testing"
)

func TestMatchingServiceProbeOnly(t *testing.T) {
	props := map[string]string{"Service name": "admission", "Service namespace": "shop", "Service port": "443"}
	row := inventoryFinding(inventory.Record{Domain: "control-plane", Kind: "apiservice", Properties: props})
	sample := finding{Source: "service/shop/admission", Target: "admission.shop.svc.cluster.local:443", TLSVersion: "TLS 1.3", CipherSuite: "TLS_AES_128_GCM_SHA256"}
	linkControlPlaneServices([]finding{row, sample})
	if !strings.Contains(props["Scanner to Service"], sample.CipherSuite) || isEligibleTLSPath(row) {
		t.Fatal("incorrect Service link")
	}
	for _, k := range []string{"Service port", "Service name", "Service namespace"} {
		old := props[k]
		props[k] = "other"
		linkControlPlaneServices([]finding{row, sample})
		if strings.Contains(props["Scanner to Service"], sample.CipherSuite) {
			t.Fatal("mismatched probe")
		}
		props[k] = old
	}
}

func TestImageEvidenceAndSampleIsolation(t *testing.T) {
	doc := inventoryFinding(inventory.Record{Domain: "images", Kind: "sbom", Name: "artifact", Properties: map[string]string{"Declared image digest": "A", "Library markers": "OpenSSL"}})
	file := inventoryFinding(inventory.Record{Domain: "images", Kind: "binary", Algorithms: []string{"ML-KEM-768"}, Properties: map[string]string{"Declared image digest": "A"}})
	event := inventoryFinding(inventory.Record{Domain: "workloads", Kind: "runtime", Algorithms: []string{"ML-DSA-65"}})
	makeContainer := func(runtime, pinned string) finding {
		return inventoryFinding(inventory.Record{Domain: "workloads", Kind: "pod", Properties: map[string]string{"Runtime image digest": runtime, "Pinned image digest": pinned, "Container type": "regular"}})
	}
	runtime, pinned, mismatch, missing := makeContainer("A", "B"), makeContainer("", "A"), makeContainer("B", "A"), makeContainer("", "")
	rows := []finding{doc, file, event, runtime, pinned, mismatch, missing}
	correlateImageEvidence(rows)
	for _, f := range []finding{runtime, pinned} {
		if p := f.Inventory.Properties; p["SBOM"] != "artifact" || p["Image file findings"] != "1" || p["Image file algorithms"] != "ML-KEM-768" || len(f.Inventory.Algorithms) != 0 {
			t.Fatal("incorrect image association")
		}
	}
	for _, f := range []finding{mismatch, missing} {
		if p := f.Inventory.Properties; p["SBOM"] == "artifact" || p["Image file findings"] != "" {
			t.Fatal("cross-image association")
		}
	}
	r := buildReport(rows)
	if r.Score != nil || r.Readiness.EligiblePaths != 0 {
		t.Fatal("inventory affected TLS score")
	}
	for _, f := range r.Findings {
		if (f.Resource.Kind == "runtime" || f.Resource.Kind == "binary") && f.PQC.Status != "discovered" {
			t.Fatal("reported evidence was treated as validated")
		}
	}
	ambiguous := makeContainer("A", "")
	correlateImageEvidence([]finding{ambiguous, doc, doc})
	if ambiguous.Inventory.Properties["SBOM"] != "Conflicting documents" {
		t.Fatal("ambiguous SBOM")
	}
}
