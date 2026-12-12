package main

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jasperjumelet/kubepqc/internal/certinventory"
	"github.com/jasperjumelet/kubepqc/internal/evidence"
)

func reviewFixture(id, key string, at time.Time, days int) finding {
	start := at.Add(-24 * time.Hour)
	end := at.Add(time.Duration(days) * 24 * time.Hour)
	return finding{Target: "secret/ops/" + id, Source: "tls-secret", CertificateChain: []certinventory.ChainEntry{{
		Fingerprint: id, SPKISHA256: key, NotBefore: &start, NotAfter: &end, PublicKeyBits: 2048, Classification: "classical",
		PublicKey: certinventory.Algorithm{Name: "RSA", Status: certinventory.Classical}, Signature: certinventory.Algorithm{Name: "SHA256-RSA", Status: certinventory.Classical}}}}
}

func codes(item certificateItem) []string {
	var out []string
	for _, a := range item.Actions {
		out = append(out, a.Code)
	}
	return out
}

func TestCertificateReviewGroupsByDERAndTracksReuse(t *testing.T) {
	now := time.Now().UTC()
	f := reviewFixture("first", "same", now, 240)
	other := reviewFixture("second", "same", now, 150)
	copyOf := f
	copyOf.Target = "secret/web/copy"
	result := buildReport([]finding{f, other, copyOf})
	if result.Score != nil || result.Readiness.EligiblePaths != 0 {
		t.Fatal("inventory affected score")
	}
	items := result.CertificateReview.Items
	if len(items) != 2 || items[1].Fingerprint != "first" || len(items[1].Locations) != 2 || items[1].SameKeyCount != 2 || !slices.Contains(codes(items[0]), "shared-key") {
		t.Fatal("incorrect review grouping")
	}
	for _, item := range items {
		for _, loc := range item.Locations {
			if result.Findings[loc.Finding].CertificateChain[loc.Position].Fingerprint != item.Fingerprint {
				t.Fatal("index changed during sort")
			}
		}
	}
	if reviewCertificates([]finding{f, copyOf}, now).Items[0].Priority != "plan" {
		t.Fatal("copy treated as reuse")
	}
}

func TestCertificateReviewLifetimeAndInventoryGaps(t *testing.T) {
	now := time.Now().UTC()
	for _, tc := range []struct {
		days             int
		priority, action string
	}{{0, "fix", "expired"}, {30, "renew", "renew-30"}, {31, "plan", "renew-90"}, {90, "plan", "renew-90"}, {91, "plan", "migration"}} {
		item := reviewCertificates([]finding{reviewFixture("a", "key", now, tc.days)}, now).Items[0]
		if item.Priority != tc.priority || item.Actions[0].Code != tc.action {
			t.Errorf("%d: %v", tc.days, item)
		}
	}
	chain := reviewFixture("new", "a", now, 120)
	ca := reviewFixture("ca", "b", now, -1).CertificateChain[0]
	ca.CertificateType = "ca"
	chain.CertificateChain = append(chain.CertificateChain, ca)
	missing := finding{Source: "tls-secret", CertificateIncomplete: true}
	review := reviewCertificates([]finding{chain, missing}, now)
	if len(review.Items) != 2 || review.Items[0].Fingerprint != "ca" || review.Items[0].Priority != "fix" || !slices.Equal(review.Incomplete, []int{1}) {
		t.Fatal("lost issuer expiry or malformed finding")
	}
}

func TestCertificateReviewContext(t *testing.T) {
	now := time.Now().UTC()
	csr := reviewFixture("retired", "", now, -5)
	csr.Source = "cluster-pki"
	csr.Resource = evidence.Asset{Kind: "certificatesigningrequest", Name: "cn"}
	item := reviewCertificates([]finding{csr}, now).Items[0]
	if item.Priority != "review" || slices.Contains(codes(item), "expired") {
		t.Fatal("CSR alone inferred to be active")
	}
	f := reviewFixture("leaf", "", now, 180)
	f.CertificateUses = []certificateLink{{certificateUse: certificateUse{Kind: "ingress", Host: "host.test"}, Served: "different"}, {certificateUse: certificateUse{Kind: "certificate", Ready: "False", RenewalTime: &now}}}
	item = reviewCertificates([]finding{f}, now).Items[0]
	for _, code := range []string{"different-leaf", "not-ready", "renewal-due", "migration"} {
		if !slices.Contains(codes(item), code) {
			t.Fatal(code)
		}
	}
	raw, _ := json.Marshal(f)
	if !strings.Contains(string(raw), `"host":"host.test"`) {
		t.Fatal("consumer metadata omitted")
	}
}

func TestCertificateReviewManagerExpiry(t *testing.T) {
	now := time.Now().UTC()
	f := reviewFixture("managed", "k", now, 180)
	actual := f.CertificateChain[0].NotAfter
	f.CertificateExpiresAt = actual
	shifted := actual.Add(time.Hour)
	for _, reported := range []*time.Time{nil, actual, &shifted} {
		f.CertificateUses = []certificateLink{{certificateUse: certificateUse{Kind: "certificate", Ready: "True", NotAfter: reported}}}
		got := reviewCertificates([]finding{f}, now).Items[0]
		want := reported == &shifted
		if slices.Contains(codes(got), "manager-expiry") != want {
			t.Fatal("wrong cert-manager expiry comparison")
		}
		if slices.Contains(assessPQC(f, now).Actions, "Recheck differing cert-manager and TLS Secret expiry dates after issuance") != want {
			t.Fatal("resource action differs from review")
		}
	}
}

func TestPQCVerificationCannotOverrideInvalidOrClassicalEvidence(t *testing.T) {
	now := time.Now().UTC()
	f := reviewFixture("mixed", "k", now, 180)
	c := &f.CertificateChain[0]
	c.Classification = "hybrid-mixed"
	c.Signature = certinventory.Algorithm{Name: "ML-DSA-65", Family: "ml-dsa", Status: certinventory.PostQuantum}
	c.SignatureVerification.Status = certinventory.VerificationVerified
	if got := reviewCertificates([]finding{f}, now).Items[0]; got.Priority != "plan" || !slices.Contains(codes(got), "migration") {
		t.Fatal("ignored classical key")
	}
	c.PublicKey = c.Signature
	c.Classification = "pqc"
	if got := reviewCertificates([]finding{f}, now).Items[0]; got.Priority != "monitor" {
		t.Fatal("unexpected action")
	}
	c.SignatureVerification.Status = certinventory.VerificationInvalid
	if got := reviewCertificates([]finding{f}, now).Items[0]; got.Priority != "fix" || slices.Contains(codes(got), "issuer-proof") {
		t.Fatal("ignored invalid signature")
	}
}
