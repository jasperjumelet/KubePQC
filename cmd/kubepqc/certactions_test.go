package main

import (
	"slices"
	"testing"
	"time"

	"github.com/jasperjumelet/kubepqc/internal/certinventory"
	"github.com/jasperjumelet/kubepqc/internal/evidence"
)

func TestCertificateActionsCSR(t *testing.T) {
	now := time.Now().UTC()
	alg := certinventory.Algorithm{Name: "ML-DSA-65", Family: "ml-dsa", Status: certinventory.PostQuantum}
	f := finding{
		Source: "cluster-pki", Resource: evidence.Asset{Kind: "certificatesigningrequest"},
		CertificateChain: []certinventory.ChainEntry{{
			PublicKey: alg, Signature: alg,
			SignatureVerification: certinventory.Verification{Status: certinventory.VerificationVerified},
		}},
	}
	const confirm = "Confirm whether the certificate issued for this CSR is deployed"
	for _, remaining := range []time.Duration{-time.Hour, 24 * time.Hour} {
		end := now.Add(remaining)
		f.CertificateExpiresAt = &end
		got := assessPQC(f, now)
		if got.Status != "validated" || !slices.Equal(got.Actions, []string{confirm}) {
			t.Fatalf("CSR with %v remaining: %+v", remaining, got)
		}
	}

	f.CertificateIncomplete = true
	f.CertificateChain[0].SignatureVerification.Status = certinventory.VerificationInvalid
	got := assessPQC(f, now)
	if got.Status != "invalid" || !slices.Contains(got.Actions, confirm) ||
		!slices.Contains(got.Actions, "Check the issuer and replace the invalid certificate") ||
		!slices.Contains(got.Actions, "Check certificate encoding and supply the issuer chain in leaf-first order") {
		t.Fatalf("lost checks on partial CSR: %+v", got)
	}
	f.CertificateChain = nil
	if got := assessPQC(f, now); got.Status != "unknown" || !slices.Contains(got.Actions, confirm) {
		t.Fatalf("unreadable CSR: %+v", got)
	}
}

func TestCertificateActionsCAAndRenewal(t *testing.T) {
	now := time.Now().UTC()
	const threshold = 30 * 24 * time.Hour
	f := finding{
		Source: "cluster-pki", Resource: evidence.Asset{Kind: "apiservice"},
		CertificateChain: []certinventory.ChainEntry{{
			CertificateType: "ca",
			PublicKey:       certinventory.Algorithm{Name: "ML-DSA-65", Family: "ml-dsa", Status: certinventory.PostQuantum},
		}},
	}
	for _, tc := range []struct {
		remaining time.Duration
		actions   []string
	}{
		{0, []string{"Replace the expired certificate"}},
		{threshold, []string{"Schedule renewal within 30 days"}},
		{threshold + time.Nanosecond, nil},
	} {
		end := now.Add(tc.remaining)
		f.CertificateExpiresAt = &end
		got := assessPQC(f, now)
		if len(got.Checks) != 1 || got.Checks[0].Location != "CA certificate 1" || !slices.Equal(got.Actions, tc.actions) {
			t.Errorf("CA with %v remaining: %+v", tc.remaining, got)
		}
	}
}

func TestCertificateActionsLinkedSecret(t *testing.T) {
	now := time.Now().UTC()
	later := now.Add(time.Second)
	ingress := certificateLink{certificateUse: certificateUse{Kind: "ingress"}, Served: "different"}
	managed := certificateLink{certificateUse: certificateUse{Kind: "certificate", Ready: "False", RenewalTime: &now}}
	f := finding{
		Source: "tls-secret", CertificateChain: []certinventory.ChainEntry{{}},
		CertificateUses: []certificateLink{ingress, managed, ingress, managed},
	}
	want := []string{
		"Ingress served a different certificate. Check SNI, TLS termination and controller reload",
		"Inspect cert-manager Ready conditions and the target Secret",
		"Check whether the scheduled cert-manager renewal completed",
	}
	if got := assessPQC(f, now); got.Status != "not-observed" || !slices.Equal(got.Actions, want) {
		t.Fatalf("expected one action per signal: %+v", got)
	}
	f.CertificateUses = []certificateLink{
		{certificateUse: certificateUse{Kind: "ingress"}, Served: "match"},
		{certificateUse: certificateUse{Kind: "ingress"}, Served: "unknown"},
		{certificateUse: certificateUse{Kind: "certificate", Ready: "True", RenewalTime: &later}},
		{certificateUse: certificateUse{Kind: "certificate", Ready: "Unknown"}},
	}
	if got := assessPQC(f, now); len(got.Actions) != 0 {
		t.Fatalf("false positive from linked resources: %+v", got)
	}
}
