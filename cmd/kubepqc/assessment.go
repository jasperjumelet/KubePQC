package main

import (
	"fmt"
	"slices"
	"time"

	"github.com/jasperjumelet/kubepqc/internal/certinventory"
	"github.com/jasperjumelet/kubepqc/internal/standards"
)

// Status summarizes the strongest individual positive observation. Invalid
// signatures take precedence. Actions are orthogonal — even a successful
// check can coexist with a broken trust path or a classical fallback.
type pqcAssessment struct {
	Status           string     `json:"status"`
	Checks           []pqcCheck `json:"checks"`
	Actions          []string   `json:"actions"`
	ModuleValidation string     `json:"moduleValidation"`
}

type pqcCheck struct {
	Family    string                `json:"family"`
	Algorithm string                `json:"algorithm"`
	Method    string                `json:"method"`
	Location  string                `json:"location"`
	Status    string                `json:"status"`
	Standards []standards.Reference `json:"nistStandards"`
}

func (a *pqcAssessment) action(s string) {
	if !slices.Contains(a.Actions, s) {
		a.Actions = append(a.Actions, s)
	}
}

func (a *pqcAssessment) record(family, name, method, location, status string) {
	refs := standards.ForAlgorithm(family)
	if len(refs) == 0 {
		return
	}
	a.Checks = append(a.Checks, pqcCheck{family, name, method, location, status, refs})
	if a.Status == "invalid" {
		return
	}
	if status == "invalid" || status == "validated" || a.Status != "validated" {
		a.Status = status
	}
}

func assessPQC(f finding, now time.Time) pqcAssessment {
	a := pqcAssessment{Status: "inventory-only", Checks: []pqcCheck{}, Actions: []string{}, ModuleValidation: "unknown"}
	if isEligibleTLSPath(f) {
		a.transport(f)
	}
	if f.Source == "cert-manager" && f.ManagedReady != "True" {
		a.action("Inspect cert-manager Ready conditions and the target Secret")
	}
	if f.Source == "gateway" {
		a.action("Confirm the served certificate and key exchange at the TLS terminator")
	}
	if f.Source == "ingress-inventory" {
		a.action("Provide a concrete TLS hostname for this ingress")
	}
	if f.Source == "tls-secret" || len(f.CertificateChain) > 0 || f.CertificateIncomplete {
		a.certificates(f, now)
	}
	return a
}

func (a *pqcAssessment) transport(f finding) {
	a.Status = "unknown"
	if f.PureKEMProbeGroup != "" {
		a.record("ml-kem", f.PureKEMProbeGroup, "Restricted standalone handshake accepted", "TLS capability", "discovered")
		a.action("Inspect standalone ML-KEM interoperability and validate server identity")
		return
	}
	if f.TLSVersion == "" {
		switch f.ErrorCategory {
		case "dns":
			a.action("Check Service DNS, cluster domain and ingress resolution")
		case "tls-handshake":
			a.action("Confirm the port serves TLS and check client authentication requirements")
		default:
			a.action("Check endpoint readiness, network policy and scanner reachability")
		}
		return
	}
	if hasConclusiveKEXEvidence(f) {
		a.Status = "not-observed"
	} else {
		a.action("Repeat inconclusive TLS probes and compare Service backends")
	}
	switch f.NegotiatedGroup {
	case "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM1024":
		a.record("ml-kem", f.NegotiatedGroup, "Negotiated by inspection client", "TLS key exchange", "validated")
	default:
		if f.HybridProbeGroup != "" {
			a.action("Check why the inspection client did not select ML-KEM")
		} else if f.HybridKEXSupported != nil && !*f.HybridKEXSupported {
			a.action("Enable a supported ML-KEM group on the TLS terminator")
		}
	}
	if f.HybridProbeGroup != "" {
		a.record("ml-kem", f.HybridProbeGroup, "Restricted handshake accepted", "TLS capability", "discovered")
	}
	if f.ClassicalKEXFallback != nil && *f.ClassicalKEXFallback {
		a.action("Review clients before restricting classical TLS 1.3 fallback")
	}
	if f.TLS12Fallback != nil && *f.TLS12Fallback {
		a.action("Check client compatibility before disabling TLS 1.2")
	}
	if f.CertTrusted == nil || !*f.CertTrusted {
		a.action("Verify hostname, issuer chain and trusted CA bundle")
	}
}

func (a *pqcAssessment) certificateLifetime(f finding, now time.Time) {
	// A CSR can outlive the deployment that requested the certificate.
	// Evaluate any configured or served copies at their own locations.
	if f.Resource.Kind == "certificatesigningrequest" {
		a.action("Confirm whether the certificate issued for this CSR is deployed")
		return
	}
	if f.CertificateNotBefore != nil && now.Before(*f.CertificateNotBefore) {
		a.action("Check certificate start time and clock synchronization")
	}
	if f.CertificateExpiresAt != nil {
		if !now.Before(*f.CertificateExpiresAt) {
			a.action("Replace the expired certificate")
		} else if f.CertificateExpiresAt.Sub(now) <= 30*24*time.Hour {
			a.action("Schedule renewal within 30 days")
		}
	}
}

func (a *pqcAssessment) certificates(f finding, now time.Time) {
	if f.CertificateIncomplete || len(f.CertificateChain) == 0 {
		if len(a.Checks) == 0 {
			a.Status = "unknown"
		}
		a.action("Check certificate encoding and supply the issuer chain in leaf-first order")
	} else if a.Status == "inventory-only" {
		a.Status = "not-observed"
	}
	a.certificateLifetime(f, now)
	if f.CertificatePublicKeyAlgorithm == "RSA" && f.CertificateBits > 0 && f.CertificateBits < 2048 {
		a.action("Replace the short RSA key")
	}
	for i, c := range f.CertificateChain {
		where := fmt.Sprintf("Certificate %d", i+1)
		if c.CertificateType == "ca" {
			where = fmt.Sprintf("CA certificate %d", i+1)
		} else if i == 0 {
			where = "Leaf certificate"
		}
		a.record(c.PublicKey.Family, c.PublicKey.Name, "Public key identifier", where, "discovered")
		if c.PublicKey.Status == certinventory.Classical || c.Signature.Status == certinventory.Classical {
			a.action("Plan migration of classical keys or signatures with the certificate issuer")
		}
		if c.PublicKey.Status == certinventory.Unknown || c.Signature.Status == certinventory.Unknown {
			if len(a.Checks) == 0 {
				a.Status = "unknown"
			}
			a.action("Identify the unrecognized certificate algorithm")
		}
		if c.Signature.Family != "ml-dsa" && c.Signature.Family != "slh-dsa" {
			continue
		}
		method, status := "Signature identifier", "discovered"
		switch c.SignatureVerification.Status {
		case certinventory.VerificationVerified:
			method, status = "Signature verified with supplied issuer", "validated"
			if c.SignatureVerification.Issuer == "self" {
				method = "Self-signature verified"
			}
		case certinventory.VerificationInvalid:
			method, status = "Signature verification failed", "invalid"
			a.action("Check the issuer and replace the invalid certificate")
		default:
			a.action("Supply a matching issuer to verify the post-quantum signature")
		}
		a.record(c.Signature.Family, c.Signature.Name, method, where, status)
	}
	if f.Source != "tls-secret" {
		return
	}
	for _, u := range f.CertificateUses {
		switch u.Kind {
		case "ingress":
			if u.Served == "different" {
				a.action("Ingress served a different certificate. Check SNI, TLS termination and controller reload")
			}
		case "certificate":
			if u.expiryDiffers(f.CertificateExpiresAt) {
				a.action("Recheck differing cert-manager and TLS Secret expiry dates after issuance")
			}
			if u.Ready == "False" {
				a.action("Inspect cert-manager Ready conditions and the target Secret")
			}
			if u.RenewalTime != nil && !u.RenewalTime.After(now) {
				a.action("Check whether the scheduled cert-manager renewal completed")
			}
		}
	}
	if len(a.Checks) > 0 {
		a.action("Validate the served chain and hostname at the consuming TLS endpoint")
	}
}
