package certinventory

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"slices"
)

// Certificate type describes explicit certificate constraints.
// An unconstrained EKU supplies no role.
func certificateType(cert *x509.Certificate) string {
	if cert.BasicConstraintsValid && cert.IsCA {
		return "ca"
	}
	server := slices.Contains(cert.ExtKeyUsage, x509.ExtKeyUsageServerAuth)
	client := slices.Contains(cert.ExtKeyUsage, x509.ExtKeyUsageClientAuth)
	switch {
	case server && client:
		return "server-and-client"
	case server:
		return "server"
	case client:
		return "client"
	default:
		return "unknown"
	}
}

// A registered identifier remains meaningful when Go cannot build a trust
// path with it. An unknown algorithm cannot make the other one conclusive.
func isPQCIdentifier(a Algorithm) bool {
	if a.Recognition != Recognized {
		return false
	}
	switch a.Family {
	case "ml-kem", "ml-dsa", "slh-dsa":
		return true
	default:
		return false
	}
}

// This composition is local to one certificate. Signature mathematics,
// negotiated transport and trust validation have their own fields.
func certificateClass(key, sig Algorithm) string {
	if key.Recognition != Recognized || sig.Recognition != Recognized || sig.Family == "ml-kem" {
		return "unknown"
	}
	keyPQC, sigPQC := isPQCIdentifier(key), isPQCIdentifier(sig)
	switch {
	case keyPQC && sigPQC:
		return "pqc"
	case key.Status == Classical && sig.Status == Classical:
		return "classical"
	case keyPQC && sig.Status == Classical || sigPQC && key.Status == Classical:
		return "hybrid-mixed"
	default:
		return "unknown"
	}
}

func (m Metadata) chainEntry() ChainEntry {
	entry := ChainEntry{
		Fingerprint: m.Fingerprint, SPKISHA256: m.SPKISHA256,
		PublicKey: m.PublicKey, PublicKeyBits: m.PublicKeyBits, Signature: m.Signature,
		SignatureVerification: m.SignatureVerification, Issuer: m.Issuer, issuerDigest: m.issuerDigest,
		CertificateType: m.CertificateType, Classification: m.Classification,
	}
	if !m.NotBefore.IsZero() {
		start := m.NotBefore
		entry.NotBefore = &start
	}
	if !m.NotAfter.IsZero() {
		expiry := m.NotAfter
		entry.NotAfter = &expiry
	}
	return entry
}

func digestDER(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// Matching distinguished names alone cannot prove two issuers hold the same key.
func issuerDigest(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	return "sha256:" + digestDER(raw)
}

// RedactNames strips the leaf subject and substitutes per-entry issuer IDs
// for sources whose distinguished names must not leave the collector.
func (m *Metadata) RedactNames() {
	m.Subject = ""
	m.Issuer = m.issuerDigest
	for i := range m.Chain {
		m.Chain[i].Issuer = m.Chain[i].issuerDigest
	}
}
