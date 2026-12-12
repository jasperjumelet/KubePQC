package main

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"os"
	"time"

	"github.com/jasperjumelet/kubepqc/internal/assessment"
	"github.com/jasperjumelet/kubepqc/internal/certinventory"
	corev1 "k8s.io/api/core/v1"
)

var trustedRoots *x509.CertPool

func loadTrustedRoots(path string) error {
	trustedRoots = nil
	if path == "" {
		return nil
	}
	pemData, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read CA bundle: %w", err)
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if ok := pool.AppendCertsFromPEM(pemData); !ok {
		return fmt.Errorf("CA bundle contains no certificates")
	}
	trustedRoots = pool
	return nil
}

func inspectSecret(secret corev1.Secret) finding {
	f := finding{Target: "secret/" + secret.Namespace + "/" + secret.Name, Source: "tls-secret", Classification: unknown, Severity: "info"}
	rawCertificates, err := certificateDERs(secret.Data[corev1.TLSCertKey])
	if err != nil {
		f.Severity = "high"
		f.CertificateIncomplete = true
		f.Reasons = []string{"TLS Secret certificate cannot be parsed"}
		return f
	}
	metadata, metadataErr := certinventory.InspectChainDER(rawCertificates)
	f.setCertificateInventory(metadata)
	chainAssessment := assessment.AssessCertificateChain(assessment.CertificateChainInput{
		Certificates: metadata.Chain,
		// A TLS Secret can contain an issuer chain but does not establish which
		// root is configured as a trust anchor for its consumers.
		TrustValidation: assessment.TrustNotAssessed,
	})
	f.CertificateChainAssessment = &chainAssessment
	cert, err := x509.ParseCertificate(rawCertificates[0])
	if err == nil {
		f.Classification, f.Severity, f.Reasons = evaluateCertificate(cert, f.CertificateBits)
	}
	f.markCertificateIssues(metadataErr != nil || err != nil)
	return f
}

func (f *finding) markCertificateIssues(incomplete bool) {
	f.CertificateIncomplete = incomplete
	if incomplete {
		f.Reasons = append(f.Reasons, "One or more certificate entries could not be fully decoded")
		if f.Severity != "critical" {
			f.Severity = "high"
		}
	}
	for _, entry := range f.CertificateChain {
		if entry.SignatureVerification.Status == certinventory.VerificationInvalid {
			f.Severity = "critical"
			f.Reasons = append(f.Reasons, "A certificate signature failed verification")
			break
		}
	}
}

func verifyPeerChain(certs []*x509.Certificate, serverName string) ([]*x509.Certificate, error) {
	if len(certs) == 0 {
		return nil, fmt.Errorf("no peer certificates presented")
	}
	intermediates := x509.NewCertPool()
	for _, cert := range certs[1:] {
		intermediates.AddCert(cert)
	}
	roots := trustedRoots
	if roots == nil {
		sysPool, err := x509.SystemCertPool()
		if err == nil && sysPool != nil {
			roots = sysPool
		}
	}
	chains, err := certs[0].Verify(x509.VerifyOptions{
		DNSName:       serverName,
		Roots:         roots,
		Intermediates: intermediates,
	})
	if err == nil && len(chains) == 0 {
		return nil, fmt.Errorf("no trusted path")
	}
	if err != nil {
		return nil, err
	}
	return chains[0], nil
}

func assessLiveCertificateChain(entries []certinventory.ChainEntry, verifiedChain []*x509.Certificate, validationErr error) assessment.CertificateChainAssessment {
	input := assessment.CertificateChainInput{
		Certificates:    entries,
		TrustValidation: assessment.TrustFailed,
		TrustAnchor:     assessment.TrustAnchor{Configured: true},
	}
	if trustedRoots != nil {
		input.TrustAnchor.Source = "configured-roots"
	} else {
		input.TrustAnchor.Source = "system-roots"
	}
	if validationErr != nil || len(verifiedChain) == 0 {
		return assessment.AssessCertificateChain(input)
	}
	input.TrustValidation = assessment.TrustValidated
	input.Complete = true
	input.TrustAnchor.CertificateObserved = true
	input.TrustAnchor.PublicKey = certinventory.Inspect(verifiedChain[len(verifiedChain)-1]).PublicKey
	// The issuer chosen by Verify may not occur in the supplied bundle.
	input.Certificates = nil
	for _, cert := range verifiedChain[:len(verifiedChain)-1] {
		md := certinventory.Inspect(cert)
		input.Certificates = append(input.Certificates, certinventory.ChainEntry{PublicKey: md.PublicKey, Signature: md.Signature})
	}
	return assessment.AssessCertificateChain(input)
}

func firstCertificate(raw []byte) (*x509.Certificate, error) {
	der, err := firstCertificateDER(raw)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

func firstCertificateDER(raw []byte) ([]byte, error) {
	certificates, err := certificateDERs(raw)
	if err != nil {
		return nil, err
	}
	return certificates[0], nil
}

func certificateDERs(raw []byte) ([][]byte, error) {
	if data := bytes.TrimSpace(raw); bytes.HasPrefix(data, []byte("-----BEGIN ")) {
		return decodeSecretPEM(data)
	}
	// Preserve every byte of a single DER object, including a final byte
	// that happens to be ASCII whitespace.
	if len(raw) == 0 {
		return nil, fmt.Errorf("no certificates")
	}
	if len(raw) > certinventory.MaxCertificateBytes {
		return nil, fmt.Errorf("certificate too large")
	}
	var certificate asn1.RawValue
	if rest, err := asn1.Unmarshal(raw, &certificate); err != nil || len(rest) > 0 {
		return nil, fmt.Errorf("invalid certificate encoding")
	}
	if certificate.Class != asn1.ClassUniversal || certificate.Tag != asn1.TagSequence || !certificate.IsCompound {
		return nil, fmt.Errorf("first certificate is not an ASN.1 sequence")
	}
	return [][]byte{certificate.FullBytes}, nil
}

// pem.Decode searches for the next valid block. Reject any skipped content
// so that a damaged leaf cannot promote its issuer to the Ingress comparison.
func decodeSecretPEM(data []byte) ([][]byte, error) {
	var certificates [][]byte
	for len(data) > 0 {
		if len(certificates) >= certinventory.MaxChainCertificates {
			return nil, fmt.Errorf("certificate inventory limit exceeded")
		}
		if !bytes.HasPrefix(data, []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, fmt.Errorf("unexpected data in certificate chain")
		}
		block, rest := pem.Decode(data)
		consumed := data[:len(data)-len(rest)]
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(block.Bytes) == 0 || bytes.Count(consumed, []byte("-----BEGIN ")) != 1 {
			return nil, fmt.Errorf("invalid certificate block")
		}
		if len(block.Bytes) > certinventory.MaxCertificateBytes {
			return nil, fmt.Errorf("certificate inventory limit exceeded")
		}
		certificates = append(certificates, block.Bytes)
		data = bytes.TrimSpace(rest)
	}
	return certificates, nil
}

func evaluateCertificate(cert *x509.Certificate, bits int) (classification, string, []string) {
	now := time.Now()
	if now.After(cert.NotAfter) {
		return unknown, "critical", []string{"Certificate is expired"}
	}
	if now.Before(cert.NotBefore) {
		return unknown, "high", []string{"Certificate is not yet valid"}
	}
	if cert.PublicKeyAlgorithm == x509.RSA && bits > 0 && bits < 2048 {
		return quantumVulnerable, "high", []string{"RSA key is below 2048 bits"}
	}
	md := certinventory.Inspect(cert)
	if md.Signature.Status == certinventory.Classical || md.PublicKey.Status == certinventory.Classical {
		return quantumVulnerable, "medium", []string{fmt.Sprintf("Certificate uses classical cryptography (key %s, signature %s)", md.PublicKey.Name, md.Signature.Name)}
	}
	return unknown, "info", []string{fmt.Sprintf("Certificate inventory (key %s, signature %s). See signature checks and trust separately", md.PublicKey.Name, md.Signature.Name)}
}
