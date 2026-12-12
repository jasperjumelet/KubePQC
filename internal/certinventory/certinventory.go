// Package certinventory extracts certificate authentication metadata without
// making a trust or key-exchange decision.
package certinventory

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"fmt"
	"time"

	"github.com/jasperjumelet/kubepqc/internal/standards"
)

// Status describes how confidently KubePQC recognizes an algorithm.
//
// PostQuantum means a standardized PQC OID is supported by Go's X.509 parser.
// Unsupported means it is known but not implemented by that parser. Unknown
// is reserved for unrecognized OIDs and must never be treated as either
// classical or post-quantum.
type Status string

const (
	Classical   Status = "classical"
	PostQuantum Status = "post-quantum"
	Unsupported Status = "unsupported"
	Unknown     Status = "unknown"
)

// Recognition describes whether KubePQC recognizes an algorithm identifier.
// It is independent from the X.509 parser's ability to validate that
// algorithm in a full certificate chain.
type Recognition string

const (
	Recognized         Recognition = "recognized"
	RecognitionUnknown Recognition = "unknown"
)

// X509ValidationSupport describes the active Go X.509 parser's support for
// full certificate-chain validation with an algorithm.
type X509ValidationSupport string

const (
	X509ValidationSupported   X509ValidationSupport = "supported"
	X509ValidationUnsupported X509ValidationSupport = "unsupported"
	X509ValidationUnknown     X509ValidationSupport = "unknown"
)

// Algorithm is one algorithm identifier from a certificate. OID is included
// even for unsupported algorithms so that a later parser can be matched to
// previously recorded evidence without retaining certificate contents.
type Algorithm struct {
	Name                  string                `json:"name"`
	Family                string                `json:"family"`
	OID                   string                `json:"oid,omitempty"`
	Recognition           Recognition           `json:"recognition"`
	X509ValidationSupport X509ValidationSupport `json:"x509ValidationSupport"`
	Status                Status                `json:"status"`
	NISTStandards         []standards.Reference `json:"nistStandards,omitempty"`
}

// VerificationStatus records the result of a cryptographic PQC signature
// check. It is deliberately independent from algorithm recognition: an OID
// can be recognized even when verification is not possible.
type VerificationStatus string

const (
	VerificationNotAttempted VerificationStatus = "not-attempted"
	VerificationVerified     VerificationStatus = "verified"
	VerificationInvalid      VerificationStatus = "invalid"
	VerificationUnsupported  VerificationStatus = "unsupported"
)

// Verification contains no certificate or signature bytes. Detail describes
// why a recognized signature could not be checked.
type Verification struct {
	Status VerificationStatus `json:"status"`
	Issuer string             `json:"issuer,omitempty"` // next or self, only when a signature check ran
	Detail string             `json:"detail,omitempty"`
}

// ChainEntry is the non-secret algorithm inventory for one certificate
// in the presented or configured chain, in leaf-to-root order.
type ChainEntry struct {
	// Lower-case SHA-256 digests of the exact DER certificate and its
	// SubjectPublicKeyInfo. Neither identifier establishes trust.
	Fingerprint           string     `json:"fingerprint,omitempty"`
	SPKISHA256            string     `json:"spkiSha256,omitempty"`
	PublicKeyBits         int        `json:"publicKeyBits"`
	Issuer                string     `json:"issuer,omitempty"`
	NotBefore             *time.Time `json:"notBefore,omitempty"`
	NotAfter              *time.Time `json:"notAfter,omitempty"`
	CertificateType       string     `json:"certificateType"`
	Classification        string     `json:"classification"`
	issuerDigest          string
	PublicKey             Algorithm    `json:"publicKey"`
	Signature             Algorithm    `json:"signature"`
	SignatureVerification Verification `json:"signatureVerification"`
}

// Metadata contains the non-secret, leaf-certificate inventory recorded with
// a scanner finding. It deliberately excludes PEM/DER certificate data and
// serial numbers.
type Metadata struct {
	Fingerprint     string `json:"fingerprint,omitempty"`
	SPKISHA256      string `json:"spkiSha256,omitempty"`
	CertificateType string `json:"certificateType"`
	Classification  string `json:"classification"`
	issuerDigest    string
	PublicKey       Algorithm `json:"publicKey"`
	Signature       Algorithm `json:"signature"`
	// SignatureVerification applies only to ML-DSA and SLH-DSA certificate
	// signatures.
	// Classical verification remains Go X.509's responsibility.
	SignatureVerification Verification `json:"signatureVerification"`
	Chain                 []ChainEntry `json:"chain,omitempty"`
	Issuer                string       `json:"issuer,omitempty"`
	Subject               string       `json:"subject,omitempty"`
	NotBefore             time.Time    `json:"notBefore,omitempty"`
	NotAfter              time.Time    `json:"notAfter,omitempty"`
	PublicKeyBits         int          `json:"publicKeyBits,omitempty"`
	CertificateParsed     bool         `json:"certificateParsed"`
}

const (
	MaxChainCertificates = 32
	MaxCertificateBytes  = 256 << 10
)

type algorithmIdentifier struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

type certificateWire struct {
	TBSCertificate     asn1.RawValue
	SignatureAlgorithm algorithmIdentifier
	SignatureValue     asn1.BitString
}

type tbsCertificateWire struct {
	Version          asn1.RawValue `asn1:"optional,explicit,tag:0"`
	SerialNumber     asn1.RawValue
	Signature        algorithmIdentifier
	Issuer           asn1.RawValue
	Validity         asn1.RawValue
	Subject          asn1.RawValue
	SubjectPublicKey subjectPublicKeyInfo
}

type subjectPublicKeyInfo struct {
	Algorithm        algorithmIdentifier
	SubjectPublicKey asn1.BitString
}

// decodedCertificate is scan-local. It must not be added to a report.
type decodedCertificate struct {
	cert   certificateWire
	tbs    tbsCertificateWire
	usable bool
}

func decode(raw []byte) (decodedCertificate, error) {
	var d decodedCertificate
	if len(raw) > MaxCertificateBytes {
		return d, fmt.Errorf("certificate exceeds %d bytes", MaxCertificateBytes)
	}
	if rest, err := asn1.Unmarshal(raw, &d.cert); err != nil || len(rest) != 0 {
		return decodedCertificate{}, fmt.Errorf("invalid certificate encoding")
	}
	if rest, err := asn1.Unmarshal(d.cert.TBSCertificate.FullBytes, &d.tbs); err != nil || len(rest) != 0 {
		return decodedCertificate{}, fmt.Errorf("invalid TBSCertificate encoding")
	}
	if len(d.cert.SignatureAlgorithm.Algorithm) > 128 || len(d.tbs.SubjectPublicKey.Algorithm.Algorithm) > 128 {
		return decodedCertificate{}, fmt.Errorf("algorithm identifier too long")
	}
	return d, nil
}

// Inspect returns metadata for a certificate already parsed by Go.
func Inspect(cert *x509.Certificate) Metadata {
	d, _ := decode(cert.Raw)
	m := d.metadata(cert)
	if d.checkProfile(m) != nil {
		m.Classification = "unknown"
		m.SPKISHA256 = ""
	}
	return m
}

func (d *decodedCertificate) metadata(cert *x509.Certificate) Metadata {
	m := Metadata{SignatureVerification: Verification{Status: VerificationNotAttempted}, CertificateType: "unknown", Classification: "unknown"}
	var publicKey x509.PublicKeyAlgorithm
	var signature x509.SignatureAlgorithm
	if cert != nil {
		publicKey, signature = cert.PublicKeyAlgorithm, cert.SignatureAlgorithm
		m.Fingerprint = digestDER(cert.Raw)
		m.SPKISHA256 = digestDER(cert.RawSubjectPublicKeyInfo)
		m.Issuer, m.Subject = cert.Issuer.String(), cert.Subject.String()
		m.NotBefore, m.NotAfter = cert.NotBefore.UTC(), cert.NotAfter.UTC()
		m.PublicKeyBits = publicKeyBits(cert.PublicKey)
		m.CertificateType = certificateType(cert)
		m.issuerDigest = issuerDigest(cert.RawIssuer)
		m.CertificateParsed = true
	}
	m.PublicKey = classifyPublicKey(publicKey, d.tbs.SubjectPublicKey.Algorithm.Algorithm)
	m.Signature = classifySignature(signature, d.cert.SignatureAlgorithm.Algorithm)
	if isPQCIdentifier(m.PublicKey) {
		// For PQC report the SPKI payload length in bits. Security strength is independent.
		m.PublicKeyBits = d.tbs.SubjectPublicKey.SubjectPublicKey.BitLength
	}
	if cert != nil {
		m.Classification = certificateClass(m.PublicKey, m.Signature)
	}
	return m
}

// InspectDER retains recognized OIDs on profile and X.509 parse errors so a
// caller can distinguish discovery from successful signature verification.
func InspectDER(raw []byte) (Metadata, error) {
	m, _, err := inspectDER(raw)
	return m, err
}

func inspectDER(raw []byte) (Metadata, decodedCertificate, error) {
	d, err := decode(raw)
	if err != nil {
		return d.metadata(nil), d, err
	}
	cert, parseErr := x509.ParseCertificate(raw)
	m := d.metadata(cert)
	// Go also checks the exact inner and outer AlgorithmIdentifier encodings.
	// Unknown key types may parse without providing a working verifier.
	if parseErr != nil {
		return m, d, fmt.Errorf("certificate cannot be parsed by X.509")
	}
	if err := d.checkProfile(m); err != nil {
		m.Classification = "unknown"
		m.SPKISHA256 = ""
		return m, d, err
	}
	d.usable = true
	return m, d, nil
}

func (d *decodedCertificate) checkProfile(m Metadata) error {
	spki := d.tbs.SubjectPublicKey
	if mlKEM[m.Signature.OID] != nil {
		return fmt.Errorf("ML-KEM is not a signature algorithm")
	}
	if m.Signature.Family == "ml-dsa" || m.Signature.Family == "slh-dsa" {
		if len(d.cert.SignatureAlgorithm.Parameters.FullBytes) != 0 ||
			d.cert.SignatureValue.BitLength%8 != 0 {
			return fmt.Errorf("invalid PQC signature encoding or parameters")
		}
	}
	if m.PublicKey.Family != "ml-kem" && m.PublicKey.Family != "ml-dsa" && m.PublicKey.Family != "slh-dsa" {
		return nil
	}
	if len(spki.Algorithm.Parameters.FullBytes) != 0 || spki.SubjectPublicKey.BitLength%8 != 0 {
		return fmt.Errorf("invalid PQC public key encoding or parameters")
	}
	key, id := spki.SubjectPublicKey.Bytes, m.PublicKey.OID
	switch m.PublicKey.Family {
	case "ml-kem":
		// CIRCL also checks the modulus encoding of the encapsulation key.
		if _, err := mlKEM[id].UnmarshalBinaryPublicKey(key); err != nil {
			return fmt.Errorf("invalid ML-KEM public key")
		}
	case "ml-dsa":
		if len(key) != mlDSA[id].PublicKeySize() {
			return fmt.Errorf("invalid ML-DSA public key length")
		}
	case "slh-dsa":
		if len(key) != slhDSA[id].id.Scheme().PublicKeySize() {
			return fmt.Errorf("invalid SLH-DSA public key length")
		}
	}
	return nil
}

// InspectChainDER checks the next supplied issuer, or the final certificate's
// own key if it is self-issued. This verifies signatures only, without building
// a path, selecting a trust anchor, or establishing name or policy validity.
func InspectChainDER(rawCertificates [][]byte) (Metadata, error) {
	if len(rawCertificates) == 0 || len(rawCertificates) > MaxChainCertificates {
		return Metadata{}, fmt.Errorf("expected 1 to %d certificates", MaxChainCertificates)
	}
	var leaf Metadata
	var firstErr error
	entries := make([]ChainEntry, len(rawCertificates))
	decoded := make([]decodedCertificate, len(rawCertificates))
	for i, raw := range rawCertificates {
		m, d, err := inspectDER(raw)
		if i == 0 {
			leaf = m
		}
		if err != nil && firstErr == nil {
			firstErr = fmt.Errorf("certificate %d: %w", i+1, err)
		}
		decoded[i] = d
		entries[i] = m.chainEntry()
	}
	for i, entry := range entries {
		if entry.Signature.Family != "ml-dsa" && entry.Signature.Family != "slh-dsa" {
			continue
		}
		issuer := min(i+1, len(entries)-1)
		entries[i].SignatureVerification = verifyCertificatePQC(&decoded[i], &decoded[issuer])
	}
	leaf.Chain = entries
	leaf.SignatureVerification = entries[0].SignatureVerification
	return leaf, firstErr
}

func verifyCertificatePQC(child, issuer *decodedCertificate) Verification {
	if !child.usable || !issuer.usable {
		return Verification{Status: VerificationUnsupported, Detail: "certificate or issuer has invalid or unsupported encoding"}
	}
	// A non-self-issued last entry has no supplied issuer. Trying its own
	// public key would misreport an incomplete chain as an invalid signature.
	if !bytes.Equal(child.tbs.Issuer.FullBytes, issuer.tbs.Subject.FullBytes) {
		return Verification{Status: VerificationUnsupported, Detail: "matching issuer certificate not supplied in chain order"}
	}
	oid := child.cert.SignatureAlgorithm.Algorithm
	if !oid.Equal(issuer.tbs.SubjectPublicKey.Algorithm.Algorithm) {
		return Verification{Status: VerificationUnsupported, Detail: "issuer key and signature algorithm identifiers differ"}
	}
	key := issuer.tbs.SubjectPublicKey.SubjectPublicKey.Bytes
	tbs, signature := child.cert.TBSCertificate.FullBytes, child.cert.SignatureValue.Bytes
	var v Verification
	if mlDSA[oid.String()] != nil {
		v = VerifyMLDSA(oid, key, tbs, signature)
	} else {
		v = VerifySLHDSA(oid, key, tbs, signature)
	}
	v.Issuer = "next"
	if child == issuer || bytes.Equal(tbs, issuer.cert.TBSCertificate.FullBytes) {
		v.Issuer = "self"
	}
	return v
}
