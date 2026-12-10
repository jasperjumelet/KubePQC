// Package certinventory extracts certificate authentication metadata without
// making a trust or key-exchange decision.
package certinventory

import (
	"crypto/x509"
	"encoding/asn1"
	"fmt"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"github.com/cloudflare/circl/sign/slhdsa"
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
	Detail string             `json:"detail,omitempty"`
}

// ChainEntry is the non-secret ML-DSA-relevant inventory for one certificate
// in the presented or configured chain, in leaf-to-root order.
type ChainEntry struct {
	PublicKey             Algorithm    `json:"publicKey"`
	Signature             Algorithm    `json:"signature"`
	SignatureVerification Verification `json:"signatureVerification"`
}

// Metadata contains the non-secret, leaf-certificate inventory recorded with
// a scanner finding. It deliberately excludes PEM/DER certificate data and
// serial numbers.
type Metadata struct {
	PublicKey Algorithm `json:"publicKey"`
	Signature Algorithm `json:"signature"`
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

type algorithmIdentifier struct {
	Algorithm asn1.ObjectIdentifier
}

type certificateWire struct {
	TBSCertificate     asn1.RawValue
	SignatureAlgorithm algorithmIdentifier
	SignatureValue     asn1.BitString
}

type tbsCertificateWire struct {
	Raw              asn1.RawContent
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

// Inspect returns inventory for a certificate successfully parsed by Go.
func Inspect(cert *x509.Certificate) Metadata {
	metadata := Metadata{
		PublicKey:             classifyPublicKey(cert.PublicKeyAlgorithm, nil),
		Signature:             classifySignature(cert.SignatureAlgorithm, nil),
		Issuer:                cert.Issuer.String(),
		Subject:               cert.Subject.String(),
		NotBefore:             cert.NotBefore.UTC(),
		NotAfter:              cert.NotAfter.UTC(),
		PublicKeyBits:         publicKeyBits(cert.PublicKey),
		CertificateParsed:     true,
		SignatureVerification: Verification{Status: VerificationNotAttempted},
	}
	if signatureOID, publicKeyOID, err := algorithmOIDs(cert.Raw); err == nil {
		metadata.Signature = classifySignature(cert.SignatureAlgorithm, signatureOID)
		metadata.PublicKey = classifyPublicKey(cert.PublicKeyAlgorithm, publicKeyOID)
	}
	return metadata
}

// InspectDER extracts algorithm OIDs even when Go cannot parse a newer public
// key or signature algorithm. In that case it returns partial metadata and a
// parse error; callers can still report the recognized unsupported algorithm.
func InspectDER(raw []byte) (Metadata, error) {
	signatureOID, publicKeyOID, oidErr := algorithmOIDs(raw)
	metadata := Metadata{
		Signature:             classifySignature(x509.UnknownSignatureAlgorithm, signatureOID),
		PublicKey:             classifyPublicKey(x509.UnknownPublicKeyAlgorithm, publicKeyOID),
		SignatureVerification: Verification{Status: VerificationNotAttempted},
	}
	cert, err := x509.ParseCertificate(raw)
	if err != nil {
		if oidErr != nil {
			return metadata, fmt.Errorf("parse certificate algorithms: %w", oidErr)
		}
		return metadata, err
	}
	return Inspect(cert), nil
}

// InspectChainDER inventories every supplied certificate and verifies an
// ML-DSA or SLH-DSA certificate signature against the next issuer certificate.
// The last certificate is checked against itself only when it is PQC self-signed.
// This verifies signatures only; it does not establish trust, path validity,
// name constraints, or certificate-chain completeness.
func InspectChainDER(rawCertificates [][]byte) (Metadata, error) {
	if len(rawCertificates) == 0 {
		return Metadata{}, fmt.Errorf("no certificates")
	}

	entries := make([]ChainEntry, 0, len(rawCertificates))
	var leaf Metadata
	var firstErr error
	for i, raw := range rawCertificates {
		metadata, err := InspectDER(raw)
		if i == 0 {
			leaf = metadata
		}
		if err != nil && firstErr == nil {
			firstErr = err
		}
		issuer := raw
		if i+1 < len(rawCertificates) {
			issuer = rawCertificates[i+1]
		}
		verification := verifyCertificatePQC(raw, issuer)
		if verification.Status != VerificationNotAttempted {
			metadata.SignatureVerification = verification
			if i == 0 {
				leaf.SignatureVerification = verification
			}
		}
		entries = append(entries, ChainEntry{
			PublicKey: metadata.PublicKey, Signature: metadata.Signature,
			SignatureVerification: metadata.SignatureVerification,
		})
	}
	leaf.Chain = entries
	return leaf, firstErr
}

// VerifyMLDSA verifies a pure ML-DSA signature (empty context string) using
// the FIPS 204 parameter set named by oid. It accepts only exact-size public
// keys and signatures, avoiding algorithm substitution or truncated input.
func VerifyMLDSA(oid asn1.ObjectIdentifier, publicKey, message, signature []byte) Verification {
	switch oid.String() {
	case "2.16.840.1.101.3.4.3.17":
		if len(publicKey) != mldsa44.PublicKeySize || len(signature) != mldsa44.SignatureSize {
			return Verification{Status: VerificationInvalid, Detail: "ML-DSA-44 key or signature has an invalid length"}
		}
		var encoded [mldsa44.PublicKeySize]byte
		copy(encoded[:], publicKey)
		var key mldsa44.PublicKey
		key.Unpack(&encoded)
		if mldsa44.Verify(&key, message, nil, signature) {
			return Verification{Status: VerificationVerified}
		}
	case "2.16.840.1.101.3.4.3.18":
		if len(publicKey) != mldsa65.PublicKeySize || len(signature) != mldsa65.SignatureSize {
			return Verification{Status: VerificationInvalid, Detail: "ML-DSA-65 key or signature has an invalid length"}
		}
		var encoded [mldsa65.PublicKeySize]byte
		copy(encoded[:], publicKey)
		var key mldsa65.PublicKey
		key.Unpack(&encoded)
		if mldsa65.Verify(&key, message, nil, signature) {
			return Verification{Status: VerificationVerified}
		}
	case "2.16.840.1.101.3.4.3.19":
		if len(publicKey) != mldsa87.PublicKeySize || len(signature) != mldsa87.SignatureSize {
			return Verification{Status: VerificationInvalid, Detail: "ML-DSA-87 key or signature has an invalid length"}
		}
		var encoded [mldsa87.PublicKeySize]byte
		copy(encoded[:], publicKey)
		var key mldsa87.PublicKey
		key.Unpack(&encoded)
		if mldsa87.Verify(&key, message, nil, signature) {
			return Verification{Status: VerificationVerified}
		}
	default:
		return Verification{Status: VerificationUnsupported, Detail: "not an ML-DSA algorithm identifier"}
	}
	return Verification{Status: VerificationInvalid, Detail: "ML-DSA signature did not verify"}
}

// VerifySLHDSA verifies a pure SLH-DSA signature (empty context string) using
// the FIPS 205 parameter set named by oid. Certificate signatures are pure
// signatures, not HashSLH-DSA signatures.
func VerifySLHDSA(oid asn1.ObjectIdentifier, publicKey, message, signature []byte) Verification {
	id, ok := slhDSAID(oid)
	if !ok {
		return Verification{Status: VerificationUnsupported, Detail: "not an SLH-DSA algorithm identifier"}
	}
	key := slhdsa.PublicKey{ID: id}
	if err := key.UnmarshalBinary(publicKey); err != nil {
		return Verification{Status: VerificationInvalid, Detail: "SLH-DSA public key has an invalid length or encoding"}
	}
	if slhdsa.Verify(&key, slhdsa.NewMessage(message), signature, nil) {
		return Verification{Status: VerificationVerified}
	}
	return Verification{Status: VerificationInvalid, Detail: "SLH-DSA signature did not verify"}
}

func slhDSAID(oid asn1.ObjectIdentifier) (slhdsa.ID, bool) {
	// NIST Computer Security Objects Register assignments, FIPS 205.
	switch oid.String() {
	case "2.16.840.1.101.3.4.3.20":
		return slhdsa.SHA2_128s, true
	case "2.16.840.1.101.3.4.3.21":
		return slhdsa.SHA2_128f, true
	case "2.16.840.1.101.3.4.3.22":
		return slhdsa.SHA2_192s, true
	case "2.16.840.1.101.3.4.3.23":
		return slhdsa.SHA2_192f, true
	case "2.16.840.1.101.3.4.3.24":
		return slhdsa.SHA2_256s, true
	case "2.16.840.1.101.3.4.3.25":
		return slhdsa.SHA2_256f, true
	case "2.16.840.1.101.3.4.3.26":
		return slhdsa.SHAKE_128s, true
	case "2.16.840.1.101.3.4.3.27":
		return slhdsa.SHAKE_128f, true
	case "2.16.840.1.101.3.4.3.28":
		return slhdsa.SHAKE_192s, true
	case "2.16.840.1.101.3.4.3.29":
		return slhdsa.SHAKE_192f, true
	case "2.16.840.1.101.3.4.3.30":
		return slhdsa.SHAKE_256s, true
	case "2.16.840.1.101.3.4.3.31":
		return slhdsa.SHAKE_256f, true
	default:
		return 0, false
	}
}

func verifyCertificatePQC(childDER, issuerDER []byte) Verification {
	child, err := parseWire(childDER)
	if err != nil {
		return Verification{Status: VerificationNotAttempted}
	}
	signature := knownOID(child.signatureOID)
	if signature.Family != "ml-dsa" && signature.Family != "slh-dsa" {
		return Verification{Status: VerificationNotAttempted}
	}
	issuer, err := parseWire(issuerDER)
	if err != nil {
		return Verification{Status: VerificationUnsupported, Detail: "issuer certificate could not be decoded"}
	}
	if !issuer.publicKeyOID.Equal(child.signatureOID) {
		return Verification{Status: VerificationUnsupported, Detail: "issuer public-key algorithm does not match the PQC signature algorithm"}
	}
	if signature.Family == "ml-dsa" {
		return VerifyMLDSA(child.signatureOID, issuer.publicKey, child.tbsDER, child.signature)
	}
	return VerifySLHDSA(child.signatureOID, issuer.publicKey, child.tbsDER, child.signature)
}

type certificateAlgorithms struct {
	signatureOID asn1.ObjectIdentifier
	publicKeyOID asn1.ObjectIdentifier
	publicKey    []byte
	tbsDER       []byte
	signature    []byte
}

func parseWire(raw []byte) (certificateAlgorithms, error) {
	var certificate certificateWire
	if rest, err := asn1.Unmarshal(raw, &certificate); err != nil || len(rest) != 0 {
		if err != nil {
			return certificateAlgorithms{}, err
		}
		return certificateAlgorithms{}, fmt.Errorf("trailing data after certificate")
	}
	var tbs tbsCertificateWire
	if rest, err := asn1.Unmarshal(certificate.TBSCertificate.FullBytes, &tbs); err != nil || len(rest) != 0 {
		if err != nil {
			return certificateAlgorithms{}, err
		}
		return certificateAlgorithms{}, fmt.Errorf("trailing data after TBSCertificate")
	}
	return certificateAlgorithms{certificate.SignatureAlgorithm.Algorithm, tbs.SubjectPublicKey.Algorithm.Algorithm, tbs.SubjectPublicKey.SubjectPublicKey.Bytes, certificate.TBSCertificate.FullBytes, certificate.SignatureValue.Bytes}, nil
}

func algorithmOIDs(raw []byte) (signatureOID, publicKeyOID asn1.ObjectIdentifier, err error) {
	var certificate certificateWire
	if rest, unmarshalErr := asn1.Unmarshal(raw, &certificate); unmarshalErr != nil || len(rest) != 0 {
		if unmarshalErr != nil {
			return nil, nil, unmarshalErr
		}
		return nil, nil, fmt.Errorf("trailing data after certificate")
	}
	var tbs tbsCertificateWire
	if rest, unmarshalErr := asn1.Unmarshal(certificate.TBSCertificate.FullBytes, &tbs); unmarshalErr != nil || len(rest) != 0 {
		if unmarshalErr != nil {
			return nil, nil, unmarshalErr
		}
		return nil, nil, fmt.Errorf("trailing data after TBSCertificate")
	}
	return certificate.SignatureAlgorithm.Algorithm, tbs.SubjectPublicKey.Algorithm.Algorithm, nil
}

func classifyPublicKey(algorithm x509.PublicKeyAlgorithm, oid asn1.ObjectIdentifier) Algorithm {
	if known := knownOID(oid); known.Name != "" {
		if algorithm != x509.UnknownPublicKeyAlgorithm {
			known.Status = PostQuantum
			known.X509ValidationSupport = X509ValidationSupported
		}
		return known
	}
	switch algorithm {
	case x509.RSA:
		return Algorithm{Name: "RSA", Family: "rsa", Recognition: Recognized, X509ValidationSupport: X509ValidationSupported, Status: Classical, OID: oid.String()}
	case x509.ECDSA:
		return Algorithm{Name: "ECDSA", Family: "ecdsa", Recognition: Recognized, X509ValidationSupport: X509ValidationSupported, Status: Classical, OID: oid.String()}
	case x509.Ed25519:
		return Algorithm{Name: "Ed25519", Family: "ed25519", Recognition: Recognized, X509ValidationSupport: X509ValidationSupported, Status: Classical, OID: oid.String()}
	default:
		return unknownAlgorithm(oid)
	}
}

func classifySignature(algorithm x509.SignatureAlgorithm, oid asn1.ObjectIdentifier) Algorithm {
	if known := knownOID(oid); known.Name != "" {
		if algorithm != x509.UnknownSignatureAlgorithm {
			known.Status = PostQuantum
			known.X509ValidationSupport = X509ValidationSupported
		}
		return known
	}
	if algorithm != x509.UnknownSignatureAlgorithm {
		return Algorithm{Name: algorithm.String(), Family: signatureFamily(algorithm), Recognition: Recognized, X509ValidationSupport: X509ValidationSupported, Status: Classical, OID: oid.String()}
	}
	return unknownAlgorithm(oid)
}

func signatureFamily(algorithm x509.SignatureAlgorithm) string {
	switch algorithm {
	case x509.MD2WithRSA, x509.MD5WithRSA, x509.SHA1WithRSA, x509.SHA256WithRSA, x509.SHA384WithRSA, x509.SHA512WithRSA, x509.SHA256WithRSAPSS, x509.SHA384WithRSAPSS, x509.SHA512WithRSAPSS:
		return "rsa"
	case x509.ECDSAWithSHA1, x509.ECDSAWithSHA256, x509.ECDSAWithSHA384, x509.ECDSAWithSHA512:
		return "ecdsa"
	case x509.PureEd25519:
		return "ed25519"
	default:
		return "classical"
	}
}

func unknownAlgorithm(oid asn1.ObjectIdentifier) Algorithm {
	result := Algorithm{Name: "Unknown", Family: "unknown", Recognition: RecognitionUnknown, X509ValidationSupport: X509ValidationUnknown, Status: Unknown}
	if len(oid) > 0 {
		result.OID = oid.String()
	}
	return result
}

func knownOID(oid asn1.ObjectIdentifier) Algorithm {
	if len(oid) == 0 {
		return Algorithm{}
	}
	for _, known := range pqcAlgorithms {
		if oid.Equal(known.oid) {
			return Algorithm{Name: known.name, Family: known.family, Recognition: Recognized, X509ValidationSupport: X509ValidationUnsupported, Status: Unsupported, OID: oid.String(), NISTStandards: standards.ForAlgorithm(known.family)}
		}
	}
	return Algorithm{}
}

type knownAlgorithm struct {
	oid    asn1.ObjectIdentifier
	name   string
	family string
}

// pqcAlgorithms is intentionally data-only. Additions require no scanner-flow
// changes and are testable by OID, even before Go gains X.509 support.
var pqcAlgorithms = []knownAlgorithm{
	{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}, "ML-DSA-44", "ml-dsa"},
	{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}, "ML-DSA-65", "ml-dsa"},
	{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}, "ML-DSA-87", "ml-dsa"},
	{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 20}, "SLH-DSA-SHA2-128s", "slh-dsa"},
	{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 21}, "SLH-DSA-SHA2-128f", "slh-dsa"},
	{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 22}, "SLH-DSA-SHA2-192s", "slh-dsa"},
	{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 23}, "SLH-DSA-SHA2-192f", "slh-dsa"},
	{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 24}, "SLH-DSA-SHA2-256s", "slh-dsa"},
	{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 25}, "SLH-DSA-SHA2-256f", "slh-dsa"},
	{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 26}, "SLH-DSA-SHAKE-128s", "slh-dsa"},
	{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 27}, "SLH-DSA-SHAKE-128f", "slh-dsa"},
	{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 28}, "SLH-DSA-SHAKE-192s", "slh-dsa"},
	{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 29}, "SLH-DSA-SHAKE-192f", "slh-dsa"},
	{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 30}, "SLH-DSA-SHAKE-256s", "slh-dsa"},
	{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 31}, "SLH-DSA-SHAKE-256f", "slh-dsa"},
}

func publicKeyBits(key any) int {
	switch key := key.(type) {
	case interface{ Size() int }:
		return key.Size() * 8
	default:
		return 0
	}
}
