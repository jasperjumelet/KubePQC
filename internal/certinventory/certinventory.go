// Package certinventory extracts certificate authentication metadata without
// making a trust or key-exchange decision.
package certinventory

import (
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

// Algorithm is one algorithm identifier from a certificate. OID is included
// even for unsupported algorithms so that a later parser can be matched to
// previously recorded evidence without retaining certificate contents.
type Algorithm struct {
	Name          string                `json:"name"`
	Family        string                `json:"family"`
	OID           string                `json:"oid,omitempty"`
	Status        Status                `json:"status"`
	NISTStandards []standards.Reference `json:"nistStandards,omitempty"`
}

// Metadata contains the non-secret, leaf-certificate inventory recorded with
// a scanner finding. It deliberately excludes PEM/DER certificate data and
// serial numbers.
type Metadata struct {
	PublicKey         Algorithm `json:"publicKey"`
	Signature         Algorithm `json:"signature"`
	Issuer            string    `json:"issuer,omitempty"`
	Subject           string    `json:"subject,omitempty"`
	NotBefore         time.Time `json:"notBefore,omitempty"`
	NotAfter          time.Time `json:"notAfter,omitempty"`
	PublicKeyBits     int       `json:"publicKeyBits,omitempty"`
	CertificateParsed bool      `json:"certificateParsed"`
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
		PublicKey:         classifyPublicKey(cert.PublicKeyAlgorithm, nil),
		Signature:         classifySignature(cert.SignatureAlgorithm, nil),
		Issuer:            cert.Issuer.String(),
		Subject:           cert.Subject.String(),
		NotBefore:         cert.NotBefore.UTC(),
		NotAfter:          cert.NotAfter.UTC(),
		PublicKeyBits:     publicKeyBits(cert.PublicKey),
		CertificateParsed: true,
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
		Signature: classifySignature(x509.UnknownSignatureAlgorithm, signatureOID),
		PublicKey: classifyPublicKey(x509.UnknownPublicKeyAlgorithm, publicKeyOID),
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
		}
		return known
	}
	switch algorithm {
	case x509.RSA:
		return Algorithm{Name: "RSA", Family: "rsa", Status: Classical, OID: oid.String()}
	case x509.ECDSA:
		return Algorithm{Name: "ECDSA", Family: "ecdsa", Status: Classical, OID: oid.String()}
	case x509.Ed25519:
		return Algorithm{Name: "Ed25519", Family: "ed25519", Status: Classical, OID: oid.String()}
	default:
		return unknownAlgorithm(oid)
	}
}

func classifySignature(algorithm x509.SignatureAlgorithm, oid asn1.ObjectIdentifier) Algorithm {
	if known := knownOID(oid); known.Name != "" {
		if algorithm != x509.UnknownSignatureAlgorithm {
			known.Status = PostQuantum
		}
		return known
	}
	if algorithm != x509.UnknownSignatureAlgorithm {
		return Algorithm{Name: algorithm.String(), Family: signatureFamily(algorithm), Status: Classical, OID: oid.String()}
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
	result := Algorithm{Name: "Unknown", Family: "unknown", Status: Unknown}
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
			return Algorithm{Name: known.name, Family: known.family, Status: Unsupported, OID: oid.String(), NISTStandards: standards.ForAlgorithm(known.family)}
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
