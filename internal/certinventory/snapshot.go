package certinventory

import (
	"crypto/x509"
	"regexp"
	"time"
)

// Snapshot is the compact form consumed across the node collector boundary.
// It carries neither raw DNs nor chain or signature verification claims.
type Snapshot struct {
	Key       string `json:"k"`
	Signature string `json:"s"`
	Issuer    string `json:"i"`
	Type      string `json:"t"`
	Bits      int    `json:"b"`
	Expires   int64  `json:"e"`
}

// Snapshot describes one successfully inspected certificate. Do not retain
// arbitrary OIDs or substitute the original issuer if the digest is missing.
func (m Metadata) Snapshot() Snapshot {
	if !m.CertificateParsed || m.Classification != certificateClass(m.PublicKey, m.Signature) {
		return Snapshot{}
	}
	return Snapshot{
		Key: m.PublicKey.Name, Signature: m.Signature.Name, Issuer: m.issuerDigest,
		Type: m.CertificateType, Bits: m.PublicKeyBits, Expires: m.NotAfter.Unix(),
	}
}

var snapshotIssuer = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// Use the same names as the DER collector. Retain the registered parameter
// sets, but a node observation cannot attest to the parser's capabilities.
var snapshotKeys, snapshotSignatures = snapshotAlgorithms()

func snapshotAlgorithms() (map[string]Algorithm, map[string]Algorithm) {
	unknown := unknownAlgorithm(nil)
	keys := map[string]Algorithm{unknown.Name: unknown}
	sigs := map[string]Algorithm{unknown.Name: unknown}
	for _, alg := range []x509.PublicKeyAlgorithm{x509.RSA, x509.ECDSA, x509.Ed25519} {
		key := classifyPublicKey(alg, nil)
		keys[key.Name] = key
	}
	for alg := x509.MD2WithRSA; alg <= x509.PureEd25519; alg++ {
		if signatureFamily(alg) != "" {
			sig := classifySignature(alg, nil)
			sigs[sig.Name] = sig
		}
	}
	add := func(oid string) {
		a := knownOIDString(oid)
		a.X509ValidationSupport = X509ValidationUnknown
		keys[a.Name] = a
		if a.Family != "ml-kem" {
			sigs[a.Name] = a
		}
	}
	for id := range mlKEM {
		add(id)
	}
	for id := range mlDSA {
		add(id)
	}
	for id := range slhDSA {
		add(id)
	}
	return keys, sigs
}

func snapshotKeyBits(a Algorithm, bits int) bool {
	switch a.Family {
	case "ml-kem":
		return bits == 8*mlKEM[a.OID].PublicKeySize()
	case "ml-dsa":
		return bits == 8*mlDSA[a.OID].PublicKeySize()
	case "slh-dsa":
		return bits == 8*slhDSA[a.OID].id.Scheme().PublicKeySize()
	case "ed25519":
		return bits == 256
	case "ecdsa":
		return bits == 224 || bits == 256 || bits == 384 || bits == 521
	case "rsa":
		return bits > 0 && bits <= MaxCertificateBytes*8
	default:
		return bits == 0
	}
}

// Metadata accepts only a closed vocabulary of observations. Validation of
// the snapshot format does not imply any trust in the source or certificate.
func (s Snapshot) Metadata() (Metadata, bool) {
	switch s.Type {
	case "ca", "server", "client", "server-and-client", "unknown":
	default:
		return Metadata{}, false
	}
	key, keyOK := snapshotKeys[s.Key]
	sig, sigOK := snapshotSignatures[s.Signature]
	if !keyOK || !sigOK || !snapshotKeyBits(key, s.Bits) || !snapshotIssuer.MatchString(s.Issuer) {
		return Metadata{}, false
	}
	expiry := time.Unix(s.Expires, 0).UTC()
	if expiry.Year() < 1 || expiry.Year() > 9999 {
		return Metadata{}, false
	}
	m := Metadata{
		CertificateParsed: true, PublicKey: key, PublicKeyBits: s.Bits, Signature: sig,
		Issuer: s.Issuer, issuerDigest: s.Issuer, NotAfter: expiry,
		CertificateType: s.Type, Classification: certificateClass(key, sig),
		SignatureVerification: Verification{Status: VerificationNotAttempted},
	}
	m.Chain = []ChainEntry{m.chainEntry()}
	return m, true
}
