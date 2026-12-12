package certinventory

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"

	"github.com/cloudflare/circl/kem"
	"github.com/cloudflare/circl/kem/mlkem/mlkem1024"
	"github.com/cloudflare/circl/kem/mlkem/mlkem512"
	"github.com/cloudflare/circl/kem/mlkem/mlkem768"
	"github.com/cloudflare/circl/sign"
	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"github.com/cloudflare/circl/sign/slhdsa"
	"github.com/jasperjumelet/kubepqc/internal/standards"
)

// Keep the identifier and the exact implementation used for each parameter
// set together. ML-KEM identifiers (RFC 9935) are for public keys only.
const (
	kemOID = "2.16.840.1.101.3.4.4."
	sigOID = "2.16.840.1.101.3.4.3."
)

var mlKEM = map[string]kem.Scheme{
	kemOID + "1": mlkem512.Scheme(),
	kemOID + "2": mlkem768.Scheme(),
	kemOID + "3": mlkem1024.Scheme(),
}

// RFC 9881 excludes HashML-DSA from PKIX.
var mlDSA = map[string]sign.Scheme{
	sigOID + "17": mldsa44.Scheme(),
	sigOID + "18": mldsa65.Scheme(),
	sigOID + "19": mldsa87.Scheme(),
}

type slhProfile struct {
	id      slhdsa.ID
	prehash string
}

// RFC 9909 section 3. Pure and pre-hashed keys have different OIDs even
// when they use the same underlying parameter set.
var slhDSA = map[string]slhProfile{
	sigOID + "20": {slhdsa.SHA2_128s, ""},
	sigOID + "21": {slhdsa.SHA2_128f, ""},
	sigOID + "22": {slhdsa.SHA2_192s, ""},
	sigOID + "23": {slhdsa.SHA2_192f, ""},
	sigOID + "24": {slhdsa.SHA2_256s, ""},
	sigOID + "25": {slhdsa.SHA2_256f, ""},
	sigOID + "26": {slhdsa.SHAKE_128s, ""},
	sigOID + "27": {slhdsa.SHAKE_128f, ""},
	sigOID + "28": {slhdsa.SHAKE_192s, ""},
	sigOID + "29": {slhdsa.SHAKE_192f, ""},
	sigOID + "30": {slhdsa.SHAKE_256s, ""},
	sigOID + "31": {slhdsa.SHAKE_256f, ""},
	sigOID + "35": {slhdsa.SHA2_128s, "SHA256"},
	sigOID + "36": {slhdsa.SHA2_128f, "SHA256"},
	sigOID + "37": {slhdsa.SHA2_192s, "SHA512"},
	sigOID + "38": {slhdsa.SHA2_192f, "SHA512"},
	sigOID + "39": {slhdsa.SHA2_256s, "SHA512"},
	sigOID + "40": {slhdsa.SHA2_256f, "SHA512"},
	sigOID + "41": {slhdsa.SHAKE_128s, "SHAKE128"},
	sigOID + "42": {slhdsa.SHAKE_128f, "SHAKE128"},
	sigOID + "43": {slhdsa.SHAKE_192s, "SHAKE256"},
	sigOID + "44": {slhdsa.SHAKE_192f, "SHAKE256"},
	sigOID + "45": {slhdsa.SHAKE_256s, "SHAKE256"},
	sigOID + "46": {slhdsa.SHAKE_256f, "SHAKE256"},
}

func knownOID(oid asn1.ObjectIdentifier) Algorithm {
	return knownOIDString(oid.String())
}

func knownOIDString(id string) Algorithm {
	var name, family string
	switch {
	case mlKEM[id] != nil:
		name, family = mlKEM[id].Name(), "ml-kem"
	case mlDSA[id] != nil:
		name, family = mlDSA[id].Name(), "ml-dsa"
	case slhDSA[id].id.IsValid():
		profile := slhDSA[id]
		name, family = profile.id.String(), "slh-dsa"
		if profile.prehash != "" {
			name = "Hash" + name + "-with-" + profile.prehash
		}
	default:
		return Algorithm{}
	}
	return Algorithm{Name: name, Family: family, Recognition: Recognized, X509ValidationSupport: X509ValidationUnsupported, Status: Unsupported, OID: id, NISTStandards: standards.ForAlgorithm(family)}
}

func classifyPublicKey(algorithm x509.PublicKeyAlgorithm, oid asn1.ObjectIdentifier) Algorithm {
	if known := knownOID(oid); known.Name != "" {
		if known.Family == "ml-dsa" && algorithm.String() == "ML-DSA" {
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
		if known.Family == "ml-kem" {
			return unknownAlgorithm(oid)
		}
		if algorithm.String() == known.Name {
			known.Status = PostQuantum
			known.X509ValidationSupport = X509ValidationSupported
		}
		return known
	}
	if family := signatureFamily(algorithm); family != "" {
		return Algorithm{Name: algorithm.String(), Family: family, Recognition: Recognized, X509ValidationSupport: X509ValidationSupported, Status: Classical, OID: oid.String()}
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
		return ""
	}
}

func unknownAlgorithm(oid asn1.ObjectIdentifier) Algorithm {
	result := Algorithm{Name: "Unknown", Family: "unknown", Recognition: RecognitionUnknown, X509ValidationSupport: X509ValidationUnknown, Status: Unknown}
	if len(oid) > 0 {
		result.OID = oid.String()
	}
	return result
}

func publicKeyBits(key any) int {
	switch key := key.(type) {
	case *rsa.PublicKey:
		return key.N.BitLen()
	case *ecdsa.PublicKey:
		return key.Curve.Params().BitSize
	case ed25519.PublicKey:
		return len(key) * 8
	default:
		// Parameter-set numbers are not cryptographic key sizes.
		return 0
	}
}
