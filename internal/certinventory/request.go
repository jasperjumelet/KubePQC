package certinventory

import (
	"crypto/x509"
	"encoding/asn1"
	"errors"
)

// InspectRequestDER returns public algorithms only. A PKCS#10 request is
// independent of any issued certificate. Parsing its OIDs does not prove
// possession of a private key, issuer approval, or a valid signature.
func InspectRequestDER(raw []byte) (Algorithm, Algorithm, error) {
	var request struct {
		Info struct {
			Version int
			Subject asn1.RawValue
			Key     subjectPublicKeyInfo
		}
		Signature algorithmIdentifier
		Bits      asn1.BitString
	}
	malformed := errors.New("invalid or oversized PKCS#10 request")
	if len(raw) == 0 || len(raw) > MaxCertificateBytes {
		return Algorithm{}, Algorithm{}, malformed
	}
	if rest, err := asn1.Unmarshal(raw, &request); err != nil || len(rest) != 0 ||
		request.Info.Version != 0 || len(request.Info.Key.Algorithm.Algorithm) > 128 || len(request.Signature.Algorithm) > 128 {
		return Algorithm{}, Algorithm{}, malformed
	}
	csr, err := x509.ParseCertificateRequest(raw)
	if err != nil {
		return Algorithm{}, Algorithm{}, malformed
	}
	return classifyPublicKey(csr.PublicKeyAlgorithm, request.Info.Key.Algorithm.Algorithm),
		classifySignature(csr.SignatureAlgorithm, request.Signature.Algorithm), nil
}
