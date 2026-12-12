package certinventory

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"testing"
)

func TestInspectRequestDER(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		t.Fatal(err)
	}
	pub, sig, err := InspectRequestDER(der)
	if err != nil || pub.Name != "Ed25519" || sig.Name != "Ed25519" {
		t.Fatal("missing classical CSR algorithms")
	}
	for _, bad := range [][]byte{nil, append(der, 0), make([]byte, MaxCertificateBytes+1)} {
		if _, _, err := InspectRequestDER(bad); err == nil {
			t.Fatal("accepted malformed CSR")
		}
	}
}

func TestRequestRecognizesSLHDSAOIDsWithoutValidating(t *testing.T) {
	// Contains only identifiers. Deliberately no real key or signature.
	id := algorithmIdentifier{Algorithm: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 21}}
	info := struct {
		Version    int
		Subject    asn1.RawValue
		Key        subjectPublicKeyInfo
		Attributes []asn1.RawValue `asn1:"tag:0"`
	}{Subject: asn1.RawValue{FullBytes: []byte{0x30, 0x00}}, Key: subjectPublicKeyInfo{Algorithm: id}}
	payload, err := asn1.Marshal(info)
	if err != nil {
		t.Fatal(err)
	}
	der, err := asn1.Marshal(certificateWire{TBSCertificate: asn1.RawValue{FullBytes: payload}, SignatureAlgorithm: id})
	if err != nil {
		t.Fatal(err)
	}
	pub, sig, err := InspectRequestDER(der)
	if err != nil || pub.Family != "slh-dsa" || sig.Family != "slh-dsa" {
		t.Fatal("unrecognized SLH-DSA request identifiers")
	}
}
