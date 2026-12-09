package certinventory

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"
)

func TestInspectClassifiesRSAAndECDSAIndependently(t *testing.T) {
	tests := []struct {
		name              string
		key               crypto.Signer
		publicKey         x509.PublicKeyAlgorithm
		signatureFamily   string
		signatureOID      string
		wantPublicKeyBits int
	}{
		{
			name: "RSA",
			key: func() *rsa.PrivateKey {
				key, err := rsa.GenerateKey(rand.Reader, 2048)
				if err != nil {
					t.Fatal(err)
				}
				return key
			}(),
			publicKey:         x509.RSA,
			signatureFamily:   "rsa",
			signatureOID:      "1.2.840.113549.1.1.11",
			wantPublicKeyBits: 2048,
		},
		{
			name: "ECDSA",
			key: func() *ecdsa.PrivateKey {
				key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				return key
			}(),
			publicKey:       x509.ECDSA,
			signatureFamily: "ecdsa",
			signatureOID:    "1.2.840.10045.4.3.2",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cert := testCertificate(t, test.key)
			metadata := Inspect(cert)
			if metadata.PublicKey.Name != test.publicKey.String() || metadata.PublicKey.Status != Classical {
				t.Fatalf("public key = %#v, want %s classical", metadata.PublicKey, test.publicKey)
			}
			if metadata.Signature.Status != Classical || metadata.Signature.Family != test.signatureFamily || metadata.Signature.OID != test.signatureOID {
				t.Fatalf("signature = %#v", metadata.Signature)
			}
			if metadata.PublicKeyBits != test.wantPublicKeyBits {
				t.Fatalf("public-key bits = %d, want %d", metadata.PublicKeyBits, test.wantPublicKeyBits)
			}
			if metadata.Issuer != "CN=KubePQC test subject" || metadata.Subject != "CN=KubePQC test subject" || metadata.NotBefore.IsZero() || metadata.NotAfter.IsZero() {
				t.Fatalf("certificate identity metadata = %#v", metadata)
			}
		})
	}
}

func TestKnownPostQuantumOIDsAreUnsupportedNotClassical(t *testing.T) {
	tests := []struct {
		name string
		oid  asn1.ObjectIdentifier
		want string
	}{
		{"ML-DSA", asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}, "ml-dsa"},
		{"SLH-DSA", asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 31}, "slh-dsa"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			for _, algorithm := range []Algorithm{
				classifySignature(x509.UnknownSignatureAlgorithm, test.oid),
				classifyPublicKey(x509.UnknownPublicKeyAlgorithm, test.oid),
			} {
				if algorithm.Status != Unsupported || algorithm.Family != test.want || algorithm.OID != test.oid.String() {
					t.Fatalf("algorithm = %#v", algorithm)
				}
				if len(algorithm.NISTStandards) != 1 {
					t.Fatalf("standard mapping = %#v", algorithm.NISTStandards)
				}
			}
		})
	}
}

func TestKnownPostQuantumOIDBecomesSupportedWhenParserRecognizesIt(t *testing.T) {
	// The current standard library has no ML-DSA X.509 enum. Supplying a
	// non-unknown enum models the future parser contract and protects the
	// data-table path from permanently reporting a supported algorithm as
	// unsupported.
	oid := asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}
	algorithm := classifySignature(x509.SHA256WithRSA, oid)
	if algorithm.Name != "ML-DSA-44" || algorithm.Status != PostQuantum || algorithm.Family != "ml-dsa" {
		t.Fatalf("algorithm = %#v", algorithm)
	}
}

func TestUnknownOIDIsNotMisclassified(t *testing.T) {
	oid := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 55555, 1}
	algorithm := classifyPublicKey(x509.UnknownPublicKeyAlgorithm, oid)
	if algorithm.Status != Unknown || algorithm.Family != "unknown" || algorithm.OID != oid.String() {
		t.Fatalf("algorithm = %#v", algorithm)
	}
}

func testCertificate(t *testing.T, key crypto.Signer) *x509.Certificate {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Issuer:       pkix.Name{CommonName: "KubePQC test issuer"},
		Subject:      pkix.Name{CommonName: "KubePQC test subject"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}
