package certinventory

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
)

func TestPerCertificateDetails(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test issuer"},
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		NotBefore:   start, NotAfter: start.AddDate(3, 0, 0),
	}
	rawCA, err := x509.CreateCertificate(rand.Reader, ca, ca, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	leafPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		role   string
		usages []x509.ExtKeyUsage
	}{
		{"server", []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}},
		{"client", []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}},
		{"server-and-client", []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}},
		{"unknown", nil},
		{"unknown", []x509.ExtKeyUsage{x509.ExtKeyUsageAny}},
		{"unknown", []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}},
	} {
		t.Run(tc.role, func(t *testing.T) {
			leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "test leaf"}, ExtKeyUsage: tc.usages, NotBefore: start, NotAfter: start.AddDate(1, 0, 0)}
			der, err := x509.CreateCertificate(rand.Reader, leaf, ca, leafPub, priv)
			if err != nil {
				t.Fatal(err)
			}
			m, err := InspectChainDER([][]byte{der, rawCA})
			if err != nil || len(m.Chain) != 2 {
				t.Fatal("incomplete Ed25519 inventory")
			}
			if m.CertificateType != tc.role || m.Classification != "classical" || m.PublicKeyBits != 256 {
				t.Fatal("wrong leaf details")
			}
			for i, entry := range m.Chain {
				want := []string{tc.role, "ca"}[i]
				expiry := []time.Time{leaf.NotAfter, ca.NotAfter}[i]
				if entry.CertificateType != want || entry.Classification != "classical" || entry.PublicKeyBits != 256 || entry.Issuer != "CN=test issuer" || entry.NotAfter == nil || !entry.NotAfter.Equal(expiry) {
					t.Fatalf("incorrect metadata at chain index %d", i)
				}
				encoded, err := json.Marshal(entry)
				if err != nil {
					t.Fatal(err)
				}
				var fields map[string]any
				if json.Unmarshal(encoded, &fields) != nil {
					t.Fatal("invalid JSON")
				}
				for _, field := range []string{"publicKey", "publicKeyBits", "signature", "issuer", "notAfter", "classification", "certificateType"} {
					if fields[field] == nil {
						t.Fatalf("missing JSON field %s", field)
					}
				}
			}
			parsed, err := x509.ParseCertificate(der)
			if err != nil {
				t.Fatal(err)
			}
			expected := fmt.Sprintf("sha256:%x", sha256.Sum256(parsed.RawIssuer))
			m.RedactNames()
			body, err := json.Marshal(m)
			if err != nil || m.Issuer != expected || m.Chain[0].Issuer != expected || m.Chain[1].Issuer != expected || strings.Contains(string(body), "test issuer") || strings.Contains(string(body), "test leaf") {
				t.Fatal("missing or inconsistent issuer redaction")
			}
		})
	}
}

func TestCertificateCompositionIndependentFromChain(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pkey, _ := mldsa44.NewKeyFromSeed(&[mldsa44.SeedSize]byte{1})
	oid := asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}
	root := signedCertificate(t, "root", "root", oid, pkey.Bytes(), nil)
	mixed := signedCertificate(t, "leaf", "root", asn1.ObjectIdentifier{1, 3, 101, 112}, pub, nil)
	for _, tamper := range []bool{false, true} {
		expected := VerificationVerified
		if tamper {
			mixed[len(mixed)-1] ^= 1
			expected = VerificationInvalid
		}
		m, err := InspectChainDER([][]byte{mixed, root})
		if err != nil {
			t.Fatal(err)
		}
		if m.Classification != "hybrid-mixed" || m.Chain[0].Classification != "hybrid-mixed" || m.Chain[0].SignatureVerification.Status != expected ||
			m.Chain[1].Classification != "pqc" || m.Chain[1].PublicKeyBits != 8*len(pkey.Bytes()) || m.Chain[1].Issuer != "CN=root" {
			t.Fatal("mixed algorithm composition must not imply a verified signature")
		}
	}
	unknown := signedCertificate(t, "test", "root", asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 55555, 1}, pub, nil)
	m, err := InspectChainDER([][]byte{unknown, root})
	if err != nil || m.Classification != "unknown" || m.Chain[0].Classification != "unknown" || m.Chain[0].PublicKeyBits != 0 {
		t.Fatal("unrecognized key must stay unknown")
	}
	bad, err := InspectChainDER([][]byte{{0x30, 0}})
	if err == nil || bad.Chain[0].NotAfter != nil || bad.Chain[0].CertificateType != "unknown" || bad.Classification != "unknown" {
		t.Fatal("unparseable entry classified")
	}
}
