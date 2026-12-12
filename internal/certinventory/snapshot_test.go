package certinventory

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/asn1"
	"encoding/json"
	"strings"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
)

func TestSnapshotRoundTrip(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pkey, _ := mldsa44.NewKeyFromSeed(&[mldsa44.SeedSize]byte{1})
	for class, der := range map[string][]byte{
		"classical":    testCertificate(t, priv).Raw,
		"pqc":          signedCertificate(t, "root", "root", asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}, pkey.Bytes(), nil),
		"hybrid-mixed": signedCertificate(t, "leaf", "root", asn1.ObjectIdentifier{1, 3, 101, 112}, pub, nil),
		"unknown":      signedCertificate(t, "leaf", "root", asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 55555, 1}, pub, nil),
	} {
		t.Run(class, func(t *testing.T) {
			before, err := InspectChainDER([][]byte{der})
			if err != nil {
				t.Fatal(err)
			}
			raw, err := json.Marshal(before.Snapshot())
			if err != nil || len(raw) > 240 || strings.Contains(string(raw), "55555") || strings.Contains(string(raw), "CN=") || strings.Contains(string(raw), "root") || strings.Contains(string(raw), "leaf") {
				t.Fatal("snapshot retained identifying details")
			}
			var imported Snapshot
			if err := json.Unmarshal(raw, &imported); err != nil {
				t.Fatal(err)
			}
			after, ok := imported.Metadata()
			if !ok || after.PublicKey.Name != before.PublicKey.Name || after.PublicKeyBits != before.PublicKeyBits || after.Signature.Name != before.Signature.Name ||
				after.Issuer != before.issuerDigest || after.Subject != "" || after.Classification != class || after.CertificateType != before.CertificateType || !after.NotAfter.Equal(before.NotAfter) {
				t.Fatal("snapshot lost certificate details")
			}
			if after.SignatureVerification.Status != VerificationNotAttempted || len(after.Chain) != 1 || after.Chain[0].SignatureVerification.Status != VerificationNotAttempted {
				t.Fatal("snapshot must not imply verification")
			}
		})
	}
}

func TestSnapshotRejectsUnexpectedFields(t *testing.T) {
	valid := Snapshot{Key: "Ed25519", Signature: "Ed25519", Type: "server-and-client", Bits: 256, Issuer: "sha256:" + strings.Repeat("a", 64), Expires: 1800000000}
	if _, ok := valid.Metadata(); !ok {
		t.Fatal("valid snapshot rejected")
	}
	for name, alter := range map[string]func(*Snapshot){
		"unrecognized key":       func(s *Snapshot) { s.Key = "other" },
		"unrecognized signature": func(s *Snapshot) { s.Signature = "other" },
		"unrecognized role":      func(s *Snapshot) { s.Type = "trusted" },
		"raw DN":                 func(s *Snapshot) { s.Issuer = "CN=issuer" },
		"uppercase":              func(s *Snapshot) { s.Issuer = "sha256:" + strings.Repeat("A", 64) },
		"short digest":           func(s *Snapshot) { s.Issuer = s.Issuer[:70] },
		"invalid expiry":         func(s *Snapshot) { s.Expires = 253402300800 },
		"invalid bits":           func(s *Snapshot) { s.Bits = 0 },
		"ML-KEM signature":       func(s *Snapshot) { s.Signature = mlKEM[kemOID+"2"].Name() },
		"ML-KEM key length":      func(s *Snapshot) { s.Key = mlKEM[kemOID+"2"].Name() },
		"ML-DSA key length":      func(s *Snapshot) { s.Key = mlDSA[sigOID+"17"].Name() },
		"SLH-DSA key length":     func(s *Snapshot) { s.Key = knownOIDString(sigOID + "25").Name },
	} {
		t.Run(name, func(t *testing.T) {
			s := valid
			alter(&s)
			if _, ok := s.Metadata(); ok {
				t.Fatal("accepted invalid snapshot")
			}
		})
	}
}

func TestSnapshotRegisteredPQCAlgorithms(t *testing.T) {
	check := func(id string, bits int, canSign bool) {
		t.Helper()
		alg := knownOIDString(id)
		key, ok := snapshotKeys[alg.Name]
		if !ok || key.OID != id || !snapshotKeyBits(key, bits) {
			t.Fatalf("missing key %s", id)
		}
		sig, ok := snapshotSignatures[alg.Name]
		if ok != canSign || canSign && sig.OID != id {
			t.Fatalf("signature mismatch %s", id)
		}
	}
	for id, scheme := range mlKEM {
		check(id, 8*scheme.PublicKeySize(), false)
	}
	for id, scheme := range mlDSA {
		check(id, 8*scheme.PublicKeySize(), true)
	}
	for id, profile := range slhDSA {
		check(id, 8*profile.id.Scheme().PublicKeySize(), true)
	}
}
