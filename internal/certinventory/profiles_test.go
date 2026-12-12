package certinventory

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"strings"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/slhdsa"
	"github.com/cloudflare/circl/xof"
)

// Produce an actual ML-DSA certificate signature for arbitrary subject keys.
// The tests exercise issuer matching and parameter checks independently of
// the Go version's native support for signing X.509 with ML-DSA.
func signedCertificate(t *testing.T, subject, issuer string, keyOID asn1.ObjectIdentifier, key []byte, edit func(*tbsCertificateWire)) []byte {
	t.Helper()
	marshal := func(v any) []byte {
		raw, err := asn1.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	name := func(cn string) asn1.RawValue {
		return asn1.RawValue{FullBytes: marshal(pkix.Name{CommonName: cn}.ToRDNSequence())}
	}
	tbs := tbsCertificateWire{
		SerialNumber: asn1.RawValue{FullBytes: marshal(1)},
		Signature:    algorithmIdentifier{Algorithm: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}},
		Issuer:       name(issuer), Subject: name(subject), Validity: testValidity(t),
		SubjectPublicKey: subjectPublicKeyInfo{
			Algorithm:        algorithmIdentifier{Algorithm: keyOID},
			SubjectPublicKey: asn1.BitString{Bytes: key, BitLength: len(key) * 8},
		},
	}
	if edit != nil {
		edit(&tbs)
	}
	raw := marshal(tbs)
	_, sk := mldsa44.NewKeyFromSeed(&[mldsa44.SeedSize]byte{1})
	signature := make([]byte, mldsa44.SignatureSize)
	if err := mldsa44.SignTo(sk, raw, nil, false, signature); err != nil {
		t.Fatal(err)
	}
	return marshal(certificateWire{TBSCertificate: asn1.RawValue{FullBytes: raw}, SignatureAlgorithm: tbs.Signature, SignatureValue: asn1.BitString{Bytes: signature, BitLength: len(signature) * 8}})
}

func TestMLKEMKeyIsIndependentOfVerifiedMLDSASignature(t *testing.T) {
	issuerKey, _ := mldsa44.NewKeyFromSeed(&[mldsa44.SeedSize]byte{1})
	issuer := signedCertificate(t, "root", "root", asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}, issuerKey.Bytes(), nil)
	for i, name := range []string{"ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"} {
		t.Run(name, func(t *testing.T) {
			oid := asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, i + 1}
			scheme := mlKEM[oid.String()]
			pk, _ := scheme.DeriveKeyPair(make([]byte, scheme.SeedSize()))
			key, err := pk.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			leaf := signedCertificate(t, "leaf", "root", oid, key, nil)
			m, err := InspectChainDER([][]byte{leaf, issuer})
			if err != nil {
				t.Fatal(err)
			}
			if m.Classification != "pqc" || m.Chain[0].Classification != "pqc" || m.PublicKeyBits != 8*len(key) || m.Chain[0].PublicKeyBits != m.PublicKeyBits {
				t.Fatal("missing ML-KEM public-key wire size or wrong algorithm composition")
			}
			assertIDs(t, m.Chain[0], leaf)
			assertIDs(t, m.Chain[1], issuer)
			if m.PublicKey.Name != name || m.PublicKey.Family != "ml-kem" || m.PublicKey.Recognition != Recognized ||
				len(m.PublicKey.NISTStandards) != 1 || m.PublicKey.NISTStandards[0].ID != "FIPS-203" ||
				m.Signature.Family != "ml-dsa" || m.SignatureVerification.Status != VerificationVerified ||
				m.SignatureVerification.Issuer != "next" || m.Chain[1].SignatureVerification.Issuer != "self" {
				t.Fatalf("unexpected key and signature inventory: %+v", m)
			}
			if got := classifySignature(x509.UnknownSignatureAlgorithm, oid); got.Status != Unknown || got.Family == "ml-kem" {
				t.Fatalf("KEM reported as signature: %+v", got)
			}
			data, err := json.Marshal(m)
			if err != nil || bytes.Contains(data, []byte("BEGIN CERTIFICATE")) || len(data) > 4096 {
				t.Fatalf("inventory should contain metadata only, length=%d", len(data))
			}

			// Non-normalized key bytes and NULL parameters must not pass even
			// when the issuer signed the exact malformed artifact.
			for _, bad := range [][]byte{key[1:], bytes.Repeat([]byte{0xff}, len(key))} {
				malformed := signedCertificate(t, "leaf", "root", oid, bad, nil)
				got, err := InspectChainDER([][]byte{malformed, issuer})
				if err == nil || got.PublicKey.Name != name || got.SignatureVerification.Status == VerificationVerified || got.Chain[0].SPKISHA256 != "" || got.Chain[0].Classification != "unknown" {
					t.Fatalf("malformed %s key accepted", name)
				}
			}
		})
	}
}

func TestInvalidOrMissingIssuer(t *testing.T) {
	oid := asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}
	pk, _ := mldsa44.NewKeyFromSeed(&[mldsa44.SeedSize]byte{1})
	leaf := signedCertificate(t, "leaf", "root", oid, pk.Bytes(), nil)
	other := signedCertificate(t, "other", "other", oid, pk.Bytes(), nil)
	for _, chain := range [][][]byte{{leaf}, {leaf, other}} {
		m, err := InspectChainDER(chain)
		if err != nil || m.SignatureVerification.Status != VerificationUnsupported || m.SignatureVerification.Issuer != "" {
			t.Fatalf("missing issuer: %+v, %v", m.SignatureVerification, err)
		}
	}
	root := signedCertificate(t, "root", "root", oid, pk.Bytes(), nil)
	leaf[len(leaf)-1] ^= 1
	m, err := InspectChainDER([][]byte{leaf, root})
	if err != nil || m.SignatureVerification.Status != VerificationInvalid || m.SignatureVerification.Issuer != "next" {
		t.Fatalf("modified certificate: %+v, %v", m.SignatureVerification, err)
	}
}

func TestFailClosedOnMalformedCertificate(t *testing.T) {
	oid := asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}
	pk, _ := mldsa44.NewKeyFromSeed(&[mldsa44.SeedSize]byte{1})
	for name, edit := range map[string]func(*tbsCertificateWire){
		"public key parameters": func(d *tbsCertificateWire) { d.SubjectPublicKey.Algorithm.Parameters = asn1.NullRawValue },
		"signature parameters":  func(d *tbsCertificateWire) { d.Signature.Parameters = asn1.NullRawValue },
		"invalid validity":      func(d *tbsCertificateWire) { d.Validity = asn1.RawValue{FullBytes: []byte{0x30, 0}} },
		"unusable key bits": func(d *tbsCertificateWire) {
			d.SubjectPublicKey.SubjectPublicKey.BitLength--
			d.SubjectPublicKey.SubjectPublicKey.Bytes[mldsa44.PublicKeySize-1] &= 0xfe
		},
		"KEM signature": func(d *tbsCertificateWire) {
			d.Signature.Algorithm = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 1}
		},
	} {
		t.Run(name, func(t *testing.T) {
			der := signedCertificate(t, "test", "test", oid, pk.Bytes(), edit)
			m, err := InspectChainDER([][]byte{der})
			if err == nil || m.PublicKey.Family != "ml-dsa" || m.SignatureVerification.Status == VerificationVerified {
				t.Fatalf("malformed certificate accepted: %v, %v", m.SignatureVerification, err)
			}
		})
	}
	valid := signedCertificate(t, "test", "test", oid, pk.Bytes(), nil)
	var wire certificateWire
	if _, err := asn1.Unmarshal(valid, &wire); err != nil {
		t.Fatal(err)
	}
	wire.SignatureAlgorithm.Algorithm[8] = 18
	mismatch, err := asn1.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][][]byte{nil, make([][]byte, MaxChainCertificates+1), {make([]byte, MaxCertificateBytes+1)}, {append(valid, 0)}, {mismatch}} {
		m, err := InspectChainDER(bad)
		if err == nil || m.SignatureVerification.Status == VerificationVerified {
			t.Fatalf("invalid input accepted: %v, %v", m.SignatureVerification, err)
		}
	}
}

func TestHashSLHDSAProfiles(t *testing.T) {
	for i, hash := range []string{"SHA256", "SHA256", "SHA512", "SHA512", "SHA512", "SHA512", "SHAKE128", "SHAKE128", "SHAKE256", "SHAKE256", "SHAKE256", "SHAKE256"} {
		pure := asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, i + 20}
		oid := asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, i + 35}
		a := knownOID(oid)
		if a.Family != "slh-dsa" || a.Name != "Hash"+knownOID(pure).Name+"-with-"+hash {
			t.Fatalf("unexpected HashSLH-DSA profile %s = %+v", oid, a)
		}
	}

	// Exercise every prehash type with an independently prepared message.
	for _, tc := range []struct {
		suffix  int
		id      slhdsa.ID
		newHash func() (*slhdsa.PreHash, error)
	}{
		{36, slhdsa.SHA2_128f, func() (*slhdsa.PreHash, error) { return slhdsa.NewPreHashWithHash(crypto.SHA256) }},
		{38, slhdsa.SHA2_192f, func() (*slhdsa.PreHash, error) { return slhdsa.NewPreHashWithHash(crypto.SHA512) }},
		{42, slhdsa.SHAKE_128f, func() (*slhdsa.PreHash, error) { return slhdsa.NewPreHashWithXof(xof.SHAKE128) }},
		{44, slhdsa.SHAKE_192f, func() (*slhdsa.PreHash, error) { return slhdsa.NewPreHashWithXof(xof.SHAKE256) }},
	} {
		t.Run(tc.id.String(), func(t *testing.T) {
			raw := []byte("certificate signature profile test")
			h, err := tc.newHash()
			if err != nil {
				t.Fatal(err)
			}
			if _, err = h.Write(raw); err != nil {
				t.Fatal(err)
			}
			msg, err := h.BuildMessage()
			if err != nil {
				t.Fatal(err)
			}
			pk, sk, err := slhdsa.GenerateKey(strings.NewReader(strings.Repeat("x", 128)), tc.id)
			if err != nil {
				t.Fatal(err)
			}
			key, err := pk.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			sig, err := slhdsa.SignDeterministic(&sk, msg, nil)
			if err != nil {
				t.Fatal(err)
			}
			oid := asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, tc.suffix}
			if v := VerifySLHDSA(oid, key, raw, sig); v.Status != VerificationVerified {
				t.Fatal(v)
			}
			if v := VerifySLHDSA(oid, key, raw, sig[1:]); v.Status != VerificationInvalid {
				t.Fatal(v)
			}
			oid[8] -= 15
			if v := VerifySLHDSA(oid, key, raw, sig); v.Status != VerificationInvalid {
				t.Fatal("prehashed signature accepted as pure")
			}
		})
	}
}
