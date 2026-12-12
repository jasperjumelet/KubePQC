package certinventory

import (
	"bytes"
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

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"github.com/cloudflare/circl/sign/slhdsa"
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
			publicKey:         x509.ECDSA,
			signatureFamily:   "ecdsa",
			signatureOID:      "1.2.840.10045.4.3.2",
			wantPublicKeyBits: 256,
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

func TestMLDSAParameterSetsAreRecognized(t *testing.T) {
	for _, test := range []struct {
		name string
		oid  asn1.ObjectIdentifier
	}{
		{"ML-DSA-44", asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}},
		{"ML-DSA-65", asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}},
		{"ML-DSA-87", asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := knownOID(test.oid)
			if got.Name != test.name || got.Family != "ml-dsa" || got.Status != Unsupported || got.Recognition != Recognized || got.X509ValidationSupport != X509ValidationUnsupported || len(got.NISTStandards) != 1 || got.NISTStandards[0].ID != "FIPS-204" {
				t.Fatalf("algorithm = %#v", got)
			}
		})
	}
}

func TestSLHDSAParameterSetsAreRecognized(t *testing.T) {
	tests := []struct {
		oid  asn1.ObjectIdentifier
		name string
		id   slhdsa.ID
	}{
		{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 20}, "SLH-DSA-SHA2-128s", slhdsa.SHA2_128s},
		{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 21}, "SLH-DSA-SHA2-128f", slhdsa.SHA2_128f},
		{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 22}, "SLH-DSA-SHA2-192s", slhdsa.SHA2_192s},
		{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 23}, "SLH-DSA-SHA2-192f", slhdsa.SHA2_192f},
		{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 24}, "SLH-DSA-SHA2-256s", slhdsa.SHA2_256s},
		{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 25}, "SLH-DSA-SHA2-256f", slhdsa.SHA2_256f},
		{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 26}, "SLH-DSA-SHAKE-128s", slhdsa.SHAKE_128s},
		{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 27}, "SLH-DSA-SHAKE-128f", slhdsa.SHAKE_128f},
		{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 28}, "SLH-DSA-SHAKE-192s", slhdsa.SHAKE_192s},
		{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 29}, "SLH-DSA-SHAKE-192f", slhdsa.SHAKE_192f},
		{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 30}, "SLH-DSA-SHAKE-256s", slhdsa.SHAKE_256s},
		{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 31}, "SLH-DSA-SHAKE-256f", slhdsa.SHAKE_256f},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			algorithm := knownOID(test.oid)
			if algorithm.Name != test.name || algorithm.Family != "slh-dsa" || algorithm.Status != Unsupported || algorithm.Recognition != Recognized || algorithm.X509ValidationSupport != X509ValidationUnsupported || len(algorithm.NISTStandards) != 1 || algorithm.NISTStandards[0].ID != "FIPS-205" {
				t.Fatalf("algorithm = %#v", algorithm)
			}
			profile, ok := slhDSA[test.oid.String()]
			if !ok || profile.id != test.id || profile.prehash != "" {
				t.Fatalf("parameter set = %v, %t; want %v, true", profile, ok, test.id)
			}
		})
	}
}

func TestVerifySLHDSATestVectors(t *testing.T) {
	message := []byte("KubePQC SLH-DSA FIPS 205 verification test vector")
	for _, test := range []struct {
		name string
		oid  asn1.ObjectIdentifier
		id   slhdsa.ID
	}{
		{"SLH-DSA-SHA2-128s", asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 20}, slhdsa.SHA2_128s},
		{"SLH-DSA-SHA2-128f", asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 21}, slhdsa.SHA2_128f},
		{"SLH-DSA-SHA2-192s", asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 22}, slhdsa.SHA2_192s},
		{"SLH-DSA-SHA2-192f", asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 23}, slhdsa.SHA2_192f},
		{"SLH-DSA-SHA2-256s", asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 24}, slhdsa.SHA2_256s},
		{"SLH-DSA-SHA2-256f", asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 25}, slhdsa.SHA2_256f},
		{"SLH-DSA-SHAKE-128s", asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 26}, slhdsa.SHAKE_128s},
		{"SLH-DSA-SHAKE-128f", asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 27}, slhdsa.SHAKE_128f},
		{"SLH-DSA-SHAKE-192s", asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 28}, slhdsa.SHAKE_192s},
		{"SLH-DSA-SHAKE-192f", asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 29}, slhdsa.SHAKE_192f},
		{"SLH-DSA-SHAKE-256s", asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 30}, slhdsa.SHAKE_256s},
		{"SLH-DSA-SHAKE-256f", asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 31}, slhdsa.SHAKE_256f},
	} {
		t.Run(test.name, func(t *testing.T) {
			// Deterministic entropy makes these self-contained FIPS 205 vectors.
			publicKey, privateKey, err := slhdsa.GenerateKey(bytes.NewReader(bytes.Repeat([]byte{byte(test.id)}, 128)), test.id)
			if err != nil {
				t.Fatal(err)
			}
			signature, err := slhdsa.SignDeterministic(&privateKey, slhdsa.NewMessage(message), nil)
			if err != nil {
				t.Fatal(err)
			}
			encodedPublicKey, err := publicKey.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			if got := VerifySLHDSA(test.oid, encodedPublicKey, message, signature); got.Status != VerificationVerified {
				t.Fatalf("valid vector = %#v", got)
			}
			signature[0] ^= 1
			if got := VerifySLHDSA(test.oid, encodedPublicKey, message, signature); got.Status != VerificationInvalid {
				t.Fatalf("modified signature = %#v", got)
			}
		})
	}
	if got := VerifySLHDSA(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 55555, 1}, nil, nil, nil); got.Status != VerificationUnsupported {
		t.Fatalf("unsupported algorithm = %#v", got)
	}
}

func TestVerifyMLDSATestVectors(t *testing.T) {
	message := []byte("KubePQC ML-DSA FIPS 204 verification test vector")
	for _, test := range []struct {
		name string
		oid  asn1.ObjectIdentifier
		sign func() ([]byte, []byte)
	}{
		{
			name: "ML-DSA-44", oid: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17},
			sign: func() ([]byte, []byte) {
				var seed [mldsa44.SeedSize]byte
				for i := range seed {
					seed[i] = byte(i)
				}
				pk, sk := mldsa44.NewKeyFromSeed(&seed)
				sig := make([]byte, mldsa44.SignatureSize)
				if err := mldsa44.SignTo(sk, message, nil, false, sig); err != nil {
					t.Fatal(err)
				}
				return pk.Bytes(), sig
			},
		},
		{
			name: "ML-DSA-65", oid: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18},
			sign: func() ([]byte, []byte) {
				var seed [mldsa65.SeedSize]byte
				for i := range seed {
					seed[i] = byte(i + 1)
				}
				pk, sk := mldsa65.NewKeyFromSeed(&seed)
				sig := make([]byte, mldsa65.SignatureSize)
				if err := mldsa65.SignTo(sk, message, nil, false, sig); err != nil {
					t.Fatal(err)
				}
				return pk.Bytes(), sig
			},
		},
		{
			name: "ML-DSA-87", oid: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19},
			sign: func() ([]byte, []byte) {
				var seed [mldsa87.SeedSize]byte
				for i := range seed {
					seed[i] = byte(i + 2)
				}
				pk, sk := mldsa87.NewKeyFromSeed(&seed)
				sig := make([]byte, mldsa87.SignatureSize)
				if err := mldsa87.SignTo(sk, message, nil, false, sig); err != nil {
					t.Fatal(err)
				}
				return pk.Bytes(), sig
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			publicKey, signature := test.sign()
			if got := VerifyMLDSA(test.oid, publicKey, message, signature); got.Status != VerificationVerified {
				t.Fatalf("valid vector = %#v", got)
			}
			signature[0] ^= 1
			if got := VerifyMLDSA(test.oid, publicKey, message, signature); got.Status != VerificationInvalid {
				t.Fatalf("modified signature = %#v", got)
			}
		})
	}
	if got := VerifyMLDSA(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 55555, 1}, nil, nil, nil); got.Status != VerificationUnsupported {
		t.Fatalf("unsupported algorithm = %#v", got)
	}
}

func testValidity(t *testing.T) asn1.RawValue {
	t.Helper()
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	der, err := asn1.Marshal(struct{ NotBefore, NotAfter time.Time }{start, start.AddDate(1, 0, 0)})
	if err != nil {
		t.Fatal(err)
	}
	return asn1.RawValue{FullBytes: der}
}

func TestInspectChainDERVerifiesMLDSACertificateChain(t *testing.T) {
	oid := asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}
	var seed [mldsa44.SeedSize]byte
	for i := range seed {
		seed[i] = byte(i + 3)
	}
	pk, sk := mldsa44.NewKeyFromSeed(&seed)
	tbs, err := asn1.Marshal(tbsCertificateWire{
		SerialNumber:     asn1.RawValue{FullBytes: []byte{2, 1, 1}},
		Signature:        algorithmIdentifier{Algorithm: oid},
		Issuer:           asn1.RawValue{FullBytes: []byte{0x30, 0}},
		Validity:         testValidity(t),
		Subject:          asn1.RawValue{FullBytes: []byte{0x30, 0}},
		SubjectPublicKey: subjectPublicKeyInfo{Algorithm: algorithmIdentifier{Algorithm: oid}, SubjectPublicKey: asn1.BitString{Bytes: pk.Bytes(), BitLength: len(pk.Bytes()) * 8}},
	})
	if err != nil {
		t.Fatal(err)
	}
	signature := make([]byte, mldsa44.SignatureSize)
	if err := mldsa44.SignTo(sk, tbs, nil, false, signature); err != nil {
		t.Fatal(err)
	}
	der, err := asn1.Marshal(certificateWire{TBSCertificate: asn1.RawValue{FullBytes: tbs}, SignatureAlgorithm: algorithmIdentifier{Algorithm: oid}, SignatureValue: asn1.BitString{Bytes: signature, BitLength: len(signature) * 8}})
	if err != nil {
		t.Fatal(err)
	}
	// Repeating the same certificate must not suggest an independent issuer.
	metadata, err := InspectChainDER([][]byte{der, der})
	if err != nil || metadata.SignatureVerification.Issuer != "self" {
		t.Fatalf("self-signature = %+v, error %v", metadata.SignatureVerification, err)
	}
	if metadata.PublicKey.Name != "ML-DSA-44" || metadata.Signature.Name != "ML-DSA-44" || metadata.SignatureVerification.Status != VerificationVerified || len(metadata.Chain) != 2 || metadata.Chain[0].SignatureVerification.Status != VerificationVerified || metadata.Chain[1].SignatureVerification.Status != VerificationVerified {
		t.Fatalf("metadata = %#v", metadata)
	}
}

func TestInspectChainDERVerifiesSLHDSACertificateChain(t *testing.T) {
	oid := asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 21} // SHA2-128f
	publicKey, privateKey, err := slhdsa.GenerateKey(bytes.NewReader(bytes.Repeat([]byte{0x42}, 128)), slhdsa.SHA2_128f)
	if err != nil {
		t.Fatal(err)
	}
	encodedPublicKey, err := publicKey.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	tbs, err := asn1.Marshal(tbsCertificateWire{
		SerialNumber:     asn1.RawValue{FullBytes: []byte{2, 1, 1}},
		Signature:        algorithmIdentifier{Algorithm: oid},
		Issuer:           asn1.RawValue{FullBytes: []byte{0x30, 0}},
		Validity:         testValidity(t),
		Subject:          asn1.RawValue{FullBytes: []byte{0x30, 0}},
		SubjectPublicKey: subjectPublicKeyInfo{Algorithm: algorithmIdentifier{Algorithm: oid}, SubjectPublicKey: asn1.BitString{Bytes: encodedPublicKey, BitLength: len(encodedPublicKey) * 8}},
	})
	if err != nil {
		t.Fatal(err)
	}
	signature, err := slhdsa.SignDeterministic(&privateKey, slhdsa.NewMessage(tbs), nil)
	if err != nil {
		t.Fatal(err)
	}
	der, err := asn1.Marshal(certificateWire{TBSCertificate: asn1.RawValue{FullBytes: tbs}, SignatureAlgorithm: algorithmIdentifier{Algorithm: oid}, SignatureValue: asn1.BitString{Bytes: signature, BitLength: len(signature) * 8}})
	if err != nil {
		t.Fatal(err)
	}
	metadata, err := InspectChainDER([][]byte{der, der})
	if err != nil {
		t.Fatal(err)
	}
	if metadata.PublicKeyBits != 8*len(encodedPublicKey) || metadata.Chain[0].PublicKeyBits != metadata.PublicKeyBits || metadata.Classification != "pqc" || metadata.Chain[1].Classification != "pqc" {
		t.Fatal("missing SLH-DSA public-key wire size or wrong algorithm composition")
	}
	assertIDs(t, metadata.Chain[0], der)
	if metadata.PublicKey.Name != "SLH-DSA-SHA2-128f" || metadata.Signature.Name != "SLH-DSA-SHA2-128f" || metadata.SignatureVerification.Status != VerificationVerified || len(metadata.Chain) != 2 || metadata.Chain[0].SignatureVerification.Status != VerificationVerified || metadata.Chain[1].SignatureVerification.Status != VerificationVerified {
		t.Fatalf("metadata = %#v", metadata)
	}
}

func TestUnrelatedX509EnumCannotClaimMLDSASupport(t *testing.T) {
	oid := asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}
	algorithm := classifySignature(x509.SHA256WithRSA, oid)
	if algorithm.Name != "ML-DSA-44" || algorithm.Status != Unsupported || algorithm.Recognition != Recognized || algorithm.X509ValidationSupport != X509ValidationUnsupported || algorithm.Family != "ml-dsa" {
		t.Fatalf("algorithm = %#v", algorithm)
	}
}

func TestUnknownOIDIsNotMisclassified(t *testing.T) {
	oid := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 55555, 1}
	algorithm := classifyPublicKey(x509.UnknownPublicKeyAlgorithm, oid)
	if algorithm.Status != Unknown || algorithm.Recognition != RecognitionUnknown || algorithm.X509ValidationSupport != X509ValidationUnknown || algorithm.Family != "unknown" || algorithm.OID != oid.String() {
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
