// Command certfixtures generates non-production certificate-chain inventory
// fixtures for the Minikube integration suite. Its output directory must be
// outside the repository because it contains test-only private-key material.
package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"flag"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

var mlDSA65OID = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}

type algorithmIdentifier struct{ Algorithm asn1.ObjectIdentifier }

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

func main() {
	outputDir := flag.String("output-dir", "", "temporary directory for generated fixture material")
	flag.Parse()
	if *outputDir == "" {
		fail("--output-dir is required")
	}
	if err := os.MkdirAll(*outputDir, 0o700); err != nil {
		fail("create output directory: %v", err)
	}

	rootDER, rootKey := classicalRoot()
	intermediateDER, intermediateKey := classicalCA("KubePQC fixture intermediate", rootDER, rootKey)
	leafDER := classicalLeaf(intermediateDER, intermediateKey)
	writeChain(*outputDir, "classical-chain", leafDER, intermediateDER, rootDER)

	pqcDER := mlDSASelfSigned()
	writeChain(*outputDir, "pqc-incomplete", pqcDER)
	// The duplicated ML-DSA certificate models a PQC-signed leaf and issuer;
	// the classical root makes the available signature inventory mixed. The
	// fixture intentionally does not claim a trusted X.509 path.
	writeChain(*outputDir, "mixed-chain", pqcDER, pqcDER, rootDER)
}

func classicalRoot() ([]byte, crypto.Signer) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		fail("generate root key: %v", err)
	}
	template := certificateTemplate("KubePQC fixture root", true)
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		fail("create root certificate: %v", err)
	}
	return der, key
}

func classicalCA(name string, issuerDER []byte, issuerKey crypto.Signer) ([]byte, crypto.Signer) {
	issuer, err := x509.ParseCertificate(issuerDER)
	if err != nil {
		fail("parse issuer certificate: %v", err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		fail("generate intermediate key: %v", err)
	}
	der, err := x509.CreateCertificate(rand.Reader, certificateTemplate(name, true), issuer, key.Public(), issuerKey)
	if err != nil {
		fail("create intermediate certificate: %v", err)
	}
	return der, key
}

func classicalLeaf(issuerDER []byte, issuerKey crypto.Signer) []byte {
	issuer, err := x509.ParseCertificate(issuerDER)
	if err != nil {
		fail("parse intermediate certificate: %v", err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		fail("generate leaf key: %v", err)
	}
	template := certificateTemplate("classical-chain.fixture", false)
	template.DNSNames = []string{"classical-chain.fixture"}
	der, err := x509.CreateCertificate(rand.Reader, template, issuer, key.Public(), issuerKey)
	if err != nil {
		fail("create leaf certificate: %v", err)
	}
	return der
}

func certificateTemplate(commonName string, isCA bool) *x509.Certificate {
	now := time.Now().UTC()
	return &x509.Certificate{
		SerialNumber:          big.NewInt(now.UnixNano()),
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  isCA,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
	}
}

func mlDSASelfSigned() []byte {
	var seed [mldsa65.SeedSize]byte
	if _, err := rand.Read(seed[:]); err != nil {
		fail("generate ML-DSA seed: %v", err)
	}
	publicKey, privateKey := mldsa65.NewKeyFromSeed(&seed)
	tbs, err := asn1.Marshal(tbsCertificateWire{
		SerialNumber:     asn1.RawValue{FullBytes: []byte{2, 1, 1}},
		Signature:        algorithmIdentifier{Algorithm: mlDSA65OID},
		Issuer:           asn1.RawValue{FullBytes: []byte{0x30, 0}},
		Validity:         asn1.RawValue{FullBytes: []byte{0x30, 0}},
		Subject:          asn1.RawValue{FullBytes: []byte{0x30, 0}},
		SubjectPublicKey: subjectPublicKeyInfo{Algorithm: algorithmIdentifier{Algorithm: mlDSA65OID}, SubjectPublicKey: asn1.BitString{Bytes: publicKey.Bytes(), BitLength: mldsa65.PublicKeySize * 8}},
	})
	if err != nil {
		fail("encode ML-DSA TBS certificate: %v", err)
	}
	signature := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(privateKey, tbs, nil, false, signature); err != nil {
		fail("sign ML-DSA certificate: %v", err)
	}
	der, err := asn1.Marshal(certificateWire{TBSCertificate: asn1.RawValue{FullBytes: tbs}, SignatureAlgorithm: algorithmIdentifier{Algorithm: mlDSA65OID}, SignatureValue: asn1.BitString{Bytes: signature, BitLength: len(signature) * 8}})
	if err != nil {
		fail("encode ML-DSA certificate: %v", err)
	}
	return der
}

func writeChain(outputDir, name string, certificates ...[]byte) {
	certificatePath := filepath.Join(outputDir, name+".crt")
	file, err := os.OpenFile(certificatePath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		fail("create %s: %v", certificatePath, err)
	}
	defer file.Close()
	for _, certificate := range certificates {
		if err := pem.Encode(file, &pem.Block{Type: "CERTIFICATE", Bytes: certificate}); err != nil {
			fail("write %s: %v", certificatePath, err)
		}
	}
	// The inventory fixtures are not TLS servers, but Kubernetes requires this
	// key entry for a TLS Secret. This unrelated, ephemeral key is never used
	// by KubePQC and is kept only in the temporary output directory.
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		fail("generate fixture TLS key: %v", err)
	}
	keyPath := filepath.Join(outputDir, name+".key")
	keyFile, err := os.OpenFile(keyPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		fail("create %s: %v", keyPath, err)
	}
	defer keyFile.Close()
	if err := pem.Encode(keyFile, &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}); err != nil {
		fail("write %s: %v", keyPath, err)
	}
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}
