package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/jasperjumelet/kubepqc/internal/certinventory"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestTLSSecretChainFraming(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"},
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		NotBefore: time.Unix(1_750_000_000, 0), NotAfter: time.Unix(2_000_000_000, 0),
	}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	valid := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	chain := bytes.ReplaceAll(bytes.Repeat(valid, 2), []byte("\n"), []byte("\r\n"))
	for _, tc := range []struct {
		name string
		raw  []byte
		want int
	}{
		{"single DER", der, 1},
		{"trailing DER bytes", append(bytes.Clone(der), 0), 0},
		{"concatenated DER", bytes.Repeat(der, 2), 0},
		{"mixed DER and PEM", append(bytes.Clone(der), valid...), 0},
		{"PEM chain", chain, 2},
		{"PEM with whitespace", []byte("\r\n" + string(valid) + " \t\n"), 1},
		{"too many certificates", bytes.Repeat(valid, certinventory.MaxChainCertificates+1), 0},
		{"oversized certificate", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: make([]byte, certinventory.MaxCertificateBytes+1)}), 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := certificateDERs(tc.raw)
			if (err != nil) != (tc.want == 0) || len(got) != tc.want {
				t.Fatal("unexpected certificate framing result")
			}
			for _, cert := range got {
				if !bytes.Equal(der, cert) {
					t.Fatal("DER data changed during decoding")
				}
			}
		})
	}

	// A later CA must never take the place of a damaged leaf, even when
	// pem.Decode would silently skip to the next valid certificate.
	const start = "-----BEGIN CERTIFICATE-----\n"
	const broken = start + "redact-secret!\n-----END CERTIFICATE-----\n"
	for name, input := range map[string]string{
		"bad base64":          broken + string(valid),
		"truncated leaf":      start + "redact-secret\n" + string(valid),
		"damaged start":       "----BEGIN CERTIFICATE-----\nredact-secret\n-----END CERTIFICATE-----\n" + string(valid),
		"empty leaf":          start + "-----END CERTIFICATE-----\n" + string(valid),
		"broken intermediate": string(valid) + broken + string(valid),
		"broken tail":         string(valid) + start,
	} {
		t.Run(name, func(t *testing.T) {
			secret := inspectSecret(corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "web"},
				Type:       corev1.SecretTypeTLS,
				Data:       map[string][]byte{corev1.TLSCertKey: []byte(input), corev1.TLSPrivateKeyKey: []byte("redact-key")},
			})
			if !secret.CertificateIncomplete || len(secret.CertificateChain) != 0 {
				t.Fatal("accepted ambiguous certificate chain")
			}
			probe := finding{
				Source: "ingress/shop/edge", Target: "app.example:443", TLSVersion: "TLS 1.3",
				CertificateChain: []certinventory.ChainEntry{{Fingerprint: strings.Repeat("a", 64)}},
			}
			found := []finding{secret, probe}
			linkCertificates(found, certificateLinkRefs("app.example"), dashboardConfig{}, nil)
			uses := found[0].CertificateUses
			if len(uses) != 1 || uses[0].Served != "unknown" || uses[0].ServedFingerprint != "" {
				t.Fatal("compared ambiguous certificate to served leaf")
			}
			out, err := json.Marshal(buildReport(found))
			if err != nil || bytes.Contains(out, []byte("redact-")) || bytes.Contains(out, []byte("BEGIN CERTIFICATE")) {
				t.Fatal("raw Secret data in report")
			}
		})
	}
}
