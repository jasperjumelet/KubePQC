package inventory

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/url"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

func publicFixtures(t *testing.T) (cert, csr []byte) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse("spiffe://redact-me/path")
	template := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "redact-me"}, IsCA: true, BasicConstraintsValid: true,
		NotBefore: time.Unix(1, 0), NotAfter: time.Unix(2000000000, 0), URIs: []*url.URL{u}}
	cert, err = x509.CreateCertificate(rand.Reader, template, template, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	csr, err = x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: template.Subject}, key)
	if err != nil {
		t.Fatal(err)
	}
	return
}

func assertSanitized(t *testing.T, records []Record) {
	t.Helper()
	data, err := json.Marshal(records)
	if err != nil {
		t.Fatal(err)
	}
	for _, marker := range []string{"redact-me", "-----BEGIN", "-----END"} {
		if strings.Contains(string(data), marker) {
			t.Fatal("sensitive content leaked into report")
		}
	}
}

func TestPIBundleInventory(t *testing.T) {
	der, _ := publicFixtures(t)
	cert := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyLabel := "-----BEGIN " + "PRIVATE KEY-----\nredact-me"
	cm := &corev1.ConfigMap{Data: map[string]string{"redact-me": cert + cert, "other": keyLabel}, BinaryData: map[string][]byte{"redact-me": der}}
	records := ConfigRecords(cm)
	if len(records) != 4 || records[3].Component != "Private key marker" {
		t.Fatal("expected 3 independent CA entries plus marker")
	}
	for _, r := range records[:3] {
		if r.Certificate == nil || len(r.Certificate.Chain) != 1 || !strings.HasPrefix(r.Certificate.Issuer, "sha256:") || r.Certificate.Issuer != r.Certificate.Chain[0].Issuer || r.Certificate.PublicKey.Name != "Ed25519" || r.Properties["First certificate"] != "Self-issued CA" || r.Properties["URI SAN"] == "" {
			t.Fatal("wrong CA or SPIFFE evidence")
		}
	}
	assertSanitized(t, records)
	s := &corev1.Secret{Type: corev1.SecretTypeOpaque, Data: map[string][]byte{"redact-me": []byte(cert + keyLabel), "other": []byte("ldaps://redact-me RSA ML-DSA-65")}}
	results := OpaqueRecords(s)
	if len(results) != 2 || len(results[0].Algorithms) != 0 || results[1].Component != "Private key marker" {
		t.Fatal("Opaque collector mixed in unrelated values")
	}
	assertSanitized(t, results)
	s.Type = corev1.SecretTypeServiceAccountToken
	if len(OpaqueRecords(s)) != 0 {
		t.Fatal("non-Opaque Secret included")
	}
}

func TestPIInvalidAndLimitedPEM(t *testing.T) {
	label := "-----BEGIN CERTIFICATE-----\ninvalid\n-----END CERTIFICATE-----\n"
	r := ConfigRecords(&corev1.ConfigMap{Data: map[string]string{"input": strings.Repeat(label, maxBundleEntries+1)}})
	if len(r) != 1 || !r[0].Incomplete || r[0].Properties["Limit reached"] == "" {
		t.Fatal("missing bounded failure")
	}
}

func TestPIAdapters(t *testing.T) {
	der, csr := publicFixtures(t)
	cert := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	enc := base64.StdEncoding.EncodeToString
	request := enc(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr}))
	item := &unstructured.Unstructured{Object: map[string]any{
		"metadata": map[string]any{"name": "example"},
		"spec": map[string]any{
			"request": request, "stubPKCS10Request": enc(csr), "trustBundle": cert,
			"podName": "api-42", "serviceAccountName": "api", "serviceAccountUID": "redact-me",
			"vault":      map[string]any{"server": "redact-me", "caBundle": enc([]byte(cert)), "auth": map[string]any{"kubernetes": map[string]any{"role": "redact-me"}}},
			"issuerRef":  map[string]any{"name": "redact-me", "group": "external-provider"},
			"privateKey": map[string]any{"algorithm": "ECDSA"},
			"ttl":        "redact-me", "bundleEndpointProfile": map[string]any{"type": "https_spiffe"},
		},
		"status":                       map[string]any{"certificate": enc([]byte(cert)), "certificateChain": cert},
		"automountServiceAccountToken": false,
	}}
	for _, src := range IdentitySources() {
		t.Run(src.Resource, func(t *testing.T) {
			rec := src.Inspect(item)
			if len(rec) != 1 || rec[0].Name != "example" {
				t.Fatal("missing record")
			}
			assertSanitized(t, rec)
			r := rec[0]
			switch src.Resource {
			case "certificaterequests", "certificatesigningrequests", "podcertificaterequests":
				if r.Certificate == nil || r.Properties["Requested key"] != "Ed25519" || r.Properties["Request signature"] != "Ed25519" {
					t.Fatal("missing request/issuance evidence")
				}
				if src.Resource == "podcertificaterequests" && (r.Properties["Requested for pod"] != "api-42" || r.Properties["Service account"] != "api") {
					t.Fatal("pod certificate request missing service account link")
				}
			case "issuers", "clusterissuers":
				if r.Certificate == nil || r.Properties["Provider"] != "vault" || r.Properties["Vault authentication"] != "kubernetes" {
					t.Fatal("missing Vault evidence")
				}
			case "clustertrustbundles":
				if r.Certificate == nil || !src.Cluster {
					t.Fatal("wrong trust bundle scope")
				}
			case "clusterspiffeids":
				if r.Properties["X.509 SVID lifetime"] != "Configured" || r.Properties["SVID issuance"] != "Unverified" {
					t.Fatal("SPIRE configuration incorrectly reported")
				}
			case "clusterfederatedtrustdomains":
				if r.Properties["Bundle profile"] != "https_spiffe" {
					t.Fatal("missing SPIRE federation profile")
				}
			case "serviceaccounts":
				if r.Properties["Automount preference"] != "false" || r.Domain != "pki" {
					t.Fatal("incorrect account inventory")
				}
			}
		})
	}
	c := CertificateRecord(item)
	if c.Properties["Issuer type"] != "External issuer" || c.State != "configured" || c.Certificate != nil {
		t.Fatal("requested and issued certificate mixed")
	}
	assertSanitized(t, []Record{c})
}

func TestPIScope(t *testing.T) {
	for _, src := range IdentitySources() {
		if src.Group == "rbac.authorization.k8s.io" {
			t.Fatal("RBAC discovery does not belong to PKI")
		}
	}
	if rec := ConfigRecords(&corev1.ConfigMap{Data: map[string]string{"unrelated": `{"issuer":"redact-me","id_token_signing_alg_values_supported":["ES256"]}`}}); len(rec) != 0 {
		t.Fatal("non-certificate IAM data should be ignored")
	}
}
