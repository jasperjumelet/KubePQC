package publicpki

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/jasperjumelet/kubepqc/internal/certinventory"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

func testCertificates(t *testing.T) (string, string) {
	t.Helper()
	rootKey, signer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Unix(1_750_000_000, 0)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "redact-issuer"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: start, NotAfter: start.AddDate(5, 0, 0)}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "redact-client"}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, NotBefore: start, NotAfter: start.AddDate(1, 0, 0)}
	issue := func(cert *x509.Certificate, key ed25519.PublicKey) string {
		der, err := x509.CreateCertificate(rand.Reader, cert, ca, key, signer)
		if err != nil {
			t.Fatal(err)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	return issue(leaf, leafKey), issue(ca, rootKey)
}

func object(fields map[string]any) *unstructured.Unstructured {
	obj := &unstructured.Unstructured{Object: fields}
	obj.SetName("registry")
	return obj
}
func encoded(text string) string { return base64.StdEncoding.EncodeToString([]byte(text)) }
func webhook(v any) any {
	return map[string]any{"name": "redact-hook", "clientConfig": map[string]any{"caBundle": v, "url": "redact-address"}}
}
func assertPrivate(t *testing.T, rows []Result) {
	t.Helper()
	b, err := json.Marshal(rows)
	if err != nil {
		t.Fatal(err)
	}
	for _, marker := range []string{"redact-", "-----BEGIN", "LS0tLS1CRUdJ"} {
		if strings.Contains(string(b), marker) {
			t.Fatal("unreviewed data in metadata")
		}
	}
}

func TestIssuedCSRPreservesOrderAndRedactsEveryCertificate(t *testing.T) {
	leaf, ca := testCertificates(t)
	rows := Inspect("certificatesigningrequests", object(map[string]any{
		"spec":   map[string]any{"request": encoded("redact-csr"), "username": "redact-user"},
		"status": map[string]any{"certificate": encoded(leaf + ca)},
	}))
	if len(rows) != 1 || rows[0].Incomplete || rows[0].Kind != "certificatesigningrequest" || rows[0].Name != "registry" {
		t.Fatal("missing issued chain")
	}
	m := rows[0].Metadata
	if m.Subject != "" || !strings.HasPrefix(m.Issuer, "sha256:") || len(m.Chain) != 2 || m.Chain[0].CertificateType != "client" || m.Chain[1].CertificateType != "ca" {
		t.Fatal("unexpected CSR order or identity")
	}
	for _, entry := range m.Chain {
		if entry.Issuer != m.Issuer || len(entry.Fingerprint) != 64 {
			t.Fatal("issuer digest or fingerprint missing")
		}
	}
	assertPrivate(t, rows)
}

func TestTrustStoresAreIndependent(t *testing.T) {
	_, ca := testCertificates(t)
	_, ca2 := testCertificates(t)
	pair := ca + ca2
	for _, tc := range []struct {
		resource, component string
		fields              map[string]any
	}{
		{"clustertrustbundles", "Trust bundle / CA 1", map[string]any{"spec": map[string]any{"trustBundle": pair}}},
		{"apiservices", "API service / CA 1", map[string]any{"spec": map[string]any{"caBundle": encoded(pair)}}},
		{"validatingwebhookconfigurations", "Webhook 2 / CA 1", map[string]any{"webhooks": []any{webhook(nil), webhook(encoded(pair))}}},
		{"mutatingwebhookconfigurations", "Webhook 1 / CA 1", map[string]any{"webhooks": []any{webhook(encoded(pair)), webhook("")}}},
	} {
		t.Run(tc.resource, func(t *testing.T) {
			rows := Inspect(tc.resource, object(tc.fields))
			if len(rows) != 2 || rows[0].Component != tc.component || rows[0].Metadata.Fingerprint == rows[1].Metadata.Fingerprint {
				t.Fatal("trust entries not separated")
			}
			for _, r := range rows {
				if r.Name != "registry" || r.Kind+"s" != tc.resource || r.Incomplete || len(r.Metadata.Chain) != 1 || r.Metadata.CertificateType != "ca" || !strings.HasPrefix(r.Metadata.Issuer, "sha256:") {
					t.Fatal("incorrect trust data")
				}
			}
			assertPrivate(t, rows)
		})
	}
}

func TestSkipAbsentAndUnrelatedFields(t *testing.T) {
	for _, resource := range []string{"certificatesigningrequests", "apiservices", "secrets", "configmaps", "mutatingwebhookconfigurations"} {
		rows := Inspect(resource, object(map[string]any{"spec": map[string]any{"request": "redact-request"}, "status": map[string]any{"certificate": ""}, "data": map[string]any{"tls.crt": "redact-material"}}))
		if len(rows) > 0 {
			t.Fatal("unrelated field reported")
		}
	}
	if rows := Inspect("clustertrustbundles", object(map[string]any{})); len(rows) != 1 || !rows[0].Incomplete {
		t.Fatal("missing required bundle silently ignored")
	}
}

func TestMalformedAndOversizedFields(t *testing.T) {
	_, ca := testCertificates(t)
	const invalid = "-----BEGIN CERTIFICATE-----\nredact-garbage\n-----END CERTIFICATE-----\n"
	for _, value := range []any{"redact-malformed!", 123, strings.Repeat("x", maxFieldBytes+1), encoded(invalid + ca), encoded(strings.Repeat(ca, certinventory.MaxChainCertificates+1))} {
		rows := Inspect("certificatesigningrequests", object(map[string]any{"status": map[string]any{"certificate": value}}))
		if len(rows) != 1 || !rows[0].Incomplete || len(rows[0].Metadata.Chain) > 0 {
			t.Fatal("accepted incomplete CSR")
		}
		assertPrivate(t, rows)
	}
	rows := Inspect("apiservices", object(map[string]any{"spec": map[string]any{"caBundle": encoded(invalid + ca)}}))
	if len(rows) != 2 || rows[0].Incomplete || !rows[1].Incomplete {
		t.Fatal("corrupt CA entry obscured sibling or failure")
	}
	assertPrivate(t, rows)
}

func TestWebhookLimitsApplyAcrossFields(t *testing.T) {
	_, ca := testCertificates(t)
	scan := func(hooks []any) []Result {
		return Inspect("validatingwebhookconfigurations", object(map[string]any{"webhooks": hooks}))
	}
	rows := scan([]any{webhook(encoded(ca)), webhook(encoded(strings.Repeat(ca, maxCertificates)))})
	if len(rows) != maxCertificates+1 || !rows[len(rows)-1].Incomplete {
		t.Fatal("unbounded trust records")
	}
	hooks := make([]any, maxWebhooks+1)
	for i := range hooks {
		hooks[i] = webhook("")
	}
	if rows = scan(hooks); len(rows) != 1 || !rows[0].Incomplete {
		t.Fatal("webhook truncation not reported")
	}
	rows = scan([]any{webhook(encoded(strings.Repeat(" ", maxFieldBytes*3/4-len(ca)/2) + ca)), webhook(encoded(ca))})
	if len(rows) != 2 || !rows[0].Incomplete || rows[1].Incomplete {
		t.Fatal("oversized first field blocked unrelated webhook")
	}
	rows = scan([]any{webhook(encoded(strings.Repeat(" ", maxFieldBytes*3/4-len(ca)) + ca)), webhook(encoded(ca))})
	if len(rows) != 2 || rows[0].Incomplete || !rows[1].Incomplete {
		t.Fatal("combined object byte budget ignored")
	}
}
