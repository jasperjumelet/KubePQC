package inventory

import (
	"crypto/x509"

	"encoding/pem"
	"slices"
	"strings"
	"testing"
)

func TestSupplySBOM(t *testing.T) {
	for _, tc := range []struct {
		format, raw, marker string
		count               string
	}{
		{"CycloneDX", `{"bomFormat":"CycloneDX","components":[{"name":"redact-me","components":[{"name":"ML-KEM-768","type":"cryptographic-asset"},{"name":"libssl"}]}]}`, "libssl", "3"},
		{"SPDX", `{"spdxVersion":"SPDX-2.3","packages":[{"name":"openssl","supplier":"redact-me"}]}`, "OpenSSL", "1"},
		{"Syft", `{"descriptor":{"name":"syft"},"artifacts":[{"name":"liboqs","metadata":"redact-me"}]}`, "liboqs", "1"},
	} {
		t.Run(tc.format, func(t *testing.T) {
			rec, ok, err := SupplyRecords("redact-me.json", []byte(tc.raw))
			if err != nil || !ok || len(rec) != 1 {
				t.Fatal("unrecognized SBOM")
			}
			r := rec[0]
			if r.Component != tc.format || r.Kind != "sbom" || r.Properties["Components inspected"] != tc.count || r.Properties["Library markers"] != tc.marker {
				t.Fatal("incorrect SBOM metadata")
			}
			if tc.format == "CycloneDX" && !slices.Contains(r.Algorithms, "ML-KEM-768") {
				t.Fatal("nested algorithm absent")
			}
			assertSanitized(t, rec)
		})
	}
}

func TestSupplyEmbeddedPublicMaterial(t *testing.T) {
	der, _ := publicFixtures(t)
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pub := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: cert.RawSubjectPublicKeyInfo})
	block := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	data := append([]byte("redact-me\n"), pub...)
	records, ok, err := SupplyRecords("redact-me.go", append(data, block...))
	if err != nil || !ok || len(records) != 2 || len(records[0].Algorithms) != 1 || records[1].Certificate == nil || records[1].Certificate.PublicKey.Name != "Ed25519" {
		t.Fatal("embedded public material missing")
	}
	assertSanitized(t, records)
}

func TestSupplyDeclaredImageDigest(t *testing.T) {
	digest := strings.Repeat("a0e3", 16)
	base := "sha256-" + digest + ".sbom.json"
	sbom := `{"bomFormat":"CycloneDX","components":[]}`
	for _, tc := range []struct{ name, raw, want string }{
		{"redact-me/" + base, sbom, "sha256:" + digest},
		{"redact-me\\" + base, `{"spdxVersion":"SPDX-2.3","packages":[]}`, "sha256:" + digest},
		{base, `{"descriptor":{"name":"syft"},"artifacts":[]}`, "sha256:" + digest},
		{base + "/report.json", sbom, ""},
		{"other-" + base, sbom, ""},
		{"sha256-" + strings.ToUpper(digest) + ".sbom.json", sbom, ""},
		{"sha256-" + digest + ".SBOM.json", sbom, ""},
		{"sha256-" + digest[1:] + ".sbom.json", sbom, ""},
		{"sha256-" + digest + "0.sbom.json", sbom, ""},
		{"sha256-z" + digest[1:] + ".sbom.json", sbom, ""},
	} {
		records, ok, err := SupplyRecords(tc.name, []byte(tc.raw))
		if err != nil || !ok || len(records) != 1 || records[0].Properties["Declared image digest"] != tc.want || records[0].State != "inventory" {
			t.Fatal("incorrect image digest binding")
		}
		assertSanitized(t, records)
	}
	if records, ok, _ := SupplyRecords(base, []byte(`{"other":true}`)); ok || len(records) > 0 {
		t.Fatal("filename alone cannot establish SBOM format")
	}
}

func TestSuppliedApplicationFiles(t *testing.T) {
	for _, name := range []string{"Dockerfile", "foo.yaml", "id_rsa", "cert.key", ".env", "config.json"} {
		if records, _, _ := SupplyRecords(name, []byte("kind: Secret\nredact-me")); len(records) != 0 {
			t.Fatal(name)
		}
	}
	rec, ok, err := SupplyRecords("redact-me", []byte("\x7fELF\x00libssh.so\x00BoringSSL\x00AES-256\x00SHA-384\x00ECC\x00ES256\x00redact-me"))
	if !ok || err != nil || len(rec) != 1 || rec[0].State != "inventory" || rec[0].Properties["Library markers"] != "BoringSSL, libssh" || !slices.Equal(rec[0].Algorithms, []string{"AES-256", "ECC", "ES256", "SHA-384"}) {
		t.Fatal("unexpected binary inventory")
	}
	assertSanitized(t, rec)
	rec, _, err = SupplyRecords("foo.json", []byte(`{"spdxVersion":"SPDX-2.3","packages":[{"name":"openssl","versionInfo":"3.0.2"}]}`))
	if err != nil || len(rec) != 1 || len(rec[0].Actions) == 0 || !strings.Contains(rec[0].Properties["Library versions"], "3.0.2") {
		t.Fatal("expected version check")
	}
	if _, ok, err := SupplyRecords("a.json", []byte(`{"bomFormat":"CycloneDX","components":{}}`)); !ok || err == nil {
		t.Fatal("malformed SBOM")
	}
}
