package inventory

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLocalReports(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC()
	sample := usage{"kubepqc.usage/v1", "shop", "cart-1", "web", "sign", "ML-DSA-65", "application", now}
	toJSON := func(v any) []byte {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	store := func(name string, v any) {
		if err := os.WriteFile(filepath.Join(dir, name), toJSON(v), 0600); err != nil {
			t.Fatal(err)
		}
	}
	store("redact-me.usage.json", sample)
	sample.ObservedAt = now.Add(-25 * time.Hour)
	store("stale.usage.json", sample)
	sample.ObservedAt = now
	for _, unsafe := range []string{"ML-DSA-65 redact-me", "sha256", "", "RSA/ML-KEM", "ML-KEM-768\n"} {
		sample.Algorithm = unsafe
		if _, err := readUsage(toJSON(sample), now); err == nil {
			t.Fatal("unreviewed token")
		}
	}
	f := flow{Version: "kubepqc.flow/v1", Namespace: "shop", Hop: "service-to-service", Source: "cart", Destination: "order", Group: "X25519MLKEM768", ObservedAt: now, TLS: "TLS 1.3", Observer: "envoy"}
	store("redact-me.flow.json", f)
	f.TLS = "plaintext"
	store("conflict.flow.json", f)
	f.Group = ""
	f.ObservedAt = now.Add(2 * time.Minute)
	store("future.flow.json", f)
	store("extra.usage.json", map[string]string{"raw": "redact-me"})
	records, n, gaps := Artifacts(context.Background(), dir)
	if n != 2 || gaps != 4 || len(records) != 2 {
		t.Fatalf("import totals %d %d %d", n, gaps, len(records))
	}
	for _, r := range records {
		if r.Namespace != "shop" || r.State != "inventory" || len(r.Algorithms) != 1 {
			t.Fatal("unexpected evidence")
		}
	}
	assertSanitized(t, records)
}
func TestAlgorithmLabels(t *testing.T) {
	for _, v := range []string{"ECC", "ECDSA", "ECDH", "SHA-2", "SHA-3", "SHA-384", "SHA3-256", "SHA-256", "AES-256", "HS256", "SLH-DSA", "ML-DSA-65", "ML-KEM-768"} {
		a := Algorithms(v)
		if len(a) != 1 || a[0] != v {
			t.Errorf("%s became %v", v, a)
		}
	}
}

func TestReviewedImagePackageFiles(t *testing.T) {
	digest := strings.Repeat("a", 64)
	for _, tc := range []struct{ name, body string }{{"var/lib/dpkg/status", "Package: libssl3\nStatus: install ok installed\nVersion: 3.0.2\nDescription: redact-me\n"}, {"lib/apk/db/installed", "P:openssl\nV:3.0.2\nT:redact-me\n"}} {
		rows, ok, err := readArtifact("sha256-"+digest+"/"+tc.name, []byte(tc.body))
		if err != nil || !ok || len(rows) != 1 || rows[0].Properties["Declared image digest"] != "sha256:"+digest || rows[0].Properties["Package indicators"] != "OpenSSL" || len(rows[0].Actions) == 0 {
			t.Fatal("missing image package inventory")
		}
		assertSanitized(t, rows)
	}
}
