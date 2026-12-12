package bominput

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

const imageHash = "ab1234567890abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcd"
const digestID = "sha256:" + imageHash

func allowedImage() map[string]bool { return map[string]bool{digestID: true} }

func sample(hash, spec, components string) string {
	return fmt.Sprintf(`{"bomFormat":"CycloneDX","specVersion":"%s","metadata":{"component":{"type":"container","name":"ignore-image-name","hashes":[{"alg":"SHA-256","content":"%s"}]}},"components":[%s]}`, spec, hash, components)
}

func put(t *testing.T, dir, file, contents string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, file), []byte(contents), 0600); err != nil {
		t.Fatal("cannot create test file")
	}
}

func TestImportByDigest(t *testing.T) {
	dir := t.TempDir()
	put(t, dir, "c.json", sample(strings.ToUpper(imageHash), "1.5", `
  {"type":"library","name":"OpenSSL","version":"3.5.1"},
  {"type":"library","name":"pyjwt","scope":"excluded"},
  {"type":"container","name":"other","components":[{"type":"library","name":"libssh"}]},
  {"type":"application","name":"web","components":[
   {"type":"library","name":"openssl","version":"3.5.1"},
   {"type":"library","name":"golang.org/x/crypto","version":"v0.4.0"}]}`))
	put(t, dir, "a.json", sample(imageHash, "1.6", `
  {"type":"library","name":"OpenSSL","version":"3.5.1"},
  {"type":"cryptographic-asset","name":"ML-DSA-65","cryptoProperties":{"assetType":"algorithm"}},
  {"type":"cryptographic-asset","name":"ml_dsa_65","cryptoProperties":{"assetType":"algorithm"}},
  {"type":"cryptographic-asset","name":"RS256","cryptoProperties":{"assetType":"algorithm"}},
  {"type":"cryptographic-asset","name":"SSH","cryptoProperties":{"assetType":"protocol","protocolProperties":{"type":"ssh","version":"2.0"}}}`))
	put(t, dir, "b.json", sample(imageHash, "1.7", `
  {"type":"cryptographic-asset","name":"opaque","cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"algorithmFamily":"ML-KEM","parameterSetIdentifier":"768"}}},
  {"type":"cryptographic-asset","name":"SLH-DSA","cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"parameterSetIdentifier":"SHA2-128s"}}},
  {"type":"cryptographic-asset","name":"TLS 1.3","cryptoProperties":{"assetType":"protocol","protocolProperties":{"type":"tls","version":"1.3"}}}`))
	other := strings.Repeat("c", 64)
	put(t, dir, "d.json", sample(other, "1.6", `{"type":"library","name":"liboqs"}`))
	put(t, dir, "ignored.txt", "malformed")
	expected := []Inventory{{
		Digest: digestID, Libraries: []Library{{"Go x/crypto", "v0.4.0"}, {"OpenSSL", "3.5.1"}},
		Algorithms: []string{"ML-DSA-65", "ML-KEM-768", "RS256", "SLH-DSA-SHA2-128s"}, Protocols: []string{"SSH 2.0", "TLS 1.3"},
	}}
	got, err := Load(dir, allowedImage())
	if err != nil || !reflect.DeepEqual(got, expected) {
		t.Fatalf("digest projection mismatch: %v %+v", err, got)
	}
	if out, err := Load(dir, nil); err != nil || len(out) != 0 {
		t.Fatal("nil allowlist should match nothing")
	}
	allow := allowedImage()
	allow["sha256:"+other] = true
	if out, err := Load(dir, allow); err != nil || len(out) != 2 || out[0].Digest != digestID || len(out[1].Libraries) != 1 || out[1].Libraries[0].Name != "liboqs" {
		t.Fatal("images not separated")
	}
}

func TestSafeProjection(t *testing.T) {
	dir := t.TempDir()
	certHash := strings.Repeat("b", 64)
	doc := sample(imageHash, "1.6", `
  {"type":"library","name":"openssl","version":"1.2.3+do-not-retain","properties":[{"name":"ML-KEM","value":"do-not-retain"}]},
  {"type":"library","name":"do-not-retain-OpenSSH","version":"1.0"},
  {"type":"cryptographic-asset","name":"do-not-retain","cryptoProperties":{"assetType":"certificate","certificateProperties":{"subjectName":"do-not-retain","issuerName":"do-not-retain"}},"hashes":[{"alg":"SHA-256","content":"`+certHash+`"}]},
  {"type":"cryptographic-asset","name":"RSA","cryptoProperties":{"assetType":"related-crypto-material","relatedCryptoMaterialProperties":{"value":"do-not-retain"}}},
  {"type":"cryptographic-asset","name":"do-not-retain","cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"signature","certificationLevel":["do-not-retain"]}}}`)
	doc = strings.Replace(doc, `"name":"ignore-image-name"`, `"name":"do-not-retain","components":[{"type":"library","name":"OpenSSH-server","version":"9.9p2"}]`, 1)
	put(t, dir, "do-not-retain.json", doc)
	result, err := Load(dir, allowedImage())
	if err != nil || len(result) != 1 {
		t.Fatal("missing inventory")
	}
	raw, err := json.Marshal(result)
	if err != nil || strings.Contains(string(raw), "do-not-retain") {
		t.Fatal("unknown data reached report")
	}
	got := result[0]
	if !slices.Equal(got.CertificateDigests, []string{"sha256:" + certHash}) || len(got.Protocols)+len(got.Algorithms) != 0 ||
		!slices.Equal(got.Libraries, []Library{{"OpenSSH server", "9.9p2"}, {"OpenSSL", ""}}) {
		t.Fatal("incorrect public projection")
	}
}

func TestBadDocumentsDoNotAffectOtherImages(t *testing.T) {
	valid := sample(imageHash, "1.6", `{"type":"library","name":"libssl3"}`)
	for name, bad := range map[string]string{
		"tag only":             sample("latest", "1.6", ""),
		"empty hash":           sample("", "1.6", ""),
		"unrecognized version": sample(imageHash, "2.0", ""),
		"wrong format":         strings.Replace(valid, "CycloneDX", "SPDX", 1),
		"not container":        strings.Replace(valid, "container", "application", 1),
		"no hash":              strings.Replace(valid, "SHA-256", "SHA-512", 1),
		"invalid crypto asset": sample(imageHash, "1.6", `{"type":"cryptographic-asset","name":"RSA"}`),
		"old crypto asset":     sample(imageHash, "1.5", `{"type":"cryptographic-asset","name":"RSA","cryptoProperties":{"assetType":"algorithm"}}`),
		"ambiguous hash":       strings.Replace(valid, `"hashes":[`, `"hashes":[{"alg":"SHA-256","content":"`+strings.Repeat("b", 64)+`"},`, 1),
		"duplicate member":     strings.Replace(valid, `"type":"container"`, `"type":"library","TYPE":"container"`, 1),
		"deep input":           sample(imageHash, "1.6", strings.Repeat("[", 50)+strings.Repeat("]", 50)),
		"large array":          sample(imageHash, "1.6", strings.Repeat("null,", 16384)+"null"),
		"large file":           strings.Repeat("x", maxFileBytes+1),
		"multiple documents":   valid + valid,
		"syntax":               "private-marker",
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			put(t, dir, "private-marker.json", bad)
			put(t, dir, "valid.json", valid)
			got, err := Load(dir, allowedImage())
			if err != errPartial || len(got) != 1 || len(got[0].Libraries) != 1 || got[0].Libraries[0].Name != "libssl" {
				t.Fatal("partial failure handling")
			}
		})
	}
}

func TestFileBudget(t *testing.T) {
	dir := t.TempDir()
	for i := range maxFiles {
		put(t, dir, fmt.Sprintf("%03d.json", i), sample(imageHash, "1.5", ""))
	}
	put(t, dir, "z.json", sample(imageHash, "1.6", `{"type":"library","name":"openssl"}`))
	got, err := Load(dir, allowedImage())
	if err != errPartial || len(got) != 1 || len(got[0].Libraries) != 0 {
		t.Fatal("file budget or ordering lost")
	}
	if _, err := Load(filepath.Join(dir, "missing"), allowedImage()); err != errPartial {
		t.Fatal("unexpected directory error")
	}
	if got, err := Load("", allowedImage()); err != nil || len(got) > 0 {
		t.Fatal("disabled import should read nothing")
	}
}

func TestProjectedFiles(t *testing.T) {
	dir := t.TempDir()
	generation := filepath.Join(dir, "..revision")
	if err := os.Mkdir(generation, 0700); err != nil {
		t.Fatal("cannot create generation")
	}
	put(t, generation, "image.json", sample(imageHash, "1.6", ""))
	if err := os.Symlink("..revision", filepath.Join(dir, "..data")); err != nil {
		t.Skip("symlink creation unavailable")
	}
	if err := os.Symlink(filepath.Join("..data", "image.json"), filepath.Join(dir, "image.json")); err != nil {
		t.Fatal("cannot create projected file")
	}
	if got, err := Load(dir, allowedImage()); err != nil || len(got) != 1 {
		t.Fatal("ConfigMap projection rejected")
	}
	if err := os.Symlink(filepath.Join("..revision", "image.json"), filepath.Join(dir, "alias.json")); err != nil {
		t.Fatal("cannot create test alias")
	}
	if got, err := Load(dir, allowedImage()); err != errPartial || len(got) != 1 {
		t.Fatal("arbitrary symlink accepted")
	}
}

func TestReleaseAllowlist(t *testing.T) {
	for _, version := range []string{"3.3.2-r1", "1.1.1w", "3.0.13-0ubuntu3.5", "3.0.17-1~deb12u1", "v1.4.3", "1:9.6p1-3"} {
		if lib, ok := NormalizeLibrary("libcrypto3", version); !ok || lib.Version != version || lib.Name != "libcrypto" {
			t.Errorf("dropped safe version %q", version)
		}
	}
	for _, version := range []string{"=2+2", "2.3\n", "1.2-private-marker", "1.0/fake", "1.123456789012345", "1.0+" + strings.Repeat("a", 120)} {
		if lib, ok := NormalizeLibrary("liboqs", version); !ok || lib.Version != "" {
			t.Fatal("invalid version retained")
		}
	}
	if _, ok := NormalizeLibrary("otherliboqs", "3.2"); ok {
		t.Fatal("substring match")
	}
}
