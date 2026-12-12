package inventory

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func nodeTestFile(t *testing.T, dir, name string, data []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestNodeFilesRoundTripAndRedaction(t *testing.T) {
	input, output := t.TempDir(), t.TempDir()
	const node = "node-a.example"
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "REDACT"}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	nodeTestFile(t, input, "ca-certificates.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	host, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	key := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(host)))
	nodeTestFile(t, input, "ssh_host_ed25519_key.pub", []byte(key+" REDACT"))
	for name, text := range map[string]string{
		"proc-crypto":            "name : gcm(aes)\ndriver: REDACT-ML-DSA\nname : sha256\nname: chacha20-poly1305\n",
		"dpkg-status":            "Package: openssl\nStatus: install ok installed\nDescription: REDACT\n\nPackage: libressl\nStatus: deinstall ok config-files\n",
		"apk-installed":          "P:boringssl\nV:REDACT\n\nP:wireguard-tools\n",
		"sshd_config":            "# REDACT\nKexAlgorithms mlkem768x25519-sha256,curve25519-sha256\nHostKeyAlgorithms -ssh-rsa\nInclude /REDACT\nMatch User REDACT\nCiphers aes128-ctr",
		"openssl.cnf":            "Groups=X25519MLKEM768\nMinProtocol=TLSv1.3\nCipherString=AES256:!RSA\nKey=/REDACT",
		"docker-daemon.json":     "{\"tlsverify\":false,\"insecure-registries\":[\"REDACT\"]}",
		"containerd-config.toml": "password=\"REDACT\"\ninsecure_skip_verify=true",
		"crio.conf":              "tls_verify = true\ntls_cert=\"/REDACT\"",
		"kubelet-config.yaml":    "tlsCipherSuites:\n  - TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256\nclientCAFile: /REDACT\nrotateCertificates: true",
		"kube-proxy-config.yaml": "clientConnection:\n  kubeconfig: /REDACT\n",
		"ssh_host_rsa_key.pub":   "invalid REDACT",
		"ssh_host_ecdsa_key":     "REDACT",
	} {
		nodeTestFile(t, input, name, []byte(text))
	}
	for i := 0; i < 2; i++ {
		if err := WriteNodeSnapshot(input, output, node); err != nil {
			t.Fatal(err)
		}
	}
	list, err := os.ReadDir(output)
	if err != nil || len(list) != 1 || list[0].Name() != node+".json" {
		t.Fatal("snapshot not replaced atomically")
	}
	raw, err := os.ReadFile(filepath.Join(output, node+".json"))
	if err != nil {
		t.Fatal(err)
	}
	rows, err := ReadNodeSnapshot(output, node)
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]Record{}
	for _, r := range rows {
		if r.Domain != "nodes" || r.Name != node || r.Kind != "node" || r.Namespace != "" || r.Certificate != nil || (r.State != "configured" && r.State != "inventory") {
			t.Error("wrong node identity or claim")
		}
		byName[r.Component] = r
	}
	if byName["SSH Ed25519 public file"].Properties["Public key bits"] != "256" {
		t.Fatal("SSH key size missing")
	}
	if _, err := ReadNodeSnapshot(output, node, "proc-crypto"); err == nil {
		t.Fatal("broader previous mounts accepted")
	}
	report, _ := json.Marshal(rows)
	for _, term := range []string{"REDACT", "BEGIN CERTIFICATE", key, "ML-DSA", "LibreSSL"} {
		if bytes.Contains(raw, []byte(term)) || bytes.Contains(report, []byte(term)) {
			t.Error("excluded data in snapshot or records")
		}
	}
	for component, want := range map[string]string{
		"SSH Ed25519 public file": "ED25519",
		"SSH server settings":     "ML-KEM-768",
		"System CA bundle":        "ED25519",
		"Kubelet settings":        "AES-128",
		"Kernel Crypto API":       "SHA-256",
		"OpenSSL settings":        "AES-256",
	} {
		if !slices.Contains(byName[component].Algorithms, want) {
			t.Errorf("missing %s for %s", want, component)
		}
	}
	for component, want := range map[string]string{
		"Debian packages": "OpenSSL", "Alpine packages": "BoringSSL",
		"containerd settings": "TLS verification disabled", "Docker settings": "Insecure registry configured",
		"CRI-O settings": "TLS verification enabled", "OpenSSL settings": "Minimum TLS 1.3",
	} {
		if !strings.Contains(byName[component].Properties["Indicators"], want) {
			t.Errorf("missing %s for %s", want, component)
		}
	}
	if byName["System CA bundle"].Properties["Self-issued CAs"] != "1" || len(byName["Docker settings"].Actions) == 0 {
		t.Error("missing certificate or registry evidence")
	}
	sshRow := byName["SSH server settings"]
	if slices.Contains(sshRow.Algorithms, "RSA") || slices.Contains(sshRow.Algorithms, "AES-128") || sshRow.Properties["Source status"] != "partial" {
		t.Error("SSH exclusions, scope or includes mishandled")
	}
	if !strings.Contains(rows[0].Properties["missing"], "SSH ECDSA") || !strings.Contains(rows[0].Properties["partial"], "SSH RSA") {
		t.Error("missing or malformed sources hidden")
	}
}

func TestNodeSnapshotRejectTampering(t *testing.T) {
	input, output := t.TempDir(), t.TempDir()
	nodeTestFile(t, input, "proc-crypto", []byte("name : sha256\n"))
	if WriteNodeSnapshot(input, output, "../escape") == nil {
		t.Fatal("unsafe node path")
	}
	if err := WriteNodeSnapshot(input, output, "worker"); err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(filepath.Join(output, "worker.json"))
	if err != nil {
		t.Fatal(err)
	}
	reject := func(data []byte) {
		t.Helper()
		nodeTestFile(t, output, "worker.json", data)
		rows, err := ReadNodeSnapshot(output, "worker")
		if len(rows) > 0 || err == nil || strings.Contains(err.Error(), "REDACT") {
			t.Error("untrusted snapshot accepted")
		}
	}
	for _, mutate := range []func(*nodeSnapshot){
		func(s *nodeSnapshot) { s.Node = "other" }, func(s *nodeSnapshot) { s.Schema = "wrong" },
		func(s *nodeSnapshot) { s.Collected = time.Now().Add(-25 * time.Hour).Unix() },
		func(s *nodeSnapshot) { s.Collected = time.Now().Add(time.Hour).Unix() },
		func(s *nodeSnapshot) { s.Parts[0].Algorithms = []string{"REDACT"} },
		func(s *nodeSnapshot) { s.Parts[0].Signals = []string{"REDACT"} },
		func(s *nodeSnapshot) { s.Parts[0].Certificates = 1000000 },
		func(s *nodeSnapshot) { s.Parts = s.Parts[1:] },
	} {
		var s nodeSnapshot
		if err := json.Unmarshal(original, &s); err != nil {
			t.Fatal(err)
		}
		mutate(&s)
		data, _ := json.Marshal(s)
		reject(data)
	}
	reject(bytes.Replace(original, []byte("{"), []byte("{\"unknown\":\"REDACT\","), 1))
	reject(bytes.Repeat([]byte("X"), snapshotLimit+1))
	if _, err := ReadNodeSnapshot(output, "../escape"); err == nil {
		t.Fatal("snapshot path escaped")
	}
}

func TestNodeFilesRejectUnsafeInputs(t *testing.T) {
	input, output := t.TempDir(), t.TempDir()
	nodeTestFile(t, input, "ssh_host_rsa_key.pub", bytes.Repeat([]byte("x"), (32<<10)+1))
	if err := os.Mkdir(filepath.Join(input, "proc-crypto"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := WriteNodeSnapshot(input, output, "worker"); err != nil {
		t.Fatal(err)
	}
	r, err := ReadNodeSnapshot(output, "worker")
	if err != nil || len(r) != 1 || len(r[0].Actions) == 0 || !strings.Contains(r[0].Properties["rejected"], "Kernel Crypto API") || !strings.Contains(r[0].Properties["rejected"], "SSH RSA") {
		t.Fatal("incomplete coverage hidden")
	}
}

func TestNodeFilesRejectSymlink(t *testing.T) {
	input, output := t.TempDir(), t.TempDir()
	source := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(source, []byte("MinProtocol=TLSv1.3"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(source, filepath.Join(input, "openssl.cnf")); err != nil {
		t.Skip("symlink permission unavailable")
	}
	if err := WriteNodeSnapshot(input, output, "worker"); err != nil {
		t.Fatal(err)
	}
	r, err := ReadNodeSnapshot(output, "worker")
	if err != nil || len(r) != 1 || !strings.Contains(r[0].Properties["rejected"], "OpenSSL") {
		t.Fatal("symlink followed")
	}
}

func TestNodeFilesAlgorithmCanonicalization(t *testing.T) {
	for _, name := range []string{"AES-GCM", "AES-CTR", "AES-CBC", "CHACHA20-POLY1305", "RSA-OAEP", "RSA-PSS", "X25519ML-KEM-768", "SHA-384"} {
		if !slices.Equal(Algorithms(name), []string{name}) {
			t.Errorf("node snapshot would reject valid algorithm %q", name)
		}
	}
}

func TestNodePublicMetadataAndVersionInventory(t *testing.T) {
	input, output := t.TempDir(), t.TempDir()
	const node = "inventory-node"
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	expiry := time.Now().Add(48 * time.Hour).UTC().Truncate(time.Second)
	cert := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "REDACT"}, NotBefore: time.Now(), NotAfter: expiry}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	block := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	publicKey, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	nodeTestFile(t, input, "sa.pub", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: publicKey}))
	nodeTestFile(t, input, "apiserver-etcd-client.crt", block)
	nodeTestFile(t, input, "ca-certificates.crt", bytes.Repeat(block, snapshotCertLimit+1))
	nodeTestFile(t, input, "etcd-peer.crt", append(slices.Clone(block), []byte("-----BEGIN PRIVATE KEY-----\nREDACT")...))
	nodeTestFile(t, input, "dpkg-status", []byte("Package: openssl\nStatus: install ok installed\nVersion: 1:3.0.13-0ubuntu3.5\n\nPackage: libssl4\nVersion: 4.1.0\nStatus: deinstall ok config-files\n\nPackage: libcrypto3\nVersion: 3.1.1+REDACT\nStatus: install ok installed"))
	nodeTestFile(t, input, "apk-installed", []byte("P:libcrypto3\nV:3.5.0-r1\n\nP:liboqs\nV:0.14.0-r2\n"))
	if err := WriteNodeSnapshot(input, output, node); err != nil {
		t.Fatal(err)
	}
	rows, err := ReadNodeSnapshot(output, node)
	if err != nil {
		t.Fatal(err)
	}
	records := map[string]Record{}
	for _, r := range rows {
		records[r.Component] = r
	}
	if records["Debian packages"].Properties["Library versions"] != "openssl 1:3.0.13-0ubuntu3.5" || len(records["Debian packages"].Actions) != 1 || records["Alpine packages"].Properties["Library versions"] != "libcrypto3 3.5.0-r1, liboqs 0.14.0-r2" || len(records["Alpine packages"].Actions) > 0 {
		t.Fatal("missing or misattributed library version evidence")
	}
	if !slices.Contains(records["Service account public key"].Algorithms, "ED25519") || len(records["Service account public key"].Certificates) > 0 {
		t.Fatal("service-account public key incorrectly handled")
	}
	if _, ok := records["etcd peer certificate"]; ok {
		t.Fatal("mixed private/public file accepted")
	}
	ca := records["System CA bundle"]
	if len(ca.Certificates) != snapshotCertLimit-1 || ca.Properties["Source status"] != "partial" || ca.Properties["Parsed certificates"] != strconv.Itoa(snapshotCertLimit+1) {
		t.Errorf("certificate count or truncation wrong, got %d", len(ca.Certificates))
	}
	client := records["API server to etcd client certificate"]
	if len(client.Certificates) != 1 {
		t.Fatal("missing public certificate detail")
	}
	c := client.Certificates[0]
	if c.PublicKey == "" || c.Signature == "" || c.CertificateType == "" || c.Classification == "" || !strings.HasPrefix(c.Issuer, "sha256:") || c.NotAfter != expiry || c.PublicKeyBits == 0 || len(client.Actions) == 0 {
		t.Error("incomplete certificate metadata")
	}
	raw, err := os.ReadFile(filepath.Join(output, node+".json"))
	if err != nil {
		t.Fatal(err)
	}
	report, _ := json.Marshal(rows)
	for _, term := range []string{"REDACT", "BEGIN CERTIFICATE", "PRIVATE KEY", "PUBLIC KEY"} {
		if bytes.Contains(raw, []byte(term)) || bytes.Contains(report, []byte(term)) {
			t.Error("unsafe data in node file or report")
		}
	}
	for _, mutate := range []func(*nodePart){
		func(p *nodePart) {
			if len(p.Details) > 0 {
				p.Details[0].Issuer = "REDACT"
			}
		},
		func(p *nodePart) {
			if len(p.Libraries) > 0 {
				p.Libraries[0].Version = "3.0.0-REDACT"
			}
		},
	} {
		var s nodeSnapshot
		if json.Unmarshal(raw, &s) != nil {
			t.Fatal("malformed generated snapshot")
		}
		for i := range s.Parts {
			mutate(&s.Parts[i])
		}
		bad, _ := json.Marshal(s)
		nodeTestFile(t, output, node+".json", bad)
		if _, err := ReadNodeSnapshot(output, node); err == nil {
			t.Fatal("accepted injected certificate or package text")
		}
	}
}

func TestNodeLegacyInventory(t *testing.T) {
	dir := t.TempDir()
	s := nodeSnapshot{Schema: "kubepqc.node/v1", Node: "old", Collected: time.Now().Unix()}
	for _, src := range nodeInputs[:14] {
		s.Parts = append(s.Parts, nodePart{Source: src.file, Status: "missing"})
	}
	s.Parts[0].Status = "read"
	s.Parts[0].Algorithms = []string{"AES"}
	raw, _ := json.Marshal(s)
	nodeTestFile(t, dir, "old.json", raw)
	rows, err := ReadNodeSnapshot(dir, "old")
	if err != nil || len(rows) != 2 || rows[0].Properties["Readable inputs"] != "1 of 14" || !slices.Equal(rows[1].Algorithms, []string{"AES"}) {
		t.Fatal("legacy snapshot unreadable")
	}
}
