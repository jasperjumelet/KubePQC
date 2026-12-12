package inventory

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"path"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"
)

// SupplyRecords examines a single reviewed artifact in memory. It never
// evaluates source, invokes an executable, resolves an image or follows a URL.
// The caller owns traversal, file-size limits and scope. Even filenames may
// contain credentials, so only the path digest and an optional operator-declared image digest are retained.
func SupplyRecords(relative string, data []byte) ([]Record, bool, error) {
	relative = strings.ReplaceAll(relative, "\\", "/")
	file := strings.ToLower(path.Base(relative))
	lowerPath := "/" + strings.ToLower(relative)
	if file == ".env" || strings.HasPrefix(file, ".env.") || strings.HasSuffix(file, ".key") ||
		strings.Contains(lowerPath, "/.git/") || strings.Contains(lowerPath, "/.ssh/") {
		return nil, false, nil
	}
	// Skip the whole document before scanning either content indicators or
	// embedded public material.
	if secretDocument.Match(data) {
		return nil, true, nil
	}
	sum := sha256.Sum256([]byte(relative))
	p := newPolicyRecord("images", "", "", fmt.Sprintf("artifact-%x", sum[:8]), "")
	var publicMaterial bool
	switch {
	case strings.HasSuffix(lowerPath, "/var/lib/dpkg/status") || strings.HasSuffix(lowerPath, "/lib/apk/db/installed"):
		source := "dpkg-status"
		if strings.HasSuffix(lowerPath, "/lib/apk/db/installed") {
			source = "apk-installed"
		}
		part := nodePart{Source: source, Status: "read"}
		part.inspect(data)
		p.Kind, p.Component = "packages", source
		for _, l := range part.Libraries {
			LibraryVersion(&p.Record, l.Name, l.Version)
		}
		if len(part.Signals) > 0 {
			p.Properties["Package indicators"] = strings.Join(part.Signals, ", ")
		}
		if part.Status != "read" {
			p.action("Review partial package inventory for this image")
		}
	case bytes.HasPrefix(data, []byte("\x7fELF")):
		// Do not hand arbitrary, potentially malformed binaries to executable
		// parsers. Limit this to signatures and library names in the supplied bytes.
		p.Kind, p.Component = "binary", "ELF magic"
		if bytes.Contains(data, []byte("\xff Go buildinf:")) {
			p.Properties["Build metadata"] = "Go marker"
		}
		libraryHints(&p, strings.ToLower(string(data)))
		p.Algorithms = Algorithms(string(data))
		publicMaterial = embeddedPublic(data)
	case path.Ext(file) == ".json" && !dependencyFile(file):
		ok, err := jsonArtifact(&p, data)
		if !ok || err != nil || p.Kind == "" {
			return nil, ok, err
		}
		// An operator declaration only. Compare the original case-sensitive basename.
		if p.Kind == "sbom" {
			if match := sbomImageName.FindStringSubmatch(path.Base(relative)); match != nil {
				p.Properties["Declared image digest"] = "sha256:" + match[1]
			}
		}
	case path.Ext(file) == ".der" || path.Ext(file) == ".crt" || path.Ext(file) == ".cer" || path.Ext(file) == ".pub" || path.Ext(file) == ".pem":
		p.Kind, p.Component = "publicmaterial", "Public material"
		publicMaterial = true
	default:
		if bytes.IndexByte(data, 0) >= 0 {
			return nil, false, nil
		}
		switch {
		case dependencyFile(file):
			p.Kind, p.Component = "dependencyfile", "Package metadata"
			if path.Ext(file) == ".json" && !json.Valid(data) {
				return nil, true, errors.New("invalid package metadata")
			}
		case sourceFile(file) && embeddedPublic(data):
			p.Kind, p.Component = "embeddedmaterial", "Embedded public material"
			publicMaterial = true
		default:
			return nil, false, nil
		}
		if !publicMaterial {
			libraryHints(&p, strings.ToLower(string(data)))
			p.Algorithms = Algorithms(string(data))
			publicMaterial = embeddedPublic(data)
		}
	}
	p.State = "inventory"
	if publicMaterial {
		if p.Kind != "binary" && len(data) > 2<<20 {
			return nil, true, errors.New("oversized public material file")
		}
		return materialRecords(p, data), true, nil
	}
	return []Record{p.Record}, true, nil
}

var (
	sbomImageName  = regexp.MustCompile(`^sha256-([a-f0-9]{64})\.sbom\.json$`)
	secretDocument = regexp.MustCompile(`(?im)(?:^|[\s,{\[-])["']?kind["']?\s*:\s*["']?(?:secret|list|secretlist)["']?(?:$|[\s#,}\]])`)
)

func embeddedPublic(data []byte) bool {
	return bytes.Contains(data, []byte("-----BEGIN CERTIFICATE-----")) || bytes.Contains(data, []byte("-----BEGIN PUBLIC KEY-----"))
}
func sourceFile(name string) bool {
	switch path.Ext(name) {
	case ".go", ".java", ".js", ".ts", ".py", ".rb", ".rs", ".c", ".h", ".cpp", ".cs", ".php":
		return true
	}
	return false
}
func dependencyFile(name string) bool {
	switch name {
	case "go.mod", "go.sum", "cargo.toml", "cargo.lock", "requirements.txt", "poetry.lock", "pyproject.toml", "pipfile.lock", "gemfile.lock", "pom.xml", "build.gradle", "build.gradle.kts", "composer.lock", "composer.json", "package.json", "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "packages.lock.json":
		return true
	}
	return strings.HasSuffix(name, ".csproj")
}

func libraryHints(p *policyRecord, text string) {
	for _, match := range [][2]string{
		{"openssl", "OpenSSL"}, {"libssl", "libssl"}, {"libcrypto", "libcrypto"}, {"boringssl", "BoringSSL"}, {"libressl", "LibreSSL"}, {"liboqs", "liboqs"}, {"oqsprovider", "OQS Provider"}, {"oqs-provider", "OQS Provider"}, {"circl", "CIRCL"}, {"bouncycastle", "Bouncy Castle"}, {"bouncy-castle", "Bouncy Castle"}, {"cryptography", "cryptography"}, {"rustls", "rustls"}, {"golang.org/x/crypto", "Go x/crypto"}, {"libsodium", "libsodium"}, {"wolfssl", "wolfSSL"}, {"gnutls", "GnuTLS"}, {"mbedtls", "Mbed TLS"}, {"jwt", "JWT library marker"}, {"libssh", "libssh"}, {"paramiko", "Paramiko"}, {"x/crypto/ssh", "Go SSH"}, {"tink", "Tink"}, {"aws-encryption-sdk", "AWS Encryption SDK"}, {"aws_encryption_sdk", "AWS Encryption SDK"}, {"crypto/tls", "Go TLS"}, {"crypto/mlkem", "Go ML-KEM"}, {"jose", "JOSE"}, {"libgcrypt", "libgcrypt"},
	} {
		if strings.Contains(text, match[0]) {
			p.note("Library markers", match[1])
		}
	}
}

func reportKey(p *policyRecord, pub any) {
	var bits int
	var family string
	switch k := pub.(type) {
	case *rsa.PublicKey:
		family, bits = "RSA", k.N.BitLen()
	case *ecdsa.PublicKey:
		family, bits = "ECDSA", k.Params().BitSize
	case ed25519.PublicKey:
		family, bits = "ED25519", len(k)*8
	case *ecdh.PublicKey:
		if k.Curve() != ecdh.X25519() {
			return
		}
		family, bits = "X25519", 256
	default:
		return
	}
	p.algorithms(family)
	p.note("Public key", family+" ("+strconv.Itoa(bits)+" bits)")
}

func materialRecords(p policyRecord, data []byte) []Record {
	// Never parse a private key, even if a public key block is malformed.
	const begin = "-----BEGIN PUBLIC KEY-----"
	const end = "-----END PUBLIC KEY-----"
	rest := data
	for n := 0; n < 32; n++ {
		start := bytes.Index(rest, []byte(begin))
		if start < 0 {
			break
		}
		rest = rest[start:]
		stop := bytes.Index(rest, []byte(end))
		if stop < 0 {
			break
		}
		block := rest[:stop+len(end)]
		rest = rest[len(block):]
		if bytes.Count(block, []byte("-----BEGIN ")) != 1 {
			continue
		}
		if len(block) > 128<<10 {
			continue
		}
		if decoded, _ := pem.Decode(block); decoded != nil && decoded.Type == "PUBLIC KEY" {
			if pub, err := x509.ParsePKIXPublicKey(decoded.Bytes); err == nil {
				reportKey(&p, pub)
			} else {
				p.note("Public key", "Unsupported or malformed")
			}
		}
	}
	if p.Kind == "publicmaterial" && len(data) < 64<<10 && (bytes.HasPrefix(data, []byte("ssh-")) || bytes.HasPrefix(data, []byte("ecdsa-"))) {
		if key, _, _, _, err := ssh.ParseAuthorizedKey(data); err == nil {
			if pub, ok := key.(ssh.CryptoPublicKey); ok {
				p.Properties["SSH"] = "Public key"
				reportKey(&p, pub.CryptoPublicKey())
			}
		}
	}
	p.State = "inventory"
	b := publicBundles{base: objectRecord(p.Domain, p.Kind, "", p.Name)}
	b.add(data)
	records := b.records()
	if p.Kind == "binary" || p.Kind == "dependencyfile" {
		return append([]Record{p.Record}, records...)
	}
	if len(records) == 0 && len(p.Properties) == 0 {
		return nil
	}
	if len(records) == 0 || len(p.Properties) > 0 {
		return append([]Record{p.Record}, records...)
	}
	return records
}

// Match document schemas rather than extensions. Generic JSON belongs to other
// adapters. Never decode registry auth, DSSE payloads, private keys or tokens.
func jsonArtifact(p *policyRecord, data []byte) (bool, error) {
	var envelope struct {
		BOMFormat        string                `json:"bomFormat"`
		SPDX             string                `json:"spdxVersion"`
		Descriptor       struct{ Name string } `json:"descriptor"`
		Schema           struct{ URL string }  `json:"schema"`
		Kind, APIVersion string
	}
	if err := json.Unmarshal(data, &envelope); err != nil {
		if bytes.Contains(data, []byte(`"bomFormat"`)) || bytes.Contains(data, []byte(`"spdxVersion"`)) {
			return true, errors.New("malformed SBOM")
		}
		return false, nil
	}
	if envelope.APIVersion != "" || envelope.Kind != "" {
		return false, nil
	}
	switch {
	case strings.EqualFold(envelope.BOMFormat, "CycloneDX"):
		p.Kind, p.Component = "sbom", "CycloneDX"
	case strings.HasPrefix(envelope.SPDX, "SPDX-"):
		p.Kind, p.Component = "sbom", "SPDX"
	case strings.EqualFold(envelope.Descriptor.Name, "syft") || strings.Contains(envelope.Schema.URL, "anchore/syft"):
		p.Kind, p.Component = "sbom", "Syft"
	default:
		return false, nil
	}
	return true, inspectSBOM(p, data)
}

// Stream package lists to keep the count limit effective even when an input
// contains millions of tiny entries. Nested CycloneDX lists are bounded both
// by cumulative bytes and by depth.
func inspectSBOM(p *policyRecord, raw []byte) error {
	var report struct{ Components, Packages, Artifacts json.RawMessage }
	malformed := errors.New("invalid or absent SBOM package list")
	limit := errors.New("SBOM processing limit exceeded")
	if json.Unmarshal(raw, &report) != nil {
		return malformed
	}
	var packages []byte
	switch p.Component {
	case "CycloneDX":
		packages = report.Components
	case "SPDX":
		packages = report.Packages
	case "Syft":
		packages = report.Artifacts
	}
	count, budget := 0, 32<<20
	var list func([]byte, int) error
	list = func(raw []byte, depth int) error {
		budget -= len(raw)
		if budget < 0 || depth > 8 {
			return limit
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		if tok, err := dec.Token(); err != nil || tok != json.Delim('[') {
			return malformed
		}
		for dec.More() {
			if count >= 20000 {
				return limit
			}
			var pkg struct {
				Name, Type, Version, VersionInfo string
				Components                       json.RawMessage
			}
			if dec.Decode(&pkg) != nil || pkg.Name == "" {
				return malformed
			}
			count++
			if len(pkg.Name) <= 1024 {
				libraryHints(p, strings.ToLower(pkg.Name))
				p.algorithms(pkg.Name)
				v := pkg.Version
				if p.Component == "SPDX" {
					v = pkg.VersionInfo
				}
				LibraryVersion(&p.Record, pkg.Name, v)
			}
			if pkg.Type == "cryptographic-asset" {
				p.Properties["Cryptographic assets"] = "Present"
			}
			if p.Component == "CycloneDX" && len(pkg.Components) > 0 {
				if err := list(pkg.Components, depth+1); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if err := list(packages, 1); err != nil {
		return err
	}
	p.Properties["Components inspected"] = strconv.Itoa(count)
	return nil
}
