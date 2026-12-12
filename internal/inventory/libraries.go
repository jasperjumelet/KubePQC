package inventory

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Versions can be untrusted SBOM fields. Match the entire value against a
// restricted release grammar including common Debian, Ubuntu and Alpine
// suffixes. Never preserve arbitrary build metadata or a partial match.
var libraryRelease = regexp.MustCompile(
	`^(?:[0-9]{1,3}:)?v?([0-9]{1,4})\.([0-9]{1,4})(?:\.([0-9]{1,6})){0,2}(?:[a-z]|p[0-9]{1,3})?` +
		`(?:-r[0-9]{1,4}|-[0-9]{1,4}(?:\.[0-9]{1,4})?(?:ubuntu[0-9]{1,4}(?:\.[0-9]{1,4}){0,3})?)?` +
		`(?:[+~]deb[0-9]{1,3}u[0-9]{1,4}|~bpo[0-9]{1,3}\+[0-9]{1,4})?$`)

const maxLibraryVersions = 32

// Exact package identities only. Names with a similar substring can be
// wrappers, bindings, forks or unrelated libraries with their own versioning.
var libraryFamilies = map[string]string{
	"openssl": "OpenSSL", "openssl-libs": "OpenSSL", "libssl": "OpenSSL", "libcrypto": "OpenSSL",
	"libssl1.0.0": "OpenSSL", "libssl1.1": "OpenSSL", "libcrypto1.1": "OpenSSL",
	"libssl3": "OpenSSL", "libssl3t64": "OpenSSL", "libcrypto3": "OpenSSL", "libssl4": "OpenSSL", "libcrypto4": "OpenSSL",
	"libressl": "LibreSSL", "boringssl": "BoringSSL", "libboringssl": "BoringSSL",
	"libgnutls30": "GnuTLS", "libgnutls30t64": "GnuTLS", "gnutls": "GnuTLS",
	"openssh": "OpenSSH", "openssh-server": "OpenSSH", "openssh-client": "OpenSSH",
	"liboqs": "liboqs", "oqs-provider": "OQS provider", "oqsprovider": "OQS provider",
	"wolfssl": "wolfSSL", "libwolfssl": "wolfSSL", "mbedtls": "Mbed TLS", "libmbedtls": "Mbed TLS",
	"libsodium": "libsodium", "libsodium23": "libsodium", "libsodium26": "libsodium",
	"rustls": "rustls", "cryptography": "cryptography", "pyopenssl": "pyOpenSSL",
	"golang.org/x/crypto": "Go x/crypto", "github.com/cloudflare/circl": "CIRCL",
	"bcprov-jdk18on": "Bouncy Castle", "bcprov-jdk15on": "Bouncy Castle", "bcpkix-jdk18on": "Bouncy Castle",
}

type libraryObservation struct{ Name, Version string }

func (l libraryObservation) valid() bool {
	return len(l.Name) <= 64 && libraryFamilies[l.Name] != "" && len(l.Version) <= 48 && libraryRelease.MatchString(l.Version)
}

// LibraryVersion enriches a node or SBOM record without altering its
// cryptographic evidence, trust, validation or algorithm list.
func LibraryVersion(r *Record, name, version string) {
	if r == nil || len(name) > 64 {
		return
	}
	l := libraryObservation{strings.ToLower(name), version}
	if !l.valid() {
		return
	}
	if r.Properties == nil {
		r.Properties = map[string]string{}
	}
	const field = "Library versions"
	var entries []string
	if current := r.Properties[field]; current != "" {
		entries = strings.Split(current, ", ")
	}
	value := l.Name + " " + l.Version
	if slices.Contains(entries, value) {
		return
	}
	if len(entries) >= maxLibraryVersions {
		r.Properties["Library coverage"] = "Version list truncated"
		return
	}
	entries = append(entries, value)
	slices.Sort(entries)
	r.Properties[field] = strings.Join(entries, ", ")
	if libraryFamilies[l.Name] != "OpenSSL" {
		return
	}
	r.Properties["OpenSSL provider"] = "Unknown"
	// Use only known upstream release lines with a patch number. In
	// particular, the openssl Rust crate has a separate 0.x version series.
	parts := libraryRelease.FindStringSubmatch(l.Version)
	if parts[3] == "" || (parts[1] != "1" && parts[1] != "3" && parts[1] != "4") {
		return
	}
	minor, _ := strconv.Atoi(parts[2])
	label := "3.5.0 or later"
	if parts[1] == "1" || (parts[1] == "3" && minor < 5) {
		label = "Before 3.5.0"
		const action = "Review OpenSSL releases before 3.5.0 for vendor backports and active providers, then test PQC interoperability or plan migration"
		if !slices.Contains(r.Actions, action) {
			r.Actions = append(r.Actions, action)
		}
	}
	const fieldOpenSSL = "OpenSSL upstream"
	if old := r.Properties[fieldOpenSSL]; old != "" && old != label {
		label = "Versions on both sides of 3.5.0"
	}
	r.Properties[fieldOpenSSL] = label
	r.Properties["Library review"] = "pqc-libraries/v1"
}
