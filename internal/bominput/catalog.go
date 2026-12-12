package bominput

import (
	"regexp"
	"strings"
)

// Use complete names. A description or package with a crypto-related
// substring does not identify a particular implementation.
var libraries = map[string]string{
	"openssl": "OpenSSL", "openssl-libs": "OpenSSL", "openssl3": "OpenSSL", "openssl-libs3": "OpenSSL",
	"libssl": "libssl", "libssl3": "libssl", "libssl3t64": "libssl", "libssl1.1": "libssl", "libssl1.0.0": "libssl",
	"libcrypto": "libcrypto", "libcrypto3": "libcrypto", "libcrypto1.1": "libcrypto",
	"libressl": "LibreSSL", "boringssl": "BoringSSL", "aws-lc": "AWS-LC",
	"openssh": "OpenSSH", "openssh-server": "OpenSSH server", "openssh-client": "OpenSSH client",
	"openssh-clients": "OpenSSH client", "openssh-client-common": "OpenSSH client", "openssh-server-common": "OpenSSH server",
	"libssh": "libssh", "libssh-4": "libssh", "libssh2": "libssh2", "libssh2-1": "libssh2", "paramiko": "Paramiko",
	"liboqs": "liboqs", "oqs-provider": "OQS provider", "oqsprovider": "OQS provider",
	"circl": "CIRCL", "github.com/cloudflare/circl": "CIRCL",
	"bouncycastle": "Bouncy Castle", "bouncy castle": "Bouncy Castle", "bouncy-castle": "Bouncy Castle",
	"bcprov": "Bouncy Castle", "bcprov-jdk15on": "Bouncy Castle", "bcprov-jdk18on": "Bouncy Castle", "bcprov-jdk15to18": "Bouncy Castle",
	"bcpkix-jdk18on": "Bouncy Castle PKIX", "bcpkix-jdk15on": "Bouncy Castle PKIX",
	"org.bouncycastle:bcprov-jdk18on": "Bouncy Castle", "org.bouncycastle:bcprov-jdk15on": "Bouncy Castle",
	"javax.crypto": "Java JCE", "jce": "Java JCE", "sunjce": "SunJCE", "conscrypt": "Conscrypt",
	"tink": "Tink", "nimbus-jose-jwt": "Nimbus JOSE + JWT", "java-jwt": "Java JWT", "jjwt": "JJWT",
	"golang.org/x/crypto": "Go x/crypto", "golang.org/x/crypto/ssh": "Go SSH", "crypto/tls": "Go TLS",
	"crypto/mlkem": "Go ML-KEM", "crypto/x509": "Go X.509", "github.com/golang-jwt/jwt/v5": "Go JWT",
	"node:crypto": "Node.js crypto", "jsonwebtoken": "jsonwebtoken", "jose": "jose", "node-forge": "node-forge",
	"crypto-js": "CryptoJS", "@noble/post-quantum": "Noble post-quantum",
	"cryptography": "Python cryptography", "python3-cryptography": "Python cryptography",
	"pyopenssl": "pyOpenSSL", "pycryptodome": "PyCryptodome", "pyjwt": "PyJWT", "python-jose": "python-jose",
	"rustls": "rustls", "libsodium": "libsodium", "libsodium23": "libsodium", "wolfssl": "wolfSSL",
	"gnutls": "GnuTLS", "libgnutls30": "GnuTLS", "libgnutls30t64": "GnuTLS", "mbedtls": "Mbed TLS",
	"libgcrypt": "libgcrypt", "libgcrypt20": "libgcrypt", "nss": "NSS", "libnss3": "NSS",
}

var release = regexp.MustCompile(`^(?:[0-9]{1,2}:)?v?[0-9]{1,4}(?:\.[0-9]{1,6}){1,4}(?:[a-z]|p[0-9]{1,2})?(?:(?:[-+~.][0-9]{1,4})|(?:[-+~.]?(?:ubuntu|deb|el|rc|r|alpha|beta|u)[0-9]{1,4})){0,3}$`)

// NormalizeLibrary returns a fixed catalog name and an optional release
// string. Unknown names are discarded. Unsafe versions are omitted entirely.
func NormalizeLibrary(name, version string) (Library, bool) {
	if len(name) > 96 {
		return Library{}, false
	}
	canonical, ok := libraries[strings.ToLower(name)]
	if !ok {
		return Library{}, false
	}
	if len(version) > 40 || !release.MatchString(version) {
		version = ""
	}
	return Library{Name: canonical, Version: version}, true
}

var algorithms = func() map[string]string {
	catalog := map[string]string{}
	add := func(name string) { catalog[identifier(name)] = name }
	for _, name := range strings.Fields("RSA ECDSA ECDH ECDHE ECC DH DSA Ed25519 Ed448 X25519 X448 EdDSA RSASSA-PKCS1 RSASSA-PSS RSAES-OAEP RSAES-PKCS1 " +
		"X25519MLKEM768 SecP256r1MLKEM768 SecP384r1MLKEM1024 mlkem768x25519-sha256 sntrup761x25519-sha512 " +
		"ssh-rsa ssh-ed25519 rsa-sha2-256 rsa-sha2-512 SHA-1 SHA-2 SHA-3 MD5 AES-GCM ChaCha20-Poly1305") {
		add(name)
	}
	for family, parameters := range map[string]string{
		"RSA":    "1024 2048 3072 4096 8192",
		"ML-KEM": "512 768 1024", "ML-DSA": "44 65 87",
		"SLH-DSA": "SHA2-128s SHA2-128f SHA2-192s SHA2-192f SHA2-256s SHA2-256f SHAKE-128s SHAKE-128f SHAKE-192s SHAKE-192f SHAKE-256s SHAKE-256f",
		"SHA":     "224 256 384 512", "SHA3": "224 256 384 512",
		"AES": "128 192 256 128-GCM 192-GCM 256-GCM",
	} {
		if family != "SHA" && family != "SHA3" {
			add(family)
		}
		for _, p := range strings.Fields(parameters) {
			add(family + "-" + p)
		}
	}
	for _, scheme := range []string{"RS", "PS", "ES", "HS"} {
		for _, bits := range []string{"256", "384", "512"} {
			add(scheme + bits)
		}
	}
	return catalog
}()

var compactID = strings.NewReplacer("-", "", "_", "", " ", "")

func identifier(value string) string {
	return strings.ToUpper(compactID.Replace(value))
}

func algorithm(name, family, parameter string) string {
	if len(name) > 96 || len(family) > 48 || len(parameter) > 24 {
		return ""
	}
	if family == "" {
		family = name
	}
	if parameter != "" {
		if known := algorithms[identifier(family+"-"+parameter)]; known != "" {
			return known
		}
	}
	if known := algorithms[identifier(name)]; known != "" {
		return known
	}
	return algorithms[identifier(family)]
}

var protocols = map[string]string{
	"TLS": "TLS", "TLS1.0": "TLS 1.0", "TLS1.1": "TLS 1.1", "TLS1.2": "TLS 1.2", "TLS1.3": "TLS 1.3",
	"SSH": "SSH", "SSH1": "SSH 1", "SSH1.0": "SSH 1.0", "SSH1.99": "SSH 1.99", "SSH2": "SSH 2", "SSH2.0": "SSH 2.0",
	"IPSEC": "IPsec", "IKE": "IKE", "IKEV2": "IKEv2",
}

func protocolName(name, kind, version string) string {
	if len(kind) > 16 || len(name) > 64 || len(version) > 12 {
		return ""
	}
	if kind == "" {
		kind = name
	}
	if p := protocols[identifier(kind+version)]; p != "" {
		return p
	}
	return protocols[identifier(kind)]
}
