// Package inventory extracts bounded, non-secret observations. It never grants
// trust or infers use of an algorithm from its presence in a manifest.
package inventory

import (
	"regexp"
	"slices"
	"strings"

	"github.com/jasperjumelet/kubepqc/internal/certinventory"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

type Record struct {
	Domain, Kind, Namespace, Name, Component, State string
	Properties                                      map[string]string
	Algorithms, Actions                             []string
	Certificate                                     *certinventory.Metadata
	Certificates                                    []NodeCertificate
	Incomplete                                      bool
}

type Source struct {
	Group, Version, Resource string
	Cluster                  bool
	Inspect                  func(*unstructured.Unstructured) []Record
}

// Return canonical names only. Never copy a config line, key or arbitrarily
// long match into a report. A token match alone is inventory evidence.
var names = regexp.MustCompile("(?i)\\b(?:(?:x25519|secp256r1|secp384r1)?ml[-_ ]?kem(?:[-_ ]?(?:512|768|1024))?|ml[-_ ]?dsa(?:[-_ ]?(?:44|65|87))?|slh[-_ ]?dsa|aes(?:[-_ ]?(?:128|192|256|gcm|cbc|ctr))?|chacha20(?:-poly1305)?|poly1305|ecc|ecdsa|ecdh[e]?|x25519|ed25519|ed448|rsa(?:[-_ ]?(?:2048|3072|4096|oaep|pss))?|rs(?:256|384|512)|es(?:256|384|512)|ps(?:256|384|512)|hs(?:256|384|512)|sha[-_ ]?3[-_ ]?(?:224|256|384|512)|sha[-_ ]?(?:1|2|3|224|256|384|512)|hmac|md5|argon2(?:id|i|d)?|pbkdf2|hkdf|scrypt|bcrypt|eddsa|des|3des)\\b")

func Algorithms(text string) []string {
	text = strings.ReplaceAll(text, "_", "-")
	var out []string
	for _, token := range names.FindAllString(text, 256) {
		flat := strings.NewReplacer("-", "", " ", "").Replace(strings.ToUpper(token))
		for _, prefix := range []string{"X25519MLKEM", "SECP256R1MLKEM", "SECP384R1MLKEM", "MLKEM", "MLDSA", "SLHDSA", "AES", "SHA3", "SHA", "RSA"} {
			if !strings.HasPrefix(flat, prefix) {
				continue
			}
			suffix := strings.TrimPrefix(flat, prefix)
			if prefix == "SHA3" && (suffix == "84" || suffix == "") {
				continue
			}
			prefix = strings.NewReplacer("MLKEM", "ML-KEM", "MLDSA", "ML-DSA", "SLHDSA", "SLH-DSA").Replace(prefix)
			if suffix != "" {
				prefix += "-"
			}
			flat = prefix + suffix
			break
		}
		if flat == "CHACHA20POLY1305" {
			flat = "CHACHA20-POLY1305"
		}
		if !slices.Contains(out, flat) {
			out = append(out, flat)
		}
	}
	slices.Sort(out)
	return out
}
