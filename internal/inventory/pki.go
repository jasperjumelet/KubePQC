package inventory

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"maps"
	"slices"
	"strconv"

	"github.com/jasperjumelet/kubepqc/internal/certinventory"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/util/validation"
)

// Fields are read in a stable order but neither field names nor values ever
// enter a record. In particular no data is forwarded to the text classifier
// from an Opaque Secret. Only exact PEM labels mark possible private keys.
func OpaqueRecords(s *corev1.Secret) []Record {
	if s.Type != corev1.SecretTypeOpaque {
		return nil
	}
	b := publicBundles{base: objectRecord("pki", "secret", s.Namespace, s.Name)}
	b.base.Properties["Secret type"] = "Opaque"
	for _, k := range slices.Sorted(maps.Keys(s.Data)) {
		b.add(s.Data[k])
	}
	return b.records()
}

func ConfigRecords(cm *corev1.ConfigMap) []Record {
	b := publicBundles{base: objectRecord("pki", "configmap", cm.Namespace, cm.Name)}
	for _, k := range slices.Sorted(maps.Keys(cm.Data)) {
		b.add([]byte(cm.Data[k]))
	}
	for _, k := range slices.Sorted(maps.Keys(cm.BinaryData)) {
		b.add(cm.BinaryData[k])
	}
	return b.records()
}

func objectRecord(domain, kind, namespace, name string) Record {
	return Record{Domain: domain, Kind: kind, Name: name, Namespace: namespace, State: "inventory", Properties: map[string]string{}}
}

type publicBundles struct {
	base                            Record
	out                             []Record
	count                           int
	keyMarker, malformed, truncated bool
}

// CA stores can contain several unrelated chains. A separate limit on the
// number of inputs bounds parsing work, including malformed PEM markers.
const maxBundleEntries = 256

func (b *publicBundles) add(raw []byte) {
	for _, label := range []string{"PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "DSA PRIVATE KEY", "OPENSSH PRIVATE KEY", "ENCRYPTED PRIVATE KEY"} {
		if bytes.Contains(raw, []byte("-----BEGIN "+label+"-----")) {
			b.keyMarker = true
			break
		}
	}
	const begin = "-----BEGIN CERTIFICATE-----"
	const end = "-----END CERTIFICATE-----"
	var chain [][]byte
	var previous *x509.Certificate
	flush := func() {
		if len(chain) > 0 {
			b.emit(chain)
			chain = nil
		}
	}
	if len(raw) > 1 && raw[0] == 0x30 && len(raw) <= certinventory.MaxCertificateBytes {
		if b.count >= maxBundleEntries {
			b.truncated = true
			return
		}
		// Avoid treating arbitrary ASN.1 data as a certificate.
		if cert, err := x509.ParseCertificate(raw); err == nil {
			b.count++
			b.emit([][]byte{cert.Raw})
			return
		}
	}
	for {
		start := bytes.Index(raw, []byte(begin))
		if start < 0 {
			break
		}
		if b.count >= maxBundleEntries {
			b.truncated = true
			break
		}
		b.count++
		raw = raw[start:]
		// Isolate only CERTIFICATE blocks. Never let pem.Decode walk ahead to
		// a private key, even if a preceding certificate is malformed.
		next := bytes.Index(raw[len(begin):], []byte("-----BEGIN "))
		span := raw
		if next >= 0 {
			span = raw[:len(begin)+next]
		}
		cut := bytes.Index(span, []byte(end))
		if next >= 0 && cut < 0 {
			b.malformed = true
			flush()
			raw = raw[len(span):]
			continue
		}
		if cut < 0 {
			b.malformed = true
			break
		}
		block := raw[:cut+len(end)]
		raw = raw[len(block):]
		if len(block) > certinventory.MaxCertificateBytes*2 {
			b.malformed = true
			flush()
			continue
		}
		decoded, _ := pem.Decode(block)
		if decoded == nil || decoded.Type != "CERTIFICATE" || len(decoded.Bytes) > certinventory.MaxCertificateBytes {
			b.malformed = true
			flush()
			continue
		}
		cert, err := x509.ParseCertificate(decoded.Bytes)
		if err != nil {
			flush()
			b.emit([][]byte{decoded.Bytes})
			continue
		}
		if len(chain) > 0 && (len(chain) >= certinventory.MaxChainCertificates || bytes.Equal(previous.RawSubject, previous.RawIssuer) || !bytes.Equal(previous.RawIssuer, cert.RawSubject)) {
			flush()
		}
		previous = cert
		chain = append(chain, decoded.Bytes)
	}
	flush()
}

func (b *publicBundles) emit(chain [][]byte) {
	md, err := certinventory.InspectChainDER(chain)
	if !md.CertificateParsed && md.PublicKey.OID == "" && md.Signature.OID == "" {
		b.malformed = true
		return
	}
	// Keep stable issuer correlations without exporting distinguished names.
	md.RedactNames()
	r := b.base
	r.Properties = maps.Clone(b.base.Properties)
	r.Component = fmt.Sprintf("Certificate set %d", len(b.out)+1)
	r.Certificate = &md
	r.Incomplete = err != nil
	r.Properties["Certificates"] = strconv.Itoa(len(chain))
	if c, parseErr := x509.ParseCertificate(chain[0]); parseErr == nil {
		role := "End entity"
		if c.IsCA {
			role = "Non-self-issued CA"
			if bytes.Equal(c.RawSubject, c.RawIssuer) {
				role = "Self-issued CA"
			}
		}
		r.Properties["First certificate"] = role
		for _, u := range c.URIs {
			if u.Scheme == "spiffe" && u.Host != "" {
				r.Properties["URI SAN"] = "SPIFFE scheme present"
				break
			}
		}
	}
	b.out = append(b.out, r)
}

func (b *publicBundles) records() []Record {
	if b.keyMarker {
		r := b.base
		r.Component = "Private key marker"
		r.Properties = maps.Clone(b.base.Properties)
		r.Properties["PEM label"] = "Private key marker present"
		r.Actions = []string{"Confirm protected key storage and review rotation with the owner"}
		if r.Kind == "configmap" {
			r.Actions = []string{"Check the private key marker in this ConfigMap and rotate any exposed key"}
		}
		b.out = append(b.out, r)
	}
	if b.malformed || b.truncated {
		r := b.base
		r.Component = "Incomplete public certificate inventory"
		r.Properties = maps.Clone(b.base.Properties)
		if b.truncated {
			r.Properties["Limit reached"] = strconv.Itoa(maxBundleEntries)
		}
		if b.malformed {
			r.Properties["Malformed certificate"] = "Detected"
		}
		r.Incomplete = true
		r.Actions = []string{"Review the supplied certificate data and split large bundles"}
		b.out = append(b.out, r)
	}
	return b.out
}

// CertificateRecord enriches the existing cert-manager list. Requested
// algorithms are a desired state and may differ from the issued certificate.
func CertificateRecord(item *unstructured.Unstructured) Record {
	r := objectRecord("pki", "certificate", item.GetNamespace(), item.GetName())
	r.State = "configured"
	r.Properties["Issuer type"] = issuerType(item)
	if key := fieldText(item, "spec", "privateKey", "algorithm"); key != "" {
		switch key {
		case "RSA", "ECDSA", "Ed25519", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87":
			r.Properties["Requested key"] = key
			r.Algorithms = []string{key}
		default:
			r.Properties["Requested key"] = "Other"
		}
	}
	return r
}

func fieldText(u *unstructured.Unstructured, path ...string) string {
	value, _, _ := unstructured.NestedString(u.Object, path...)
	return value
}

func issuerType(u *unstructured.Unstructured) string {
	switch fieldText(u, "spec", "issuerRef", "group") {
	case "", "cert-manager.io":
		switch fieldText(u, "spec", "issuerRef", "kind") {
		case "", "Issuer":
			return "Issuer"
		case "ClusterIssuer":
			return "ClusterIssuer"
		}
	}
	return "External issuer"
}

func issuerRecords(item *unstructured.Unstructured, kind string) []Record {
	r := objectRecord("pki", kind, item.GetNamespace(), item.GetName())
	r.State = "configured"
	r.Properties["Provider"] = "Unknown"
	var bundle string
	for _, provider := range []string{"vault", "ca", "acme", "selfSigned", "venafi"} {
		if _, ok, _ := unstructured.NestedFieldNoCopy(item.Object, "spec", provider); !ok {
			continue
		}
		r.Properties["Provider"] = provider
		bundle = fieldText(item, "spec", provider, "caBundle")
		if provider == "vault" {
			for _, method := range []string{"appRole", "kubernetes", "tokenSecretRef", "jwt"} {
				if _, ok, _ := unstructured.NestedFieldNoCopy(item.Object, "spec", "vault", "auth", method); ok {
					r.Properties["Vault authentication"] = method
					break
				}
			}
		}
		break
	}
	if bundle == "" {
		return []Record{r}
	}
	b := publicBundles{base: r}
	b.addEncoded(bundle)
	return b.withFallback()
}

func (b *publicBundles) addEncoded(value string) {
	if value == "" {
		return
	}
	if len(value) > 2<<20 {
		b.truncated = true
		return
	}
	raw, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		b.malformed = true
		return
	}
	b.addRequired(raw)
}

func (b *publicBundles) addRequired(raw []byte) {
	before := len(b.out)
	b.add(raw)
	if len(b.out) == before && !b.truncated {
		b.malformed = true
	}
}

func (b *publicBundles) withFallback() []Record {
	if results := b.records(); len(results) > 0 {
		return results
	}
	return []Record{b.base}
}

func trustRecords(item *unstructured.Unstructured) []Record {
	b := publicBundles{base: objectRecord("pki", "clustertrustbundle", "", item.GetName())}
	b.addRequired([]byte(fieldText(item, "spec", "trustBundle")))
	return b.withFallback()
}

func requestRecords(item *unstructured.Unstructured, kind string) []Record {
	r := objectRecord("pki", kind, item.GetNamespace(), item.GetName())
	requestField := "request"
	switch kind {
	case "certificaterequest":
		r.Properties["Issuer type"] = issuerType(item)
	case "podcertificaterequest":
		requestField = "stubPKCS10Request"
		// Both are names of resources in this namespace. Do not retain UIDs,
		// the pod's credentials, or arbitrary request fields.
		if pod := fieldText(item, "spec", "podName"); len(validation.IsDNS1123Subdomain(pod)) == 0 {
			r.Properties["Requested for pod"] = pod
		}
		if account := fieldText(item, "spec", "serviceAccountName"); len(validation.IsDNS1123Subdomain(account)) == 0 {
			r.Properties["Service account"] = account
		}
	}
	describeRequest(&r, fieldText(item, "spec", requestField))
	b := publicBundles{base: r}
	if kind == "podcertificaterequest" {
		if chain := fieldText(item, "status", "certificateChain"); chain != "" {
			b.addRequired([]byte(chain))
		}
	} else {
		b.addEncoded(fieldText(item, "status", "certificate"))
		if kind == "certificaterequest" {
			b.addEncoded(fieldText(item, "status", "ca"))
		}
	}
	if len(b.out) == 0 {
		b.base.Properties["Issued certificate"] = "Not observed"
	}
	return b.withFallback()
}

func describeRequest(r *Record, encoded string) {
	r.Properties["CSR"] = "Unavailable or unrecognized"
	if encoded == "" || len(encoded) > certinventory.MaxCertificateBytes*3 {
		return
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return
	}
	raw = bytes.TrimLeft(raw, " \r\n\t")
	if bytes.HasPrefix(raw, []byte("-----BEGIN CERTIFICATE REQUEST-----")) {
		if bytes.Count(raw, []byte("-----BEGIN ")) != 1 {
			return
		}
		p, rest := pem.Decode(raw)
		if p == nil || p.Type != "CERTIFICATE REQUEST" || len(bytes.TrimSpace(rest)) != 0 {
			return
		}
		raw = p.Bytes
	}
	key, sig, err := certinventory.InspectRequestDER(raw)
	if err != nil {
		return
	}
	r.Properties["CSR"] = "Request identifiers only"
	r.Properties["Requested key"] = key.Name
	r.Properties["Request signature"] = sig.Name
	for _, alg := range []certinventory.Algorithm{key, sig} {
		if alg.Recognition == certinventory.Recognized && !slices.Contains(r.Algorithms, alg.Name) {
			r.Algorithms = append(r.Algorithms, alg.Name)
		}
	}
}
