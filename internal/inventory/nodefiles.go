package inventory

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jasperjumelet/kubepqc/internal/certinventory"
	"golang.org/x/crypto/ssh"
	"k8s.io/apimachinery/pkg/util/validation"
)

const nodeSchema = "kubepqc.node/v2"
const legacyNodeSchema = "kubepqc.node/v1"
const legacyNodeInputs = 14
const snapshotLimit = 128 << 10
const snapshotCertLimit = 384

var errNodeRead = errors.New("node snapshot unavailable, expired or invalid")
var errNodeWrite = errors.New("could not write node inventory")

type nodeSnapshot struct {
	Schema    string
	Node      string
	Collected int64
	Parts     []nodePart
}

// NodeCertificate is a display-only public certificate observation. It
// contains no claims of live usage, path trust or signature verification.
type NodeCertificate struct {
	CertificateType string    `json:"certificateType"`
	PublicKey       string    `json:"publicKey"`
	Signature       string    `json:"signature"`
	PublicKeyBits   int       `json:"publicKeyBits"`
	Classification  string    `json:"classification"`
	Issuer          string    `json:"issuer"`
	NotAfter        time.Time `json:"notAfter"`
}

type nodePart struct {
	Source, Status                           string
	Algorithms, Signals                      []string
	Certificates, Authorities, SelfIssuedCAs int
	Details                                  []certinventory.Snapshot `json:",omitempty"`
	Libraries                                []libraryObservation     `json:",omitempty"`
	Public                                   *nodePublicSummary       `json:",omitempty"`
}

// Aggregate public evidence only. Raw subjects, keys and credentials never
// cross the node boundary. Counts apply to this file, not active connections.
type nodePublicSummary struct {
	Keys, Signatures       []string
	FirstKeyBits, KeyCount int
	EarliestExpiry         int64
}

// No directory traversal, host commands, private keys or includes.
var nodeInputs = []struct {
	file, label string
	limit       int64
	config      bool
}{
	{"proc-crypto", "Kernel Crypto API", 1 << 20, false},
	{"dpkg-status", "Debian packages", 16 << 20, false},
	{"apk-installed", "Alpine packages", 8 << 20, false},
	{"openssl.cnf", "OpenSSL settings", 512 << 10, true},
	{"sshd_config", "SSH server settings", 512 << 10, true},
	{"ssh_host_rsa_key.pub", "SSH RSA public file", 32 << 10, false},
	{"ssh_host_ecdsa_key.pub", "SSH ECDSA public file", 32 << 10, false},
	{"ssh_host_ed25519_key.pub", "SSH Ed25519 public file", 32 << 10, false},
	{"ca-certificates.crt", "System CA bundle", 4 << 20, false},
	{"containerd-config.toml", "containerd settings", 512 << 10, true},
	{"crio.conf", "CRI-O settings", 512 << 10, true},
	{"docker-daemon.json", "Docker settings", 512 << 10, true},
	{"kubelet-config.yaml", "Kubelet settings", 512 << 10, true},
	{"kube-proxy-config.yaml", "Kube-proxy settings", 512 << 10, true},
	// Keep the first 14 inputs stable for v1 snapshot readers.
	{"apiserver.crt", "API server certificate", 1 << 20, false},
	{"apiserver-kubelet-client.crt", "API server to kubelet client certificate", 1 << 20, false},
	{"apiserver-etcd-client.crt", "API server to etcd client certificate", 1 << 20, false},
	{"etcd-server.crt", "etcd server certificate", 1 << 20, false},
	{"etcd-peer.crt", "etcd peer certificate", 1 << 20, false},
	{"etcd-ca.crt", "etcd CA certificate", 1 << 20, false},
	{"cluster-ca.crt", "Cluster CA certificate", 1 << 20, false},
	{"kubelet.crt", "Kubelet serving certificate", 1 << 20, false},
	{"kubelet-client.crt", "Kubelet client certificate", 1 << 20, false},
	{"service-account.crt", "Service account certificate", 1 << 20, false},
	{"sa.pub", "Service account public key", 128 << 10, false},
}

func nodeRoot(dir string) (*os.Root, error) {
	d, err := os.Lstat(dir)
	if err != nil || !d.IsDir() || d.Mode()&os.ModeSymlink != 0 {
		return nil, errNodeRead
	}
	return os.OpenRoot(dir)
}

func boundedNodeFile(root *os.Root, name string, limit int64) ([]byte, string) {
	before, err := root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, "missing"
	}
	if err != nil || !before.Mode().IsRegular() || before.Size() > limit {
		return nil, "rejected"
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, "rejected"
	}
	defer f.Close()
	after, err := f.Stat()
	if err != nil || !after.Mode().IsRegular() || !os.SameFile(before, after) {
		return nil, "rejected"
	}
	// procfs can advertise size zero while returning a nonempty stream.
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, "rejected"
	}
	return data, "read"
}

// WriteNodeSnapshot atomically replaces a single node's redacted JSON file.
// All I/O errors are deliberately collapsed to avoid leaking host paths.
func WriteNodeSnapshot(inputDir, outputDir, nodeName string) error {
	if len(validation.IsDNS1123Subdomain(nodeName)) != 0 {
		return errNodeWrite
	}
	input, err := nodeRoot(inputDir)
	if err != nil {
		return errNodeWrite
	}
	defer input.Close()
	output, err := nodeRoot(outputDir)
	if err != nil {
		return errNodeWrite
	}
	defer output.Close()
	snapshot := nodeSnapshot{Schema: nodeSchema, Node: nodeName, Collected: time.Now().Unix()}
	for _, src := range nodeInputs {
		raw, status := boundedNodeFile(input, src.file, src.limit)
		part := nodePart{Source: src.file, Status: status}
		if status == "read" {
			part.inspect(raw)
		}
		snapshot.Parts = append(snapshot.Parts, part)
	}
	// Keep explicit identity certificates ahead of the potentially large
	// system CA bundle when dividing the detail budget across files.
	remaining := snapshotCertLimit
	for i := len(snapshot.Parts) - 1; i >= 0; i-- {
		p := &snapshot.Parts[i]
		if len(p.Details) > remaining {
			p.Details = p.Details[:remaining]
			p.Status = "partial"
		}
		remaining -= len(p.Details)
	}
	raw, err := json.Marshal(snapshot)
	if err != nil || len(raw) > snapshotLimit || !snapshot.valid(nodeName) {
		return errNodeWrite
	}
	tmp := ".node-" + rand.Text()
	f, err := output.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0640)
	if err != nil {
		return errNodeWrite
	}
	defer output.Remove(tmp)
	_, err = f.Write(raw)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err != nil || closeErr != nil {
		return errNodeWrite
	}
	if output.Rename(tmp, nodeName+".json") != nil {
		return errNodeWrite
	}
	return nil
}

// Validate every value on import. A shared volume is not an authenticity
// boundary. Only canonical snapshots written by this schema are accepted.
func (s nodeSnapshot) valid(node string) bool {
	age := time.Since(time.Unix(s.Collected, 0))
	expected := len(nodeInputs)
	if s.Schema == legacyNodeSchema {
		expected = legacyNodeInputs
	} else if s.Schema != nodeSchema {
		return false
	}
	if s.Node != node || age > 24*time.Hour || age < -5*time.Minute || len(s.Parts) != expected {
		return false
	}
	total := 0
	for i, p := range s.Parts {
		total += len(p.Details)
		if total > snapshotCertLimit || len(p.Details) > p.Certificates {
			return false
		}
		if s.Schema == nodeSchema && p.Certificates > 0 && (p.Public == nil || p.Certificates != len(p.Details) && p.Status != "partial") {
			return false
		}
		for _, cert := range p.Details {
			if _, ok := cert.Metadata(); !ok {
				return false
			}
		}
		if p.Source != nodeInputs[i].file || len(p.Signals) > 64 || len(p.Algorithms) > 128 || !slices.IsSorted(p.Signals) || !slices.IsSorted(p.Algorithms) {
			return false
		}
		if s.Schema == legacyNodeSchema && (len(p.Details) > 0 || len(p.Libraries) > 0 || p.Public != nil) {
			return false
		}
		if !p.validExtensions() {
			return false
		}
		switch p.Status {
		case "missing", "rejected":
			if len(p.Signals)+len(p.Algorithms) != 0 || p.Certificates != 0 || p.Public != nil || len(p.Libraries) != 0 {
				return false
			}
		case "read", "partial":
		default:
			return false
		}
		if p.SelfIssuedCAs < 0 || p.SelfIssuedCAs > p.Authorities || p.Authorities > p.Certificates || p.Certificates > 2048 || (p.Certificates != 0 && !strings.HasSuffix(p.Source, ".crt")) {
			return false
		}
		for i, signal := range p.Signals {
			if (i > 0 && signal == p.Signals[i-1]) || !slices.Contains(nodeSignals, signal) {
				return false
			}
		}
		for i, name := range p.Algorithms {
			if (i > 0 && name == p.Algorithms[i-1]) || len(name) > 64 || !slices.Equal(Algorithms(name), []string{name}) {
				return false
			}
		}
	}
	return true
}

func (p nodePart) validExtensions() bool {
	if len(p.Libraries) > maxLibraryVersions || (len(p.Libraries) > 0 && p.Source != "dpkg-status" && p.Source != "apk-installed") {
		return false
	}
	for i, lib := range p.Libraries {
		if !lib.valid() || slices.Contains(p.Libraries[:i], lib) {
			return false
		}
	}
	if p.Public == nil {
		return true
	}
	v := p.Public
	if v.KeyCount <= 0 || v.KeyCount > 2048 || v.FirstKeyBits < 0 || v.FirstKeyBits > 1<<20 {
		return false
	}
	if strings.HasSuffix(p.Source, ".pub") {
		if v.KeyCount > 16 || len(v.Signatures) != 0 || v.EarliestExpiry != 0 {
			return false
		}
	} else if !strings.HasSuffix(p.Source, ".crt") || v.KeyCount != p.Certificates || v.EarliestExpiry < -62135596800 || v.EarliestExpiry > 253402300799 {
		return false
	}
	for _, group := range [][]string{v.Keys, v.Signatures} {
		if len(group) > len(p.Algorithms) || !slices.IsSorted(group) {
			return false
		}
		for i, name := range group {
			if !slices.Contains(p.Algorithms, name) || i > 0 && name == group[i-1] {
				return false
			}
		}
	}
	return true
}

// ReadNodeSnapshot joins one fresh, schema-checked local snapshot to its node.
func ReadNodeSnapshot(dir, nodeName string, selected ...string) ([]Record, error) {
	if len(validation.IsDNS1123Subdomain(nodeName)) != 0 {
		return nil, errNodeRead
	}
	root, err := nodeRoot(dir)
	if err != nil {
		return nil, errNodeRead
	}
	defer root.Close()
	raw, status := boundedNodeFile(root, nodeName+".json", snapshotLimit)
	if status != "read" {
		return nil, errNodeRead
	}
	var s nodeSnapshot
	if json.Unmarshal(raw, &s) != nil || !s.valid(nodeName) {
		return nil, errNodeRead
	}
	canonical, err := json.Marshal(s)
	if err != nil || !bytes.Equal(raw, canonical) {
		return nil, errNodeRead
	}
	// During a rolling upgrade the volume can still contain a previous,
	// broader set of mounts. Wait for a report matching this installation.
	if len(selected) > 0 {
		var present []string
		for _, part := range s.Parts {
			if part.Status != "missing" {
				present = append(present, part.Source)
			}
		}
		slices.Sort(present)
		allowed := slices.Clone(selected)
		slices.Sort(allowed)
		if !slices.Equal(present, allowed) {
			return nil, errNodeRead
		}
	}
	return s.records(), nil
}

func (s nodeSnapshot) records() []Record {
	collected := time.Unix(s.Collected, 0).UTC().Format(time.RFC3339)
	overview := Record{Domain: "nodes", Kind: "node", Name: s.Node, State: "inventory", Component: "Host file coverage", Properties: map[string]string{"Collected": collected, "Schema": s.Schema}}
	var rows []Record
	gaps := map[string][]string{}
	for i, p := range s.Parts {
		src := nodeInputs[i]
		if p.Status != "read" {
			gaps[p.Status] = append(gaps[p.Status], src.label)
		}
		if p.Status == "missing" || p.Status == "rejected" {
			continue
		}
		r := Record{Domain: "nodes", Kind: "node", Name: s.Node, State: "inventory", Component: src.label, Algorithms: p.Algorithms, Properties: map[string]string{"Collected": collected, "Source status": p.Status}}
		for _, lib := range p.Libraries {
			LibraryVersion(&r, lib.Name, lib.Version)
		}
		if p.Public != nil {
			p.Public.enrich(&r, s.Collected)
		}
		if len(p.Signals) > 0 {
			r.Properties["Indicators"] = strings.Join(p.Signals, ", ")
		}
		if src.config && len(p.Algorithms)+len(p.Signals) > 0 {
			r.State = "configured"
		}
		if p.Certificates > 0 {
			r.Properties["Parsed certificates"] = strconv.Itoa(p.Certificates)
			if len(p.Details) != p.Certificates {
				r.Properties["Individual certificates"] = strconv.Itoa(len(p.Details)) + " of " + strconv.Itoa(p.Certificates)
			}
			for _, cert := range p.Details {
				md, _ := cert.Metadata() // validated by nodeSnapshot.valid
				r.Certificates = append(r.Certificates, NodeCertificate{
					CertificateType: md.CertificateType, PublicKey: md.PublicKey.Name, Signature: md.Signature.Name,
					PublicKeyBits: md.PublicKeyBits, Classification: md.Classification, Issuer: md.Issuer, NotAfter: md.NotAfter,
				})
			}
			r.Properties["CA certificates"] = strconv.Itoa(p.Authorities)
			r.Properties["Self-issued CAs"] = strconv.Itoa(p.SelfIssuedCAs)
		}
		if slices.Contains(p.Signals, "TLS verification disabled") {
			r.Actions = append(r.Actions, "Check the affected runtime or registry and restore certificate verification")
		}
		if slices.Contains(p.Signals, "Insecure registry configured") {
			r.Actions = append(r.Actions, "Review the registry exceptions and confirm transport protection")
		}
		if slices.Contains(p.Signals, "Minimum TLS 1.0") || slices.Contains(p.Signals, "Minimum TLS 1.1") {
			r.Actions = append(r.Actions, "Check the active TLS settings and phase out legacy protocol support")
		}
		rows = append(rows, r)
	}
	for code, labels := range gaps {
		overview.Properties[code] = strings.Join(labels, ", ")
	}
	overview.Properties["Readable supplied inputs"] = strconv.Itoa(len(rows)) + " of " + strconv.Itoa(len(s.Parts)-len(gaps["missing"]))
	overview.Properties["Readable inputs"] = strconv.Itoa(len(rows)) + " of " + strconv.Itoa(len(s.Parts))
	if len(rows) == 0 || len(gaps["rejected"]) > 0 || len(gaps["partial"]) > 0 {
		overview.Actions = []string{"Review host collector mounts, file permissions and parser coverage"}
	}
	return append([]Record{overview}, rows...)
}

var nodeSignals = []string{
	"OpenSSL", "LibreSSL", "BoringSSL", "GnuTLS", "OpenSSH", "OpenVPN", "strongSwan", "WireGuard", "CA certificates",
	"wolfSSL", "Mbed TLS", "libsodium", "rustls", "cryptography", "pyOpenSSL", "Go x/crypto", "CIRCL", "Bouncy Castle",
	"containerd", "CRI-O", "Docker", "Kubelet", "Kube-proxy", "CNI plugins", "liboqs", "OQS provider",
	"SSH key exchange", "SSH host algorithms", "SSH key acceptance", "SSH ciphers", "SSH MACs",
	"OpenSSL groups", "OpenSSL ciphers", "OpenSSL signature algorithms", "OpenSSL provider hint",
	"TLS verification disabled", "TLS verification enabled", "TLS enabled", "TLS disabled", "Insecure registry configured",
	"TLS certificate reference", "Client CA reference", "Certificate rotation enabled", "TLS ciphers",
	"Minimum TLS 1.0", "Minimum TLS 1.1", "Minimum TLS 1.2", "Minimum TLS 1.3",
	"Included configuration omitted", "Scoped SSH rules omitted", "Removal rule omitted",
}

func (p *nodePart) signal(name string) {
	if !slices.Contains(p.Signals, name) {
		p.Signals = append(p.Signals, name)
	}
}

func (p *nodePart) algorithms(value string) {
	if len(value) > 4096 {
		p.Status = "partial"
		return
	}
	for _, a := range Algorithms(value) {
		if !slices.Contains(p.Algorithms, a) {
			p.Algorithms = append(p.Algorithms, a)
		}
	}
}

func (p *nodePart) inspect(data []byte) {
	if len(bytes.TrimSpace(data)) == 0 {
		p.Status = "partial"
		return
	}
	switch p.Source {
	case "sa.pub":
		p.inspectServiceKeys(data)
	case "ssh_host_rsa_key.pub", "ssh_host_ecdsa_key.pub", "ssh_host_ed25519_key.pub":
		key, _, _, rest, err := ssh.ParseAuthorizedKey(data)
		if err != nil || len(bytes.TrimSpace(rest)) != 0 {
			p.Status = "partial"
			return
		}
		public, ok := key.(ssh.CryptoPublicKey)
		if !ok {
			p.Status = "partial"
			return
		}
		p.inspectPublicKey(public.CryptoPublicKey())
	case "docker-daemon.json":
		p.inspectDocker(data)
	case "dpkg-status", "apk-installed":
		p.inspectPackages(data)
	default:
		if strings.HasSuffix(p.Source, ".crt") {
			p.inspectCA(data)
		} else {
			p.inspectLines(data)
		}
	}
	slices.Sort(p.Algorithms)
	slices.Sort(p.Signals)
	if p.Public != nil {
		slices.Sort(p.Public.Keys)
		slices.Sort(p.Public.Signatures)
	}
}

func (p *nodePart) inspectCA(data []byte) {
	if bytes.Contains(data, []byte("PRIVATE KEY-----")) {
		p.Status = "rejected"
		return
	}
	markers := bytes.Count(data, []byte("-----BEGIN CERTIFICATE-----"))
	for len(bytes.TrimSpace(data)) > 0 {
		b, rest := pem.Decode(data)
		if b == nil || p.Certificates >= 2048 {
			p.Status = "partial"
			break
		}
		data = rest
		if b.Type != "CERTIFICATE" || len(b.Bytes) > certinventory.MaxCertificateBytes {
			p.Status = "partial"
			continue
		}
		info, err := certinventory.InspectDER(b.Bytes)
		if err != nil {
			p.Status = "partial"
			continue
		}
		p.Certificates++
		detail := info.Snapshot()
		if _, ok := detail.Metadata(); ok && len(p.Details) < snapshotCertLimit {
			p.Details = append(p.Details, detail)
		} else {
			p.Status = "partial"
		}
		p.publicEntry(info.PublicKey.Name, info.PublicKeyBits, info.Signature.Name, info.NotAfter.Unix())
		if cert, err := x509.ParseCertificate(b.Bytes); err == nil && cert.IsCA {
			p.Authorities++
			if bytes.Equal(cert.RawIssuer, cert.RawSubject) {
				p.SelfIssuedCAs++
			}
		}
	}
	if markers != p.Certificates || p.Certificates == 0 {
		p.Status = "partial"
	}
}

func (p *nodePart) publicEntry(key string, bits int, signature string, expires int64) {
	if p.Public == nil {
		p.Public = &nodePublicSummary{FirstKeyBits: bits, EarliestExpiry: expires}
	}
	v := p.Public
	v.KeyCount++
	if expires < v.EarliestExpiry {
		v.EarliestExpiry = expires
	}
	add := func(dest *[]string, label string) {
		for _, name := range Algorithms(label) {
			if !slices.Contains(*dest, name) {
				*dest = append(*dest, name)
			}
			if !slices.Contains(p.Algorithms, name) {
				p.Algorithms = append(p.Algorithms, name)
			}
		}
	}
	add(&v.Keys, key)
	add(&v.Signatures, signature)
}

func (v nodePublicSummary) enrich(r *Record, collected int64) {
	props := r.Properties
	props["Public keys"] = strconv.Itoa(v.KeyCount)
	if len(v.Keys) > 0 {
		props["Public key algorithms"] = strings.Join(v.Keys, ", ")
	}
	if len(v.Signatures) > 0 {
		props["Signature algorithms"] = strings.Join(v.Signatures, ", ")
	}
	if v.KeyCount == 1 && v.FirstKeyBits > 0 {
		props["Public key bits"] = strconv.Itoa(v.FirstKeyBits)
	}
	if v.EarliestExpiry != 0 {
		props["Earliest expiry"] = time.Unix(v.EarliestExpiry, 0).UTC().Format(time.RFC3339)
		if v.EarliestExpiry <= collected+30*24*60*60 {
			r.Actions = append(r.Actions, "Review expired or soon-expiring certificates and verify which ones are in use")
		}
	}
	if slices.Contains(v.Keys, "RSA") || slices.Contains(v.Keys, "ECDSA") || slices.Contains(v.Keys, "ED25519") {
		if strings.HasPrefix(r.Component, "SSH ") {
			r.Actions = append(r.Actions, "Review the active SSH host key algorithms and the supported client migration path")
			return
		}
		r.Actions = append(r.Actions, "Confirm the active identity and plan migration of classical keys with the issuer")
	}
}

func (p *nodePart) inspectServiceKeys(data []byte) {
	if bytes.Contains(data, []byte("PRIVATE KEY-----")) {
		p.Status = "rejected"
		return
	}
	for i := 0; len(bytes.TrimSpace(data)) > 0; i++ {
		if i >= 16 {
			p.Status = "partial"
			return
		}
		b, rest := pem.Decode(data)
		if b == nil {
			p.Status = "partial"
			return
		}
		data = rest
		var parsed any
		var err error
		switch b.Type {
		case "PUBLIC KEY":
			parsed, err = x509.ParsePKIXPublicKey(b.Bytes)
		case "RSA PUBLIC KEY":
			parsed, err = x509.ParsePKCS1PublicKey(b.Bytes)
		default:
			p.Status = "partial"
			continue
		}
		if err != nil {
			p.Status = "partial"
			continue
		}
		p.inspectPublicKey(parsed)
	}
}

func (p *nodePart) inspectPublicKey(key any) {
	switch pub := key.(type) {
	case *rsa.PublicKey:
		p.publicEntry("RSA", pub.N.BitLen(), "", 0)
	case *ecdsa.PublicKey:
		p.publicEntry("ECDSA", pub.Curve.Params().BitSize, "", 0)
	case ed25519.PublicKey:
		p.publicEntry("Ed25519", len(pub)*8, "", 0)
	default:
		p.Status = "partial"
	}
}

func (p *nodePart) inspectDocker(data []byte) {
	var cfg struct {
		TLS      *bool    `json:"tls"`
		Verify   *bool    `json:"tlsverify"`
		Insecure []string `json:"insecure-registries"`
	}
	if json.Unmarshal(data, &cfg) != nil {
		p.Status = "partial"
		return
	}
	if cfg.TLS != nil {
		if *cfg.TLS {
			p.signal("TLS enabled")
		} else {
			p.signal("TLS disabled")
		}
	}
	if cfg.Verify != nil {
		p.verify(*cfg.Verify)
	}
	if len(cfg.Insecure) > 0 {
		p.signal("Insecure registry configured")
	}
}

func (p *nodePart) verify(enabled bool) {
	if enabled {
		p.signal("TLS verification enabled")
	} else {
		p.signal("TLS verification disabled")
	}
}

var packageFamilies = map[string]string{
	"openvpn": "OpenVPN", "strongswan": "strongSwan", "wireguard-tools": "WireGuard",
	"ca-certificates": "CA certificates", "containerd": "containerd", "containerd.io": "containerd", "cri-o": "CRI-O",
	"docker": "Docker", "docker-ce": "Docker", "docker.io": "Docker", "kubelet": "Kubelet", "kube-proxy": "Kube-proxy",
	"kubernetes-cni": "CNI plugins", "containernetworking-plugins": "CNI plugins",
}

func (p *nodePart) inspectPackages(data []byte) {
	scan := bufio.NewScanner(bytes.NewReader(data))
	var pkg, version string
	var installed bool
	flush := func() {
		if label := packageFamilies[pkg]; installed && label != "" {
			p.signal(label)
		}
		if label := libraryFamilies[pkg]; installed && label != "" {
			p.signal(label)
			l := libraryObservation{pkg, version}
			if l.valid() && !slices.Contains(p.Libraries, l) {
				if len(p.Libraries) < maxLibraryVersions {
					p.Libraries = append(p.Libraries, l)
				} else {
					p.Status = "partial"
				}
			}
		}
		pkg, version, installed = "", "", false
	}
	for scan.Scan() {
		line := scan.Text()
		switch {
		case line == "":
			flush()
		case p.Source == "apk-installed" && strings.HasPrefix(line, "P:"):
			pkg, installed = line[2:], true
		case p.Source == "apk-installed" && strings.HasPrefix(line, "V:"):
			version = line[2:]
		case p.Source == "dpkg-status" && strings.HasPrefix(line, "Package: "):
			pkg = line[9:]
		case p.Source == "dpkg-status" && strings.HasPrefix(line, "Version: "):
			version = line[9:]
		case p.Source == "dpkg-status" && strings.HasPrefix(line, "Status: "):
			installed = strings.HasSuffix(line, " ok installed")
		}
	}
	flush()
	if scan.Err() != nil {
		p.Status = "partial"
	}
}

func (p *nodePart) inspectLines(data []byte) {
	scan := bufio.NewScanner(bytes.NewReader(data))
	inCiphers := false
	for scan.Scan() {
		raw, _, _ := strings.Cut(scan.Text(), "#")
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, ";") {
			continue
		}
		if inCiphers && strings.HasPrefix(line, "- ") {
			p.algorithms(line[2:])
			continue
		}
		inCiphers = false
		i := strings.IndexAny(line, " \t=:")
		if i < 0 {
			continue
		}
		key := strings.ToLower(line[:i])
		value := strings.Trim(strings.TrimLeft(line[i:], " \t=:"), " \t\"'")
		if value == "" && key != "tlsciphersuites" {
			continue
		}
		switch p.Source {
		case "proc-crypto":
			if key == "name" {
				p.algorithms(value)
			}
		case "sshd_config":
			if key == "match" {
				p.Status = "partial"
				p.signal("Scoped SSH rules omitted")
				return
			}
			if key == "include" {
				p.Status = "partial"
				p.signal("Included configuration omitted")
				continue
			}
			title := map[string]string{"kexalgorithms": "SSH key exchange", "hostkeyalgorithms": "SSH host algorithms", "pubkeyacceptedalgorithms": "SSH key acceptance", "ciphers": "SSH ciphers", "macs": "SSH MACs"}[key]
			if title == "" {
				continue
			}
			if strings.HasPrefix(value, "-") {
				p.signal("Removal rule omitted")
				continue
			}
			p.signal(title)
			p.algorithms(strings.NewReplacer("mlkem768x25519", "ML-KEM-768 X25519", "curve25519", "X25519", "sha2-", "sha-").Replace(strings.ToLower(value)))
		case "openssl.cnf":
			switch key {
			case ".include":
				p.Status = "partial"
				p.signal("Included configuration omitted")
			case "minprotocol":
				p.minTLS(value)
			case "groups", "curves":
				p.signal("OpenSSL groups")
				p.algorithms(value)
			case "signaturealgorithms":
				p.signal("OpenSSL signature algorithms")
				p.algorithms(value)
			case "cipherstring", "ciphersuites":
				p.signal("OpenSSL ciphers")
				for item := range strings.SplitSeq(value, ":") {
					if !strings.HasPrefix(item, "!") && !strings.HasPrefix(item, "-") {
						p.algorithms(item)
					}
				}
			case "providers":
				p.signal("OpenSSL provider hint")
			}
		case "containerd-config.toml", "crio.conf":
			if key == "insecure_skip_verify" || key == "tls_verify" {
				if enabled, err := strconv.ParseBool(value); err == nil {
					if key == "insecure_skip_verify" {
						enabled = !enabled
					}
					p.verify(enabled)
				}
			}
			if key == "cert_file" || key == "tls_cert" {
				p.signal("TLS certificate reference")
			}
		case "kubelet-config.yaml", "kube-proxy-config.yaml":
			switch key {
			case "tlscertfile":
				p.signal("TLS certificate reference")
			case "clientcafile":
				p.signal("Client CA reference")
			case "rotatecertificates":
				if value == "true" {
					p.signal("Certificate rotation enabled")
				}
			case "tlsminversion":
				p.minTLS(value)
			case "tlsciphersuites":
				p.signal("TLS ciphers")
				p.algorithms(value)
				inCiphers = true
			}
		}
	}
	if scan.Err() != nil {
		p.Status = "partial"
	}
}

func (p *nodePart) minTLS(value string) {
	switch strings.ToLower(value) {
	case "tlsv1", "tlsv1.0", "versiontls10":
		p.signal("Minimum TLS 1.0")
	case "tlsv1.1", "versiontls11":
		p.signal("Minimum TLS 1.1")
	case "tlsv1.2", "versiontls12":
		p.signal("Minimum TLS 1.2")
	case "tlsv1.3", "versiontls13":
		p.signal("Minimum TLS 1.3")
	}
}
