// pqc-audit inventories TLS posture in a Kubernetes cluster or at explicit endpoints.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"net"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"
)

const (
	exitUsage      = 2
	defaultTimeout = 8 * time.Second
)

type classification string

const (
	quantumVulnerable classification = "Quantum-Vulnerable"
	hybridReady       classification = "Hybrid-Ready"
	pqcReady          classification = "PQC-Ready"
	unknown           classification = "Unknown"
)

type finding struct {
	Target               string         `json:"target"`
	Source               string         `json:"source"`
	Classification       classification `json:"classification"`
	TLSVersion           string         `json:"tlsVersion,omitempty"`
	CipherSuite          string         `json:"cipherSuite,omitempty"`
	CertificateAlgorithm string         `json:"certificateAlgorithm,omitempty"`
	CertificateBits      int            `json:"certificateBits,omitempty"`
	CertificateExpiresAt *time.Time     `json:"certificateExpiresAt,omitempty"`
	HybridKEXSupported   *bool          `json:"hybridKexSupported,omitempty"`
	Severity             string         `json:"severity"`
	Reasons              []string       `json:"reasons"`
}

type report struct {
	GeneratedAt time.Time `json:"generatedAt"`
	Score       int       `json:"score"`
	Summary     summary   `json:"summary"`
	Findings    []finding `json:"findings"`
}

type summary struct {
	PQCReady          int `json:"pqcReady"`
	HybridReady       int `json:"hybridReady"`
	QuantumVulnerable int `json:"quantumVulnerable"`
	Unknown           int `json:"unknown"`
}

func main() {
	var endpoints endpointList
	var kubeconfig, namespace, output string
	var discover, insecure bool
	var timeout time.Duration

	fs := flag.NewFlagSet("pqc-audit", flag.ExitOnError)
	fs.Var(&endpoints, "endpoint", "TLS endpoint (host:port or https://host:port); repeatable")
	fs.StringVar(&kubeconfig, "kubeconfig", "", "path to kubeconfig (defaults to standard loading rules)")
	fs.StringVar(&namespace, "namespace", "", "namespace to inspect (all namespaces by default)")
	fs.BoolVar(&discover, "discover", false, "discover Ingresses and TLS Secrets from Kubernetes")
	fs.BoolVar(&insecure, "insecure-skip-verify", false, "do not verify endpoint certificates")
	fs.DurationVar(&timeout, "timeout", defaultTimeout, "per-handshake timeout")
	fs.StringVar(&output, "output", "json", "output format: json or text")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "Usage: pqc-audit [--endpoint host:443]... [--discover] [flags]")
		fs.PrintDefaults()
	}
	_ = fs.Parse(os.Args[1:])
	if len(endpoints) == 0 && !discover {
		fs.Usage()
		os.Exit(exitUsage)
	}
	if output != "json" && output != "text" {
		fmt.Fprintln(os.Stderr, "--output must be json or text")
		os.Exit(exitUsage)
	}

	ctx := context.Background()
	findings := make([]finding, 0)
	for _, endpoint := range endpoints {
		findings = append(findings, probe(ctx, endpoint, "explicit-endpoint", timeout, insecure))
	}
	if discover {
		client, err := kubeClient(kubeconfig)
		if err != nil {
			findings = append(findings, failedFinding("kubernetes", "cluster-discovery", err))
		} else {
			found, err := discoverCluster(ctx, client, namespace, timeout, insecure)
			findings = append(findings, found...)
			if err != nil {
				findings = append(findings, failedFinding("kubernetes", "cluster-discovery", err))
			}
		}
	}
	sort.Slice(findings, func(i, j int) bool { return findings[i].Target < findings[j].Target })
	r := buildReport(findings)
	if output == "text" {
		printText(r)
		return
	}
	if err := json.NewEncoder(os.Stdout).Encode(r); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func kubeClient(path string) (kubernetes.Interface, error) {
	rules := clientcmd.NewDefaultClientConfigLoadingRules()
	if path != "" {
		rules.ExplicitPath = path
	}
	config, err := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(rules, &clientcmd.ConfigOverrides{}).ClientConfig()
	if err != nil {
		return nil, err
	}
	return kubernetes.NewForConfig(config)
}

func discoverCluster(ctx context.Context, client kubernetes.Interface, namespace string, timeout time.Duration, insecure bool) ([]finding, error) {
	findings := []finding{}
	secrets, err := client.CoreV1().Secrets(namespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return findings, fmt.Errorf("list TLS Secrets: %w", err)
	}
	for _, secret := range secrets.Items {
		if secret.Type == corev1.SecretTypeTLS {
			findings = append(findings, inspectSecret(secret))
		}
	}
	ingresses, err := client.NetworkingV1().Ingresses(namespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return findings, fmt.Errorf("list Ingresses: %w", err)
	}
	for _, ing := range ingresses.Items {
		findings = append(findings, probeIngress(ctx, ing, timeout, insecure)...)
	}
	return findings, nil
}

func probeIngress(ctx context.Context, ing networkingv1.Ingress, timeout time.Duration, insecure bool) []finding {
	results := []finding{}
	for _, rule := range ing.Spec.Rules {
		if rule.Host == "" {
			continue
		}
		results = append(results, probe(ctx, net.JoinHostPort(rule.Host, "443"), "ingress/"+ing.Namespace+"/"+ing.Name, timeout, insecure))
	}
	return results
}

func inspectSecret(secret corev1.Secret) finding {
	f := finding{Target: "secret/" + secret.Namespace + "/" + secret.Name, Source: "tls-secret", Classification: unknown, Severity: "info"}
	cert, err := firstCertificate(secret.Data[corev1.TLSCertKey])
	if err != nil {
		f.Severity = "high"
		f.Reasons = []string{"TLS Secret certificate cannot be parsed: " + err.Error()}
		return f
	}
	f.CertificateAlgorithm, f.CertificateBits = certificateDetails(cert)
	expires := cert.NotAfter
	f.CertificateExpiresAt = &expires
	f.Classification, f.Severity, f.Reasons = evaluateCertificate(cert, f.CertificateBits)
	return f
}

func probe(ctx context.Context, target, source string, timeout time.Duration, insecure bool) finding {
	address, serverName, err := normalizeEndpoint(target)
	if err != nil {
		return failedFinding(target, source, err)
	}
	dialer := &net.Dialer{Timeout: timeout}
	conn, err := tls.DialWithDialer(dialer, "tcp", address, &tls.Config{ServerName: serverName, MinVersion: tls.VersionTLS12, InsecureSkipVerify: insecure}) // #nosec G402 -- explicitly requested diagnostic mode.
	if err != nil {
		return failedFinding(target, source, err)
	}
	defer conn.Close()
	state := conn.ConnectionState()
	f := finding{Target: target, Source: source, TLSVersion: tlsVersion(state.Version), CipherSuite: tls.CipherSuiteName(state.CipherSuite)}
	if len(state.PeerCertificates) == 0 {
		return failedFinding(target, source, fmt.Errorf("server sent no certificate"))
	}
	cert := state.PeerCertificates[0]
	f.CertificateAlgorithm, f.CertificateBits = certificateDetails(cert)
	expires := cert.NotAfter
	f.CertificateExpiresAt = &expires
	hybrid := probeHybrid(ctx, address, serverName, timeout, insecure)
	f.HybridKEXSupported = &hybrid
	f.Classification, f.Severity, f.Reasons = evaluateLive(cert, f.CertificateBits, state.Version, hybrid)
	return f
}

// probeHybrid verifies whether a server accepts Go's X25519MLKEM768 hybrid group.
// A success proves capability, but does not claim the default handshake selected it.
func probeHybrid(ctx context.Context, address, serverName string, timeout time.Duration, insecure bool) bool {
	_ = ctx
	dialer := &net.Dialer{Timeout: timeout}
	conn, err := tls.DialWithDialer(dialer, "tcp", address, &tls.Config{ServerName: serverName, MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}, InsecureSkipVerify: insecure}) // #nosec G402 -- explicitly requested diagnostic mode.
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func normalizeEndpoint(raw string) (string, string, error) {
	value := raw
	if strings.Contains(value, "://") {
		u, err := url.Parse(value)
		if err != nil {
			return "", "", err
		}
		value = u.Host
	}
	host, port, err := net.SplitHostPort(value)
	if err != nil {
		host = value
		port = "443"
	}
	if host == "" {
		return "", "", fmt.Errorf("endpoint has no host")
	}
	return net.JoinHostPort(host, port), host, nil
}

func firstCertificate(raw []byte) (*x509.Certificate, error) {
	for {
		block, rest := pem.Decode(raw)
		if block == nil {
			break
		}
		raw = rest
		if block.Type != "CERTIFICATE" {
			continue
		}
		return x509.ParseCertificate(block.Bytes)
	}
	certs, err := x509.ParseCertificates(raw)
	if err != nil || len(certs) == 0 {
		if err == nil {
			err = fmt.Errorf("no certificates")
		}
		return nil, err
	}
	return certs[0], nil
}

func certificateDetails(cert *x509.Certificate) (string, int) {
	algorithm := cert.SignatureAlgorithm.String()
	switch key := cert.PublicKey.(type) {
	case interface{ Size() int }:
		return algorithm, key.Size() * 8
	default:
		return algorithm, 0
	}
}

func evaluateLive(cert *x509.Certificate, bits int, version uint16, hybrid bool) (classification, string, []string) {
	class, severity, reasons := evaluateCertificate(cert, bits)
	if version < tls.VersionTLS13 {
		reasons = append(reasons, "TLS 1.3 is required for hybrid PQC key exchange")
		return quantumVulnerable, "high", reasons
	}
	if hybrid {
		if class == quantumVulnerable {
			return hybridReady, "medium", append(reasons, "Hybrid X25519MLKEM768 key exchange is supported; certificate signature remains classical")
		}
		return hybridReady, "low", append(reasons, "Hybrid X25519MLKEM768 key exchange is supported")
	}
	if class == pqcReady {
		return pqcReady, severity, reasons
	}
	return quantumVulnerable, "high", append(reasons, "Endpoint does not accept X25519MLKEM768 hybrid key exchange")
}

func evaluateCertificate(cert *x509.Certificate, bits int) (classification, string, []string) {
	reasons := []string{}
	if cert.NotAfter.Before(time.Now()) {
		reasons = append(reasons, "Certificate is expired")
		return quantumVulnerable, "critical", reasons
	}
	if cert.PublicKeyAlgorithm == x509.RSA && bits > 0 && bits < 2048 {
		reasons = append(reasons, "RSA key is below 2048 bits")
		return quantumVulnerable, "high", reasons
	}
	reasons = append(reasons, "Certificate signature algorithm is classical: "+cert.SignatureAlgorithm.String())
	return quantumVulnerable, "medium", reasons
}

func failedFinding(target, source string, err error) finding {
	return finding{Target: target, Source: source, Classification: unknown, Severity: "high", Reasons: []string{err.Error()}}
}
func tlsVersion(version uint16) string {
	if version == tls.VersionTLS13 {
		return "TLS 1.3"
	}
	if version == tls.VersionTLS12 {
		return "TLS 1.2"
	}
	return fmt.Sprintf("0x%x", version)
}

func buildReport(findings []finding) report {
	r := report{GeneratedAt: time.Now().UTC(), Findings: findings}
	for _, f := range findings {
		switch f.Classification {
		case pqcReady:
			r.Summary.PQCReady++
		case hybridReady:
			r.Summary.HybridReady++
		case quantumVulnerable:
			r.Summary.QuantumVulnerable++
		default:
			r.Summary.Unknown++
		}
	}
	total := len(findings)
	if total > 0 {
		r.Score = (r.Summary.PQCReady*100 + r.Summary.HybridReady*75) / total
	}
	return r
}
func printText(r report) {
	fmt.Printf("PQC readiness score: %d/100\n", r.Score)
	for _, f := range r.Findings {
		fmt.Printf("%s  %s  %s\n", f.Classification, f.Target, strings.Join(f.Reasons, "; "))
	}
}

type endpointList []string

func (e *endpointList) String() string         { return strings.Join(*e, ",") }
func (e *endpointList) Set(value string) error { *e = append(*e, value); return nil }
