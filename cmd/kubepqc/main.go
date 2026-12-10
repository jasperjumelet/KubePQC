// kubepqc inventories TLS posture in a Kubernetes cluster or at explicit endpoints.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/signal"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/jasperjumelet/kubepqc/internal/assessment"
	"github.com/jasperjumelet/kubepqc/internal/certinventory"
	"github.com/jasperjumelet/kubepqc/internal/standards"
	"github.com/jasperjumelet/kubepqc/internal/tlsprobe"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

const (
	exitUsage      = 2
	defaultTimeout = 8 * time.Second
)

var trustedRoots *x509.CertPool

// buildVersion is set from version.txt by the release build.
var buildVersion = "dev"

func main() {
	var endpoints endpointList
	var kubeconfig, namespace, output, caFile string
	var discover, insecure, serve, includePodEndpoints, showVersion bool
	var listen string
	var timeout, interval time.Duration
	var maxConcurrency, retryAttempts int

	fs := flag.NewFlagSet("kubepqc", flag.ExitOnError)
	fs.Var(&endpoints, "endpoint", "TLS endpoint (host:port or https://host:port); repeatable")
	fs.StringVar(&kubeconfig, "kubeconfig", "", "path to kubeconfig (defaults to standard loading rules)")
	fs.StringVar(&namespace, "namespace", "", "namespace to inspect (all namespaces by default)")
	fs.StringVar(&caFile, "ca-file", "", "PEM CA bundle trusted in addition to system roots")
	fs.BoolVar(&discover, "discover", false, "discover Ingresses and TLS Secrets from Kubernetes")
	fs.BoolVar(&includePodEndpoints, "include-pod-endpoints", false, "scan ready EndpointSlice addresses for open TCP ports")
	fs.BoolVar(&serve, "serve", false, "serve a live posture dashboard (implies --discover)")
	fs.BoolVar(&showVersion, "version", false, "print the KubePQC version and exit")
	fs.StringVar(&listen, "listen", ":8080", "dashboard listen address when --serve is set")
	fs.DurationVar(&interval, "scan-interval", 5*time.Minute, "dashboard rescan interval")
	fs.BoolVar(&insecure, "insecure-skip-verify", false, "suppress untrusted-CA/SAN warnings in reasons")
	fs.DurationVar(&timeout, "timeout", defaultTimeout, "per-handshake timeout")
	fs.IntVar(&maxConcurrency, "max-concurrency", defaultMaxConcurrency, "maximum concurrent network probes")
	fs.IntVar(&retryAttempts, "retry-attempts", 1, "retries for transient probe failures")
	fs.StringVar(&output, "output", "json", "output format: json or text")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "Usage: kubepqc [--endpoint host:443]... [--discover] [flags]")
		fs.PrintDefaults()
	}
	_ = fs.Parse(os.Args[1:])
	if showVersion {
		fmt.Fprintln(fs.Output(), buildVersion)
		return
	}
	if serve {
		discover = true
	}
	if len(endpoints) == 0 && !discover {
		fs.Usage()
		os.Exit(exitUsage)
	}
	if output != "json" && output != "text" {
		fmt.Fprintln(os.Stderr, "--output must be json or text")
		os.Exit(exitUsage)
	}

	if maxConcurrency < 1 || retryAttempts < 0 {
		fmt.Fprintln(os.Stderr, "--max-concurrency must be at least 1 and --retry-attempts cannot be negative")
		os.Exit(exitUsage)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	scanCfg := scanConfig{MaxConcurrency: maxConcurrency, RetryAttempts: retryAttempts}
	if serve {
		if err := serveDashboard(ctx, dashboardConfig{
			Kubeconfig:          kubeconfig,
			Namespace:           namespace,
			CAFile:              caFile,
			Listen:              listen,
			Interval:            interval,
			Timeout:             timeout,
			Scan:                scanCfg,
			Insecure:            insecure,
			IncludePodEndpoints: includePodEndpoints,
		}); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if err := loadTrustedRoots(caFile); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	findings := make([]finding, 0)
	explicitTasks := make([]scanTask, 0, len(endpoints))
	for _, endpoint := range endpoints {
		endpoint := endpoint
		explicitTasks = append(explicitTasks, probeTask(endpoint, "explicit-endpoint", timeout, insecure, true, false, scanCfg))
	}
	explicitFindings, scanStats := runScanTasks(ctx, scanCfg, explicitTasks)
	findings = append(findings, explicitFindings...)
	if discover {
		client, err := kubeClient(kubeconfig)
		if err != nil {
			findings = append(findings, failedFinding("kubernetes", "cluster-discovery", err))
		} else {
			dynamicClient, _ := kubeDynamicClient(kubeconfig)
			found, discoveredStats, err := discoverCluster(ctx, client, dynamicClient, namespace, timeout, insecure, includePodEndpoints, scanCfg)
			findings = append(findings, found...)
			scanStats = addScanStats(scanStats, discoveredStats)
			if err != nil {
				findings = append(findings, failedFinding("kubernetes", "cluster-discovery", err))
			}
		}
	}
	sort.Slice(findings, func(i, j int) bool { return findings[i].Target < findings[j].Target })
	r := buildReport(findings)
	r.Scan = scanStats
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
	config, err := kubeConfig(path)
	if err != nil {
		return nil, err
	}
	return kubernetes.NewForConfig(config)
}

func kubeDynamicClient(path string) (dynamic.Interface, error) {
	config, err := kubeConfig(path)
	if err != nil {
		return nil, err
	}
	return dynamic.NewForConfig(config)
}

func kubeConfig(path string) (*rest.Config, error) {
	if path == "" {
		if config, err := rest.InClusterConfig(); err == nil {
			return config, nil
		}
	}
	rules := clientcmd.NewDefaultClientConfigLoadingRules()
	if path != "" {
		rules.ExplicitPath = path
	}
	config, err := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(rules, &clientcmd.ConfigOverrides{}).ClientConfig()
	if err != nil {
		return nil, err
	}
	return config, nil
}

func loadTrustedRoots(path string) error {
	trustedRoots = nil
	if path == "" {
		return nil
	}
	pemData, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read CA bundle: %w", err)
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if ok := pool.AppendCertsFromPEM(pemData); !ok {
		return fmt.Errorf("CA bundle contains no certificates")
	}
	trustedRoots = pool
	return nil
}

func isIgnoredService(namespace, name string) bool {
	if name == "kube-dns" || strings.HasPrefix(name, "kube-dns-") || strings.HasPrefix(name, "coredns") {
		return true
	}
	return namespace == "kube-system" && (name == "kube-dns" || strings.Contains(name, "dns"))
}

func isIgnoredEndpointSlice(slice discoveryv1.EndpointSlice) bool {
	if slice.Namespace == "kube-system" && (strings.Contains(slice.Name, "kube-dns") || strings.Contains(slice.Name, "coredns")) {
		return true
	}
	if svcName, ok := slice.Labels[discoveryv1.LabelServiceName]; ok {
		return isIgnoredService(slice.Namespace, svcName)
	}
	return false
}

func isRawIP(host string) bool {
	cleaned := strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
	if zoneIdx := strings.IndexByte(cleaned, '%'); zoneIdx != -1 {
		cleaned = cleaned[:zoneIdx]
	}
	return net.ParseIP(cleaned) != nil
}

const tlsPortsAnnotation = "security.kubepqc.io/tls-ports"

// isLikelyTLSPort keeps readiness coverage focused on paths that Kubernetes
// metadata identifies as TLS. A Service can opt a non-standard port in with
// security.kubepqc.io/tls-ports: "8444,10443".
func isLikelyTLSPort(service corev1.Service, port corev1.ServicePort) bool {
	if listedTLSPort(service.Annotations[tlsPortsAnnotation], port.Port) {
		return true
	}
	name := strings.ToLower(port.Name)
	for _, marker := range []string{"https", "tls", "ssl", "grpcs", "amqps", "mqtts", "ldaps", "imaps", "pop3s"} {
		if strings.Contains(name, marker) {
			return true
		}
	}
	if port.AppProtocol != nil {
		protocol := strings.ToLower(*port.AppProtocol)
		if strings.Contains(protocol, "https") || strings.Contains(protocol, "tls") || strings.Contains(protocol, "grpcs") {
			return true
		}
	}
	switch port.Port {
	case 443, 8443, 9443, 10443:
		return true
	default:
		return false
	}
}

func listedTLSPort(value string, port int32) bool {
	for _, candidate := range strings.Split(value, ",") {
		parsed, err := strconv.ParseInt(strings.TrimSpace(candidate), 10, 32)
		if err == nil && int32(parsed) == port {
			return true
		}
	}
	return false
}

func discoverCluster(ctx context.Context, client kubernetes.Interface, dynamicClient dynamic.Interface, namespace string, timeout time.Duration, insecure, includePodEndpoints bool, scanCfg scanConfig) ([]finding, scanStats, error) {
	findings := []finding{}
	secrets, err := client.CoreV1().Secrets(namespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return findings, scanStats{}, fmt.Errorf("list TLS Secrets: %w", err)
	}
	for _, secret := range secrets.Items {
		if secret.Type == corev1.SecretTypeTLS {
			findings = append(findings, inspectSecret(secret))
		}
	}
	ingresses, err := client.NetworkingV1().Ingresses(namespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return findings, scanStats{}, fmt.Errorf("list Ingresses: %w", err)
	}
	tasks := []scanTask{}
	for _, ing := range ingresses.Items {
		tasks = append(tasks, probeIngressTasks(ing, timeout, insecure, scanCfg)...)
	}
	services, err := client.CoreV1().Services(namespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return findings, scanStats{}, fmt.Errorf("list Services: %w", err)
	}
	for _, service := range services.Items {
		tasks = append(tasks, probeServiceTasks(service, timeout, insecure, scanCfg)...)
	}
	if includePodEndpoints {
		slices, err := client.DiscoveryV1().EndpointSlices(namespace).List(ctx, metav1.ListOptions{})
		if err != nil {
			return findings, scanStats{}, fmt.Errorf("list EndpointSlices: %w", err)
		}
		for _, slice := range slices.Items {
			slice := slice
			tasks = append(tasks, scanTask{key: "endpointslice/" + slice.Namespace + "/" + slice.Name, run: func(ctx context.Context) []finding {
				return probeEndpointSlice(ctx, slice)
			}})
		}
	}
	probed, stats := runScanTasks(ctx, scanCfg, tasks)
	findings = append(findings, probed...)
	findings = append(findings, discoverLinkerdEvidence(ctx, client, namespace)...)
	findings = append(findings, discoverCertManagerEvidence(ctx, client, dynamicClient, namespace)...)
	reconcilePQCTransportPolicies(ctx, dynamicClient, findings)
	return findings, stats, nil
}

func addScanStats(a, b scanStats) scanStats {
	return scanStats{Scheduled: a.Scheduled + b.Scheduled, Completed: a.Completed + b.Completed, Deduped: a.Deduped + b.Deduped, Canceled: a.Canceled + b.Canceled}
}

// discoverLinkerdEvidence identifies workloads with a Linkerd data-plane
// proxy. It records observed enrollment only; a sidecar does not prove every
// route used mTLS.
func discoverLinkerdEvidence(ctx context.Context, client kubernetes.Interface, namespace string) []finding {
	pods, err := client.CoreV1().Pods(namespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil
	}
	findings := []finding{}
	for _, pod := range pods.Items {
		linkerd := false
		for _, container := range pod.Spec.Containers {
			if container.Name == "linkerd-proxy" {
				linkerd = true
				break
			}
		}
		if !linkerd {
			continue
		}
		findings = append(findings, finding{
			Target:         "pod/" + pod.Namespace + "/" + pod.Name,
			Source:         "service-mesh",
			Classification: meshObserved,
			Severity:       "info",
			Reasons:        []string{"Linkerd data-plane proxy observed; inspect mesh policy to confirm mTLS enforcement"},
		})
	}
	return findings
}

func discoverCertManagerEvidence(ctx context.Context, client kubernetes.Interface, dynamicClient dynamic.Interface, namespace string) []finding {
	if dynamicClient == nil || !hasAPIResource(client, "cert-manager.io/v1", "certificates") {
		return nil
	}
	items, err := dynamicClient.Resource(schema.GroupVersionResource{Group: "cert-manager.io", Version: "v1", Resource: "certificates"}).Namespace(namespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil
	}
	findings := []finding{}
	for _, item := range items.Items {
		secretName, _, _ := unstructured.NestedString(item.Object, "spec", "secretName")
		reason := "cert-manager Certificate discovered"
		if ready := certificateReadyCondition(item.Object); ready != "" {
			reason += "; Ready=" + ready
		}
		if secretName != "" {
			reason += "; target Secret=" + secretName
		}
		findings = append(findings, finding{Target: "certificate/" + item.GetNamespace() + "/" + item.GetName(), Source: "cert-manager", Classification: managedCertificate, Severity: "info", Reasons: []string{reason}})
	}
	return findings
}

func hasAPIResource(client kubernetes.Interface, groupVersion, resource string) bool {
	resources, err := client.Discovery().ServerResourcesForGroupVersion(groupVersion)
	if err != nil {
		return false
	}
	for _, candidate := range resources.APIResources {
		if candidate.Name == resource {
			return true
		}
	}
	return false
}

func certificateReadyCondition(object map[string]interface{}) string {
	conditions, _, _ := unstructured.NestedSlice(object, "status", "conditions")
	for _, raw := range conditions {
		condition, ok := raw.(map[string]interface{})
		if !ok {
			continue
		}
		kind, _, _ := unstructured.NestedString(condition, "type")
		status, _, _ := unstructured.NestedString(condition, "status")
		if kind == "Ready" {
			return status
		}
	}
	return ""
}

func probeIngressTasks(ing networkingv1.Ingress, timeout time.Duration, insecure bool, cfg scanConfig) []scanTask {
	results := []scanTask{}
	for _, rule := range ing.Spec.Rules {
		if rule.Host == "" || isRawIP(rule.Host) {
			continue
		}
		results = append(results, probeTask(net.JoinHostPort(rule.Host, "443"), "ingress/"+ing.Namespace+"/"+ing.Name, timeout, insecure, true, false, cfg))
	}
	return results
}

func probeServiceTasks(service corev1.Service, timeout time.Duration, insecure bool, cfg scanConfig) []scanTask {
	if isIgnoredService(service.Namespace, service.Name) {
		return nil
	}
	if service.Spec.ClusterIP == corev1.ClusterIPNone || service.Spec.Type == corev1.ServiceTypeExternalName {
		return nil
	}
	results := []scanTask{}
	for _, port := range service.Spec.Ports {
		if port.Protocol != corev1.ProtocolTCP || port.Port <= 0 {
			continue
		}
		if !isLikelyTLSPort(service, port) {
			continue
		}
		target := net.JoinHostPort(service.Name+"."+service.Namespace+".svc.cluster.local", fmt.Sprint(port.Port))
		// An unreachable service is still an in-scope TLS path. Preserve it as
		// unassessed evidence so readiness coverage cannot silently look complete.
		results = append(results, probeTask(target, "service/"+service.Namespace+"/"+service.Name, timeout, insecure, true, false, cfg))
	}
	return results
}

func probeTask(target, source string, timeout time.Duration, insecure, reportFailure, allowRawIP bool, cfg scanConfig) scanTask {
	return scanTask{
		key: target + "\x00" + source + "\x00" + fmt.Sprint(reportFailure, allowRawIP),
		run: func(ctx context.Context) []finding {
			if result, ok := probeWithRetry(ctx, target, source, timeout, insecure, reportFailure, allowRawIP, cfg.RetryAttempts); ok {
				return []finding{result}
			}
			return nil
		},
	}
}

func probeEndpointSlice(ctx context.Context, slice discoveryv1.EndpointSlice) []finding {
	if isIgnoredEndpointSlice(slice) {
		return nil
	}
	results := []finding{}
	for _, endpoint := range slice.Endpoints {
		if endpoint.Conditions.Ready != nil && !*endpoint.Conditions.Ready {
			continue
		}
		ownerName := slice.Name
		if endpoint.TargetRef != nil && endpoint.TargetRef.Kind == "Pod" && endpoint.TargetRef.Name != "" {
			ownerName = endpoint.TargetRef.Name
		}
		source := "pod/" + slice.Namespace + "/" + ownerName

		for _, address := range endpoint.Addresses {
			if !isRawIP(address) {
				continue
			}
			openPorts := scanOpenTCPPorts(ctx, address, slice.Ports, 2*time.Second)
			if len(openPorts) == 0 {
				continue
			}
			has443 := false
			for _, p := range openPorts {
				if p == 443 {
					has443 = true
					break
				}
			}
			results = append(results, finding{
				Target:         source + " (" + address + ")",
				Source:         source,
				Classification: unknown,
				OpenPorts:      openPorts,
				HasPort443:     has443,
				Severity:       "info",
				Reasons:        []string{fmt.Sprintf("Open TCP ports: %v", openPorts)},
			})
		}
	}
	return results
}

func scanOpenTCPPorts(ctx context.Context, host string, ports []discoveryv1.EndpointPort, timeout time.Duration) []int {
	openSet := make(map[int]struct{})
	perPortTimeout := timeout / 2
	if perPortTimeout <= 0 || perPortTimeout > 2*time.Second {
		perPortTimeout = 2 * time.Second
	}
	for _, p := range ports {
		if (p.Protocol != nil && *p.Protocol != corev1.ProtocolTCP) || p.Port == nil || *p.Port <= 0 {
			continue
		}
		portNum := int(*p.Port)
		dialCtx, cancel := context.WithTimeout(ctx, perPortTimeout)
		var d net.Dialer
		conn, err := d.DialContext(dialCtx, "tcp", net.JoinHostPort(host, fmt.Sprint(portNum)))
		cancel()
		if err == nil {
			_ = conn.Close()
			openSet[portNum] = struct{}{}
		}
	}
	openPorts := make([]int, 0, len(openSet))
	for p := range openSet {
		openPorts = append(openPorts, p)
	}
	sort.Ints(openPorts)
	return openPorts
}

func inspectSecret(secret corev1.Secret) finding {
	f := finding{Target: "secret/" + secret.Namespace + "/" + secret.Name, Source: "tls-secret", Classification: unknown, Severity: "info"}
	rawCertificates, err := certificateDERs(secret.Data[corev1.TLSCertKey])
	if err != nil {
		f.Severity = "high"
		f.Reasons = []string{"TLS Secret certificate cannot be parsed: " + err.Error()}
		return f
	}
	metadata, metadataErr := certinventory.InspectChainDER(rawCertificates)
	f.setCertificateInventory(metadata)
	chainAssessment := assessment.AssessCertificateChain(assessment.CertificateChainInput{
		Certificates: metadata.Chain,
		// A TLS Secret can contain an issuer chain but does not establish which
		// root is configured as a trust anchor for its consumers.
		TrustValidation: assessment.TrustNotAssessed,
	})
	f.CertificateChainAssessment = &chainAssessment
	raw := rawCertificates[0]
	cert, err := x509.ParseCertificate(raw)
	if err != nil {
		f.Severity = "high"
		f.Reasons = []string{"TLS Secret certificate is not supported by this Go X.509 parser: " + err.Error()}
		if metadataErr != nil {
			f.Reasons = append(f.Reasons, "Certificate algorithm metadata could not be fully decoded: "+metadataErr.Error())
		}
		return f
	}
	f.Classification, f.Severity, f.Reasons = evaluateCertificate(cert, f.CertificateBits)
	return f
}

func verifyPeerChain(certs []*x509.Certificate, serverName string) ([]*x509.Certificate, error) {
	if len(certs) == 0 {
		return nil, fmt.Errorf("no peer certificates presented")
	}
	intermediates := x509.NewCertPool()
	for _, cert := range certs[1:] {
		intermediates.AddCert(cert)
	}
	roots := trustedRoots
	if roots == nil {
		sysPool, err := x509.SystemCertPool()
		if err == nil && sysPool != nil {
			roots = sysPool
		}
	}
	chains, err := certs[0].Verify(x509.VerifyOptions{
		DNSName:       serverName,
		Roots:         roots,
		Intermediates: intermediates,
	})
	if err != nil || len(chains) == 0 {
		return nil, err
	}
	return chains[0], nil
}

func probe(ctx context.Context, target, source string, timeout time.Duration, insecure bool, reportFailure bool, allowRawIP bool) (finding, bool) {
	return probeWithRetry(ctx, target, source, timeout, insecure, reportFailure, allowRawIP, 0)
}

func probeWithRetry(ctx context.Context, target, source string, timeout time.Duration, insecure bool, reportFailure bool, allowRawIP bool, retries int) (finding, bool) {
	for attempt := 0; ; attempt++ {
		f, ok, transient := probeOnce(ctx, target, source, timeout, insecure, reportFailure, allowRawIP)
		if ctx.Err() != nil {
			return finding{}, false
		}
		if !transient || attempt >= retries || ctx.Err() != nil {
			return f, ok
		}
		backoff := time.Duration(attempt+1) * 100 * time.Millisecond
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return failedFinding(target, source, ctx.Err()), reportFailure
		case <-timer.C:
		}
	}
}

func probeOnce(ctx context.Context, target, source string, timeout time.Duration, insecure bool, reportFailure bool, allowRawIP bool) (finding, bool, bool) {
	address, serverName, err := normalizeEndpoint(target, allowRawIP)
	if err != nil {
		if strings.Contains(err.Error(), "raw IP") {
			return finding{}, false, false
		}
		if !reportFailure {
			return finding{}, false, false
		}
		return failedProbeFinding(target, source, err), true, false
	}
	// Dial with InsecureSkipVerify: true so we can still inspect the certificate chain,
	// TLS version, and X25519MLKEM768 hybrid support even when an internal CA is untrusted.
	dialer := &net.Dialer{Timeout: timeout}
	conn, err := (&tls.Dialer{NetDialer: dialer, Config: &tls.Config{
		ServerName:         serverName,
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true, // #nosec G402 -- inspect TLS/PQC posture on untrusted/internal CAs.
	}}).DialContext(ctx, "tcp", address)
	if err != nil {
		if !reportFailure {
			return finding{}, false, isTransientProbeError(err)
		}
		return failedProbeFinding(target, source, err), true, isTransientProbeError(err)
	}
	defer conn.Close()
	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		return failedProbeFinding(target, source, fmt.Errorf("TLS dial returned a non-TLS connection")), reportFailure, false
	}

	state := tlsConn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		if !reportFailure {
			return finding{}, false, false
		}
		return failedProbeFinding(target, source, fmt.Errorf("server sent no certificate")), true, false
	}

	cert := state.PeerCertificates[0]
	rawCertificates := make([][]byte, len(state.PeerCertificates))
	for i, peer := range state.PeerCertificates {
		rawCertificates[i] = peer.Raw
	}
	inventory, _ := certinventory.InspectChainDER(rawCertificates)
	bits := inventory.PublicKeyBits
	hybrid := probeHybrid(ctx, address, serverName, timeout)
	classicalFallback := probeClassicalFallback(ctx, address, serverName, timeout)
	tls12Fallback := probeTLS12Fallback(ctx, address, serverName, timeout)
	hybridRequired := hybrid && !classicalFallback && !tls12Fallback
	verifiedChain, chainErr := verifyPeerChain(state.PeerCertificates, serverName)
	trusted := chainErr == nil
	class, sev, reasons := evaluateLive(cert, bits, state.Version, hybrid, classicalFallback, tls12Fallback, chainErr, insecure)

	f := finding{
		Target:               target,
		Source:               source,
		Classification:       class,
		TLSVersion:           tlsVersion(state.Version),
		CipherSuite:          tls.CipherSuiteName(state.CipherSuite),
		CertTrusted:          &trusted,
		HybridKEXSupported:   &hybrid,
		ClassicalKEXFallback: &classicalFallback,
		TLS12Fallback:        &tls12Fallback,
		HybridKEXRequired:    &hybridRequired,
		Severity:             sev,
		Reasons:              reasons,
	}
	f.setCertificateInventory(inventory)
	chainAssessment := assessLiveCertificateChain(inventory.Chain, verifiedChain, chainErr)
	f.CertificateChainAssessment = &chainAssessment
	return f, true, false
}

func assessLiveCertificateChain(entries []certinventory.ChainEntry, verifiedChain []*x509.Certificate, validationErr error) assessment.CertificateChainAssessment {
	input := assessment.CertificateChainInput{
		Certificates:    entries,
		TrustValidation: assessment.TrustFailed,
		TrustAnchor:     assessment.TrustAnchor{Configured: true},
	}
	if trustedRoots != nil {
		input.TrustAnchor.Source = "configured-roots"
	} else {
		input.TrustAnchor.Source = "system-roots"
	}
	if validationErr != nil {
		return assessment.AssessCertificateChain(input)
	}
	input.TrustValidation = assessment.TrustValidated
	input.Complete = len(verifiedChain) > 0
	input.TrustAnchor.CertificateObserved = len(verifiedChain) > 0
	if len(verifiedChain) > 0 {
		input.TrustAnchor.PublicKey = certinventory.Inspect(verifiedChain[len(verifiedChain)-1]).PublicKey
		// verifiedChain includes its trust anchor; its self-signature is not a
		// relevant issuer signature, so remove that corresponding inventory item
		// when the server supplied it.
		if len(entries) == len(verifiedChain) {
			input.Certificates = entries[:len(entries)-1]
		}
	}
	return assessment.AssessCertificateChain(input)
}

func isTransientProbeError(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && (netErr.Timeout() || netErr.Temporary())
}

func failedProbeFinding(target, source string, err error) finding {
	f := failedFinding(target, source, err)
	f.ErrorCategory = probeErrorCategory(err)
	return f
}

func probeErrorCategory(err error) string {
	if errors.Is(err, context.Canceled) {
		return "canceled"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return "dns"
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "timeout"
	}
	if strings.Contains(strings.ToLower(err.Error()), "connection refused") {
		return "connection-refused"
	}
	if strings.Contains(strings.ToLower(err.Error()), "tls") || strings.Contains(strings.ToLower(err.Error()), "handshake") {
		return "tls-handshake"
	}
	return "network"
}

// probeHybrid verifies whether a server accepts Go's X25519MLKEM768 hybrid group,
// including when signed by an internal CA not present in the trust store.
func probeHybrid(ctx context.Context, address, serverName string, timeout time.Duration) bool {
	return tlsprobe.SupportsHybrid(ctx, address, serverName, timeout)
}

// probeClassicalFallback offers only X25519 and P-256. A failed probe after a
// successful forced-hybrid probe is evidence that the endpoint requires hybrid KEX.
func probeClassicalFallback(ctx context.Context, address, serverName string, timeout time.Duration) bool {
	return tlsprobe.AllowsClassicalFallback(ctx, address, serverName, timeout)
}

func probeTLS12Fallback(ctx context.Context, address, serverName string, timeout time.Duration) bool {
	return tlsprobe.AllowsTLS12(ctx, address, serverName, timeout)
}

func normalizeEndpoint(raw string, allowRawIP bool) (string, string, error) {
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
	if !allowRawIP && isRawIP(host) {
		return "", "", fmt.Errorf("raw IP endpoints are ignored")
	}
	return net.JoinHostPort(host, port), host, nil
}

func firstCertificate(raw []byte) (*x509.Certificate, error) {
	der, err := firstCertificateDER(raw)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

func firstCertificateDER(raw []byte) ([]byte, error) {
	certificates, err := certificateDERs(raw)
	if err != nil {
		return nil, err
	}
	return certificates[0], nil
}

func certificateDERs(raw []byte) ([][]byte, error) {
	var certificates [][]byte
	for {
		block, rest := pem.Decode(raw)
		if block == nil {
			break
		}
		raw = rest
		if block.Type != "CERTIFICATE" {
			continue
		}
		certificates = append(certificates, block.Bytes)
	}
	if len(certificates) > 0 {
		return certificates, nil
	}
	if len(raw) == 0 {
		return nil, fmt.Errorf("no certificates")
	}
	var certificate asn1.RawValue
	if _, err := asn1.Unmarshal(raw, &certificate); err != nil {
		return nil, err
	}
	if certificate.Class != asn1.ClassUniversal || certificate.Tag != asn1.TagSequence || !certificate.IsCompound {
		return nil, fmt.Errorf("first certificate is not an ASN.1 sequence")
	}
	return [][]byte{certificate.FullBytes}, nil
}

func evaluateLive(cert *x509.Certificate, bits int, version uint16, hybrid, classicalFallback, tls12Fallback bool, chainErr error, insecure bool) (classification, string, []string) {
	class, severity, reasons := evaluateCertificate(cert, bits)
	if chainErr != nil && !insecure {
		reasons = append(reasons, "Certificate trust/SAN check failed (inspected anyway): "+chainErr.Error())
	}
	posture := assessment.ClassifyKEX(assessment.KEXInput{
		TLS13Available:    version >= tls.VersionTLS13,
		HybridSupported:   hybrid,
		ClassicalFallback: classicalFallback,
		TLS12Fallback:     tls12Fallback,
	})
	if posture == assessment.KEXNotObserved && version < tls.VersionTLS13 {
		reasons = append(reasons, "TLS 1.3 is required for hybrid PQC key exchange")
		return quantumVulnerable, "high", reasons
	}
	switch posture {
	case assessment.KEXHybridRequired:
		strictness := tlsprobe.DescribeStrictness(hybrid, classicalFallback)
		return hybridRequired, "medium", append(reasons, "Post-quantum KEX enforcement: enabled; "+strictness+"; certificate signature remains classical")
	case assessment.KEXHybridAvailable:
		strictness := tlsprobe.DescribeStrictness(hybrid, classicalFallback)
		if tls12Fallback {
			return hybridReady, "medium", append(reasons, "Hybrid is supported but TLS 1.2 fallback remains enabled; strict post-quantum KEX enforcement is not active")
		}
		return hybridReady, "medium", append(reasons, strictness+"; certificate signature remains classical")
	default:
		_ = class
		_ = severity
		return quantumVulnerable, "high", append(reasons, "Endpoint does not accept X25519MLKEM768 hybrid key exchange")
	}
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
	findings = mergeInventoryFindings(findings)
	generatedAt := time.Now().UTC()
	for i := range findings {
		if findings[i].HybridKEXSupported != nil && *findings[i].HybridKEXSupported {
			findings[i].HybridKEXNISTStandards = standards.ForAlgorithm("ml-kem")
		}
		findings[i].Evidence = normalizedEvidence(findings[i], generatedAt)
	}
	sort.Slice(findings, func(i, j int) bool { return findings[i].Target < findings[j].Target })
	r := newReport()
	r.GeneratedAt = generatedAt
	r.NISTCatalogVersion = standards.CatalogVersion
	r.Findings = findings
	seenPods := make(map[string]struct{})
	for _, f := range findings {
		switch f.Classification {
		case pqcReady:
			r.Summary.PQCReady++
		case hybridReady:
			r.Summary.HybridReady++
		case hybridRequired:
			r.Summary.HybridRequired++
		case quantumVulnerable:
			r.Summary.QuantumVulnerable++
		case managedCertificate:
			r.Summary.ManagedCertificates++
		case meshObserved:
			r.Summary.MeshObserved++
		default:
			r.Summary.Unknown++
		}
		if len(f.OpenPorts) > 0 {
			if _, exists := seenPods[f.Source]; !exists {
				seenPods[f.Source] = struct{}{}
				entry := podPortSummary{
					Target:     f.Target,
					Source:     f.Source,
					OpenPorts:  f.OpenPorts,
					HasPort443: f.HasPort443,
				}
				r.PortOverview = append(r.PortOverview, entry)
				if f.HasPort443 {
					r.Pod443Targets = append(r.Pod443Targets, entry)
				}
			}
		}
	}
	for _, f := range findings {
		if !isEligibleTLSPath(f) {
			continue
		}
		r.Readiness.EligiblePaths++
		if !hasConclusiveKEXEvidence(f) {
			r.Readiness.UnassessedPaths++
			continue
		}

		r.Readiness.AssessedPaths++
		switch f.Classification {
		case hybridRequired:
			r.Readiness.HybridRequiredPaths++
		case hybridReady:
			r.Readiness.HybridAvailablePaths++
		default:
			r.Readiness.HybridNotObservedPaths++
		}
	}
	if r.Readiness.EligiblePaths > 0 {
		r.Readiness.CoveragePercent = r.Readiness.AssessedPaths * 100 / r.Readiness.EligiblePaths
	}
	if r.Readiness.AssessedPaths > 0 {
		value := (r.Readiness.HybridRequiredPaths*100 + r.Readiness.HybridAvailablePaths*75) / r.Readiness.AssessedPaths
		r.Score = &value
	}
	return r
}

// mergeInventoryFindings presents one open-port inventory row per Pod even
// when Kubernetes publishes that Pod through more than one EndpointSlice.
func mergeInventoryFindings(findings []finding) []finding {
	merged := make(map[string]finding)
	result := make([]finding, 0, len(findings))
	for _, f := range findings {
		if !strings.HasPrefix(f.Source, "pod/") || len(f.OpenPorts) == 0 {
			result = append(result, f)
			continue
		}
		existing, found := merged[f.Source]
		if !found {
			existing = f
			existing.Target = f.Source
			existing.OpenPorts = nil
		}
		portSet := make(map[int]struct{}, len(existing.OpenPorts)+len(f.OpenPorts))
		for _, port := range existing.OpenPorts {
			portSet[port] = struct{}{}
		}
		for _, port := range f.OpenPorts {
			portSet[port] = struct{}{}
		}
		existing.OpenPorts = existing.OpenPorts[:0]
		for port := range portSet {
			existing.OpenPorts = append(existing.OpenPorts, port)
		}
		sort.Ints(existing.OpenPorts)
		existing.HasPort443 = slices.Contains(existing.OpenPorts, 443)
		existing.Reasons = []string{fmt.Sprintf("Open TCP ports: %v", existing.OpenPorts)}
		merged[f.Source] = existing
	}
	for _, f := range merged {
		result = append(result, f)
	}
	return result
}

// isEligibleTLSPath deliberately excludes inventory and configuration
// evidence. A score is meaningful only for a live TLS endpoint KubePQC was
// asked to probe.
func isEligibleTLSPath(f finding) bool {
	return f.Source == "explicit-endpoint" || strings.HasPrefix(f.Source, "ingress/") || strings.HasPrefix(f.Source, "service/")
}

func hasConclusiveKEXEvidence(f finding) bool {
	return f.HybridKEXSupported != nil && f.ClassicalKEXFallback != nil && f.TLS12Fallback != nil
}

func printText(r report) {
	if r.Score == nil {
		fmt.Println("Hybrid KEX readiness: not rated (no assessed live TLS paths)")
	} else {
		fmt.Printf("Hybrid KEX readiness: %d/100 (%d/%d paths assessed; coverage %d%%)\n", *r.Score, r.Readiness.AssessedPaths, r.Readiness.EligiblePaths, r.Readiness.CoveragePercent)
	}
	if len(r.PortOverview) > 0 {
		fmt.Println("Targets with open TCP ports:")
		for _, p := range r.PortOverview {
			fmt.Printf("  %s open ports: %v\n", p.Source, p.OpenPorts)
		}
	}
	for _, f := range r.Findings {
		portInfo := ""
		if len(f.OpenPorts) > 0 {
			portInfo = fmt.Sprintf(" [open ports: %v]", f.OpenPorts)
		}
		fmt.Printf("%s  %s%s  %s\n", f.Classification, f.Target, portInfo, strings.Join(f.Reasons, "; "))
	}
}
