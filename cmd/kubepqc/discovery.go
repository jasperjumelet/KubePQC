package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jasperjumelet/kubepqc/internal/inventory"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

type dashboardConfig struct {
	inventoryOptions
	Kubeconfig, KubeContext, Namespace, Listen string
	SecretNamespaces                           []string
	Interval, Timeout                          time.Duration
	Scan                                       scanConfig
	Insecure, IncludePodEndpoints, Discover    bool
	Endpoints                                  endpointList
}

// Both the CLI and the server use the same scan pipeline. Nothing reads a
// kubeconfig in endpoint-only mode.
func runScan(ctx context.Context, cfg dashboardConfig) report {
	var tasks []scanTask
	for _, target := range cfg.Endpoints {
		tasks = append(tasks, probeTask(target, "explicit-endpoint", cfg.Timeout, cfg.Insecure, true, false, cfg.Scan))
	}
	found, stats := runScanTasks(ctx, cfg.Scan, tasks)
	if cfg.Discover {
		client, dyn, err := clients(cfg.Kubeconfig, cfg.KubeContext)
		if err != nil {
			stats.Issues = append(stats.Issues, scanIssue{"kubernetes", "Cannot initialize Kubernetes client", cfg.Namespace})
		} else {
			more, s := discoverCluster(ctx, client, dyn, cfg)
			found = append(found, more...)
			stats.Scheduled += s.Scheduled
			stats.Completed += s.Completed
			stats.Canceled += s.Canceled
			stats.Deduped += s.Deduped
			stats.Issues = s.Issues
			stats.Listed = s.Listed
			stats.Unavailable = s.Unavailable
		}
	}
	found = cfg.importReports(ctx, found, &stats)
	r := buildReport(found)
	r.Scan = stats
	if cfg.Discover {
		r.Scope = scanScope{
			Namespace: cfg.Namespace, Kubernetes: true, ClusterDomain: cfg.Scan.ClusterDomain,
			IncludeSecrets: cfg.Scan.IncludeSecrets, IncludePodEndpoints: cfg.IncludePodEndpoints,
			SecretNamespaces: cfg.SecretNamespaces,
		}
	}
	r.Scope.ExtendedInventory = cfg.Extended
	r.Scope.IncludeConfigMaps = cfg.ConfigMaps
	r.Scope.IncludeOpaque = cfg.Opaque
	r.Scope.Imports = cfg.Artifacts != ""
	r.Scope.NodeSnapshots = cfg.Nodes != ""
	return r
}

func clients(path, kubeContext string) (kubernetes.Interface, dynamic.Interface, error) {
	cfg, err := kubeConfig(path, kubeContext)
	if err != nil {
		return nil, nil, err
	}
	cfg.Timeout = 30 * time.Second
	client, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return nil, nil, err
	}
	dyn, err := dynamic.NewForConfig(cfg)
	return client, dyn, err
}

func kubeConfig(path, kubeContext string) (*rest.Config, error) {
	if path == "" && kubeContext == "" {
		if config, err := rest.InClusterConfig(); err == nil {
			return config, nil
		}
	}
	rules := clientcmd.NewDefaultClientConfigLoadingRules()
	if path != "" {
		rules.ExplicitPath = path
	}
	config, err := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(rules, &clientcmd.ConfigOverrides{CurrentContext: kubeContext}).ClientConfig()
	if err != nil {
		return nil, err
	}
	return config, nil
}

func isIgnoredService(namespace, name string) bool {
	return namespace == "kube-system" && (name == "kube-dns" || strings.HasPrefix(name, "kube-dns-") || name == "coredns" || strings.HasPrefix(name, "coredns-"))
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

// Visit one bounded API page at a time. In particular, do not keep the
// Secret list alive while network tasks run. Never attach raw API errors.
func pages[T any](ctx context.Context, opts metav1.ListOptions, list func(context.Context, metav1.ListOptions) (T, error), visit func(T) string) error {
	opts.Limit = 100
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		page, err := list(ctx, opts)
		if err != nil {
			return err
		}
		next := visit(page)
		if next == "" {
			return nil
		}
		if next == opts.Continue {
			return errors.New("pagination stalled")
		}
		opts.Continue = next
	}
}

func inventoryEntry(source, target, reason string) finding {
	return finding{Target: target, Source: source, Classification: unknown, Severity: "info", Reasons: []string{reason}}
}

// A denied API must neither discard already scheduled probes nor turn a
// partial scope into a successful policy verdict.
func discoverCluster(ctx context.Context, client kubernetes.Interface, dyn dynamic.Interface, cfg dashboardConfig) ([]finding, scanStats) {
	ns := cfg.Namespace
	var findings []finding
	var tasks []scanTask
	var issues []scanIssue
	var unavailable []string
	listed := map[string]int{}
	recordIn := func(namespace, resource string, err error) {
		if err == nil {
			return
		}
		reason := "API request failed"
		if apierrors.IsForbidden(err) {
			reason = "Access denied. Check the scanner role"
		}
		if errors.Is(err, context.Canceled) {
			reason = "Scan interrupted"
		}
		issues = append(issues, scanIssue{resource, reason, namespace})
	}
	record := func(resource string, err error) { recordIn(ns, resource, err) }
	if cfg.Scan.IncludeSecrets {
		names := cfg.SecretNamespaces
		if names == nil {
			names = []string{ns}
		}
		opts := metav1.ListOptions{FieldSelector: "type=" + string(corev1.SecretTypeTLS)}
		for _, name := range names {
			recordIn(name, "secrets", pages(ctx, opts, client.CoreV1().Secrets(name).List, func(p *corev1.SecretList) string {
				for _, s := range p.Items {
					if s.Type == corev1.SecretTypeTLS {
						listed["tlsSecrets"]++
						findings = append(findings, inspectSecret(s))
					}
				}
				return p.GetContinue()
			}))
		}
	}
	opts := metav1.ListOptions{}
	ingErr := pages(ctx, opts, client.NetworkingV1().Ingresses(ns).List, func(p *networkingv1.IngressList) string {
		listed["ingresses"] += len(p.Items)
		for _, ing := range p.Items {
			probes := probeIngressTasks(ing, cfg.Timeout, cfg.Insecure, cfg.Scan)
			if len(probes) == 0 {
				findings = append(findings, inventoryEntry("ingress-inventory", "ingress/"+ing.Namespace+"/"+ing.Name, "No concrete hostname available for TLS inspection"))
			}
			tasks = append(tasks, probes...)
		}
		return p.GetContinue()
	})
	record("ingresses", ingErr)
	svcErr := pages(ctx, opts, client.CoreV1().Services(ns).List, func(p *corev1.ServiceList) string {
		listed["services"] += len(p.Items)
		for _, svc := range p.Items {
			if cfg.Extended {
				findings = appendRecords(findings, inventory.ServiceRecords(&svc))
			}
			probes := probeServiceTasks(svc, cfg.Timeout, cfg.Insecure, cfg.Scan)
			if len(probes) == 0 {
				findings = append(findings, inventoryEntry("service-inventory", "service/"+svc.Namespace+"/"+svc.Name, serviceSkipReason(svc)))
			}
			tasks = append(tasks, probes...)
		}
		return p.GetContinue()
	})
	record("services", svcErr)
	if cfg.IncludePodEndpoints {
		record("endpointslices", pages(ctx, opts, client.DiscoveryV1().EndpointSlices(ns).List, func(p *discoveryv1.EndpointSliceList) string {
			listed["endpointSlices"] += len(p.Items)
			for _, slice := range p.Items {
				tasks = append(tasks, scanTask{key: "endpointslice/" + slice.Namespace + "/" + slice.Name, run: func(ctx context.Context) []finding { return probeEndpointSlice(ctx, slice) }})
			}
			return p.GetContinue()
		}))
	}
	record("pods", pages(ctx, opts, client.CoreV1().Pods(ns).List, func(p *corev1.PodList) string {
		listed["pods"] += len(p.Items)
		for _, pod := range p.Items {
			if cfg.Extended {
				findings = appendRecords(findings, inventory.PodRecords(&pod))
				findings = appendRecords(findings, inventory.ControlPlaneRecords(&pod))
			}
			for _, c := range pod.Spec.Containers {
				if c.Name == "linkerd-proxy" {
					findings = append(findings, finding{Target: "pod/" + pod.Namespace + "/" + pod.Name, Source: "service-mesh", Classification: meshObserved, Severity: "info", Reasons: []string{"Linkerd proxy observed. Route mTLS was not tested"}})
					break
				}
			}
		}
		return p.GetContinue()
	}))
	findings = cfg.collectInventory(ctx, client, dyn, findings, listed, &unavailable, recordIn)
	if dyn != nil {
		gateways := dyn.Resource(schema.GroupVersionResource{Group: "gateway.networking.k8s.io", Version: "v1", Resource: "gateways"}).Namespace(ns)
		gatewayErr := pages(ctx, opts, gateways.List, func(p *unstructured.UnstructuredList) string {
			listed["gateways"] += len(p.Items)
			for _, item := range p.Items {
				findings = append(findings, gatewayInventory(item)...)
			}
			return p.GetContinue()
		})
		if apierrors.IsNotFound(gatewayErr) {
			unavailable = append(unavailable, "gateways.gateway.networking.k8s.io/v1")
		} else {
			record("gateways.gateway.networking.k8s.io", gatewayErr)
		}
		certs := dyn.Resource(schema.GroupVersionResource{Group: "cert-manager.io", Version: "v1", Resource: "certificates"}).Namespace(ns)
		err := pages(ctx, opts, certs.List, func(p *unstructured.UnstructuredList) string {
			listed["certificates"] += len(p.Items)
			for _, item := range p.Items {
				ready := certificateReadyCondition(item.Object)
				if cfg.Extended {
					f := inventoryFinding(inventory.CertificateRecord(&item))
					f.Classification = managedCertificate
					f.ManagedReady = ready
					f.Source = "cert-manager"
					findings = append(findings, f)
					continue
				}
				secret, _, _ := unstructured.NestedString(item.Object, "spec", "secretName")
				reason := "cert-manager Certificate discovered"
				if ready != "" {
					reason += "; Ready=" + ready
				}
				if secret != "" {
					reason += "; target Secret=" + secret
				}
				findings = append(findings, finding{Target: "certificate/" + item.GetNamespace() + "/" + item.GetName(), Source: "cert-manager", Classification: managedCertificate, ManagedReady: ready, Severity: "info", Reasons: []string{reason}})
			}
			return p.GetContinue()
		})
		if apierrors.IsNotFound(err) {
			unavailable = append(unavailable, "certificates.cert-manager.io/v1")
		} else {
			record("certificates.cert-manager.io", err)
		}
	}
	probed, stats := runScanTasks(ctx, cfg.Scan, tasks)
	findings = append(findings, probed...)
	if cfg.Extended {
		linkControlPlaneServices(findings)
	}
	if cfg.Scan.UpdatePolicy && dyn != nil && ctx.Err() == nil {
		record("pqctransportpolicies", reconcilePQCTransportPolicies(ctx, dyn, ns, findings, ingErr != nil || svcErr != nil || stats.Canceled > 0))
	}
	stats.Issues = issues
	stats.Listed = listed
	stats.Unavailable = unavailable
	return findings, stats
}

func serviceSkipReason(s corev1.Service) string {
	switch {
	case isIgnoredService(s.Namespace, s.Name):
		return "DNS service excluded from TLS probes"
	case s.Spec.Type == corev1.ServiceTypeExternalName:
		return "ExternalName is outside the Service probe scope"
	case s.Spec.ClusterIP == corev1.ClusterIPNone:
		return "Headless service has no single cluster IP"
	default:
		return "No TCP port marked for TLS. Annotate non-standard TLS ports with security.kubepqc.io/tls-ports"
	}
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
	hosts := []string{}
	for _, rule := range ing.Spec.Rules {
		hosts = append(hosts, rule.Host)
	}
	for _, entry := range ing.Spec.TLS {
		hosts = append(hosts, entry.Hosts...)
	}
	for _, host := range hosts {
		if host == "" || strings.Contains(host, "*") || isRawIP(host) {
			continue
		}
		results = append(results, probeTask(net.JoinHostPort(host, "443"), "ingress/"+ing.Namespace+"/"+ing.Name, timeout, insecure, true, false, cfg))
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
		domain := cfg.ClusterDomain
		if domain == "" {
			domain = "cluster.local"
		}
		target := net.JoinHostPort(service.Name+"."+service.Namespace+".svc."+domain, fmt.Sprint(port.Port))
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
		kind := "endpointslice"
		if endpoint.TargetRef != nil && endpoint.TargetRef.Kind == "Pod" && endpoint.TargetRef.Name != "" {
			ownerName = endpoint.TargetRef.Name
			kind = "pod"
		}
		source := kind + "/" + slice.Namespace + "/" + ownerName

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
		if ctx.Err() != nil {
			break
		}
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
