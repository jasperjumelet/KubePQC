// kubepqc inventories TLS posture in a Kubernetes cluster or at explicit endpoints.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	"k8s.io/apimachinery/pkg/util/validation"
)

const (
	exitUsage      = 2
	defaultTimeout = 8 * time.Second
)

var buildVersion = "dev"

// A blank namespace in a Kubernetes list call means the entire cluster.
// Validate every element before making the first API call.
func validateSecretNamespaces(names []string, namespace string, enabled bool) error {
	if len(names) == 0 {
		return nil
	}
	if !enabled || namespace != "" {
		return errors.New("--secret-namespaces requires --include-secrets=true and no --namespace")
	}
	slices.Sort(names)
	for i, name := range names {
		if len(validation.IsDNS1123Label(name)) != 0 || (i > 0 && name == names[i-1]) {
			return errors.New("--secret-namespaces must contain distinct, valid namespace names")
		}
	}
	return nil
}

func validateScanFlags(concurrency, retries int, timeout, interval time.Duration, serve bool, domain, namespace string) error {
	switch {
	case concurrency < 1 || concurrency > 128:
		return errors.New("--max-concurrency must be between 1 and 128")
	case retries < 0 || retries > 5:
		return errors.New("--retry-attempts must be between 0 and 5")
	case timeout <= 0 || timeout > time.Minute:
		return errors.New("--timeout must be greater than 0 and at most 1m")
	case serve && interval < time.Second:
		return errors.New("--scan-interval must be at least 1s with --serve")
	case len(validation.IsDNS1123Subdomain(domain)) > 0:
		return errors.New("--cluster-domain must be a valid lowercase DNS subdomain (for example, cluster.local)")
	case namespace != "" && len(validation.IsDNS1123Label(namespace)) > 0:
		return errors.New("--namespace must be a valid lowercase DNS label (for example, team-a)")
	}
	return nil
}

func main() {
	var endpoints endpointList
	var secretNamespaces []string
	var kubeconfig, namespace, output, caFile, meshEvidence string
	var discover, insecure, serve, includePodEndpoints, showVersion, healthcheck bool
	var listen, clusterDomain, kubeContext string
	var includeSecrets, updatePolicy bool
	var timeout, interval time.Duration
	var maxConcurrency, retryAttempts int

	fs := flag.NewFlagSet("kubepqc", flag.ExitOnError)
	fs.Var(&endpoints, "endpoint", "TLS endpoint (host:port or https://host:port); repeatable")
	fs.StringVar(&kubeconfig, "kubeconfig", "", "path to kubeconfig (defaults to standard loading rules)")
	fs.StringVar(&namespace, "namespace", "", "namespace to inspect (all namespaces by default)")
	fs.StringVar(&caFile, "ca-file", "", "PEM CA bundle trusted in addition to system roots")
	fs.StringVar(&meshEvidence, "mesh-evidence", "", "trusted mesh route JSON file (or - for one-shot stdin)")
	fs.BoolVar(&discover, "discover", false, "discover Kubernetes TLS resources")
	fs.StringVar(&kubeContext, "context", "", "explicit context when using kubeconfig")
	fs.BoolVar(&includeSecrets, "include-secrets", true, "inventory TLS Secret certificates (requires list on secrets)")
	fs.Func("secret-namespaces", "limit TLS Secret reads to a comma-separated namespace list during cluster-wide discovery", func(raw string) error {
		if secretNamespaces != nil {
			return errors.New("supply --secret-namespaces only once")
		}
		secretNamespaces = strings.Split(raw, ",")
		return nil
	})
	fs.BoolVar(&updatePolicy, "update-policy-status", false, "write audit status for PQCTransportPolicy objects in scope")
	fs.StringVar(&clusterDomain, "cluster-domain", "cluster.local", "Kubernetes DNS suffix for Service targets")
	fs.BoolVar(&includePodEndpoints, "include-pod-endpoints", false, "scan ready EndpointSlice addresses for open TCP ports")
	fs.BoolVar(&serve, "serve", false, "serve dashboard (implies --discover unless --endpoint or --mesh-evidence is specified)")
	fs.BoolVar(&showVersion, "version", false, "print the KubePQC version and exit")
	fs.BoolVar(&healthcheck, "healthcheck", false, "check the local dashboard on port 8080 and exit")
	fs.StringVar(&listen, "listen", "127.0.0.1:8080", "dashboard listen address when --serve is set")
	fs.DurationVar(&interval, "scan-interval", 5*time.Minute, "dashboard rescan interval")
	fs.BoolVar(&insecure, "insecure-skip-verify", false, "suppress untrusted-CA/SAN warnings in reasons")
	fs.DurationVar(&timeout, "timeout", defaultTimeout, "per-handshake timeout")
	fs.IntVar(&maxConcurrency, "max-concurrency", defaultMaxConcurrency, "maximum concurrent network probes")
	fs.IntVar(&retryAttempts, "retry-attempts", 1, "retries for transient probe failures")
	fs.StringVar(&output, "output", "json", "output format: json or text")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "Usage: kubepqc [--endpoint host:443]... [--discover] [--mesh-evidence file] [flags]")
		fs.PrintDefaults()
	}
	_ = fs.Parse(os.Args[1:])
	if showVersion {
		fmt.Fprintln(fs.Output(), buildVersion)
		return
	}
	if healthcheck {
		if !dashboardHealthy("http://127.0.0.1:8080") {
			os.Exit(1)
		}
		return
	}

	if serve && meshEvidence == "-" {
		fmt.Fprintln(os.Stderr, "Use a mesh evidence file with --serve")
		os.Exit(exitUsage)
	}
	if serve && len(endpoints) == 0 && meshEvidence == "" {
		discover = true
	}
	if (!discover && len(endpoints) == 0 && meshEvidence == "") || fs.NArg() != 0 {
		fs.Usage()
		os.Exit(exitUsage)
	}
	if output != "json" && output != "text" {
		fmt.Fprintln(os.Stderr, "--output must be json or text")
		os.Exit(exitUsage)
	}
	if err := validateScanFlags(maxConcurrency, retryAttempts, timeout, interval, serve, clusterDomain, namespace); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(exitUsage)
	}
	if err := validateSecretNamespaces(secretNamespaces, namespace, includeSecrets); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(exitUsage)
	}
	for i, raw := range endpoints {
		target, _, err := normalizeEndpoint(raw, false)
		if err != nil {
			fmt.Fprintln(os.Stderr, "Invalid endpoint. Supply a DNS name and optional numeric port, without credentials or path.")
			os.Exit(exitUsage)
		}
		endpoints[i] = target
	}
	if err := loadTrustedRoots(caFile); err != nil {
		fmt.Fprintln(os.Stderr, "Cannot load the configured CA bundle")
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	cfg := dashboardConfig{
		Kubeconfig: kubeconfig, KubeContext: kubeContext, Namespace: namespace, Discover: discover,
		SecretNamespaces: secretNamespaces, MeshEvidence: meshEvidence,
		Endpoints: endpoints, Listen: listen, Interval: interval, Timeout: timeout,
		Scan:     scanConfig{MaxConcurrency: maxConcurrency, RetryAttempts: retryAttempts, ClusterDomain: clusterDomain, IncludeSecrets: includeSecrets, UpdatePolicy: updatePolicy},
		Insecure: insecure, IncludePodEndpoints: includePodEndpoints,
	}
	if serve {
		if err := serveDashboard(ctx, cfg); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	r := runScan(ctx, cfg)
	if output == "text" {
		printText(r)
	} else if err := json.NewEncoder(os.Stdout).Encode(r); err != nil {
		fmt.Fprintln(os.Stderr, "Could not write JSON report")
		os.Exit(1)
	}
	if r.Scan.Canceled > 0 || len(r.Scan.Issues) > 0 || ctx.Err() != nil {
		os.Exit(1)
	}
}
