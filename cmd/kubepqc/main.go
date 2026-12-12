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

	"github.com/jasperjumelet/kubepqc/internal/inventory"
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

func main() {
	var endpoints endpointList
	var secretNamespaces []string
	var kubeconfig, namespace, output, caFile string
	var discover, insecure, serve, includePodEndpoints, showVersion bool
	var listen, clusterDomain, kubeContext string
	var includeSecrets, updatePolicy bool
	var extra inventoryOptions
	var snapshotNode, snapshotDir, inputDir string
	var repeat time.Duration
	var timeout, interval time.Duration
	var maxConcurrency, retryAttempts int

	fs := flag.NewFlagSet("kubepqc", flag.ExitOnError)
	fs.Var(&endpoints, "endpoint", "TLS endpoint (host:port or https://host:port); repeatable")
	fs.StringVar(&kubeconfig, "kubeconfig", "", "path to kubeconfig (defaults to standard loading rules)")
	fs.StringVar(&namespace, "namespace", "", "namespace to inspect (all namespaces by default)")
	fs.StringVar(&caFile, "ca-file", "", "PEM CA bundle trusted in addition to system roots")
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
	fs.BoolVar(&extra.Extended, "extended-inventory", false, "inventory control plane, workloads, network and PKI, including nodes at cluster scope")
	fs.BoolVar(&extra.Opaque, "include-opaque", false, "inspect certificates and presence of key material in Opaque Secrets in Secret scope")
	fs.BoolVar(&extra.ConfigMaps, "include-configmaps", false, "inspect public certificates and selected policy indicators in ConfigMaps")
	fs.StringVar(&extra.Artifacts, "artifact-dir", "", "local reviewed folder of application files, SBOMs and observed samples")
	fs.StringVar(&extra.Nodes, "node-reports", "", "local folder of sanitized node snapshots")
	fs.DurationVar(&repeat, "snapshot-interval", 0, "repeat node inventory at this interval (at least one minute)")
	fs.StringVar(&snapshotNode, "node-snapshot", "", "collect Linux node inventory for this node without Kubernetes API access")
	fs.StringVar(&inputDir, "node-input", "", "directory containing selected system files mounted read-only")
	fs.StringVar(&snapshotDir, "snapshot-dir", "", "directory for node snapshots")
	fs.BoolVar(&updatePolicy, "update-policy-status", false, "write audit status for PQCTransportPolicy objects in scope")
	fs.StringVar(&clusterDomain, "cluster-domain", "cluster.local", "Kubernetes DNS suffix for Service targets")
	fs.BoolVar(&includePodEndpoints, "include-pod-endpoints", false, "scan ready EndpointSlice addresses for open TCP ports")
	fs.BoolVar(&serve, "serve", false, "serve dashboard (implies --discover unless only --endpoint is specified)")
	fs.BoolVar(&showVersion, "version", false, "print the KubePQC version and exit")
	fs.StringVar(&listen, "listen", "127.0.0.1:8080", "dashboard listen address when --serve is set")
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

	if snapshotNode != "" || snapshotDir != "" || inputDir != "" || repeat != 0 {
		if (repeat != 0 && repeat < time.Minute) || discover || len(endpoints) > 0 || extra != (inventoryOptions{}) || fs.NArg() != 0 || serve || snapshotNode == "" || len(validation.IsDNS1123Subdomain(snapshotNode)) != 0 || inputDir == "" || snapshotDir == "" {
			fmt.Fprintln(os.Stderr, "Node mode requires a valid --node-snapshot, --node-input and --snapshot-dir, without scanning flags")
			os.Exit(exitUsage)
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		for {
			if err := inventory.WriteNodeSnapshot(inputDir, snapshotDir, snapshotNode); err != nil {
				fmt.Fprintln(os.Stderr, "Cannot create a node snapshot")
				os.Exit(1)
			}
			if repeat == 0 {
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(repeat):
			}
		}
	}
	if serve && len(endpoints) == 0 && extra.Artifacts == "" {
		discover = true
	}
	if (extra.Extended || extra.ConfigMaps || extra.Opaque) && !discover || (extra.Opaque && !includeSecrets) || (extra.Nodes != "" && (!extra.Extended || namespace != "")) || (extra.Artifacts != "" && namespace != "") {
		fmt.Fprintln(os.Stderr, "Check inventory scope: Kubernetes adapters require discovery, Opaque requires --include-secrets, and independent imports require cluster scope. Node reports require extended inventory.")
		os.Exit(exitUsage)
	}
	if (!discover && len(endpoints) == 0 && extra.Artifacts == "") || fs.NArg() != 0 {
		fs.Usage()
		os.Exit(exitUsage)
	}
	if output != "json" && output != "text" {
		fmt.Fprintln(os.Stderr, "--output must be json or text")
		os.Exit(exitUsage)
	}
	if maxConcurrency < 1 || maxConcurrency > 128 || retryAttempts < 0 || retryAttempts > 5 || timeout <= 0 || timeout > time.Minute || (serve && interval < time.Second) {
		fmt.Fprintln(os.Stderr, "Expected concurrency 1-128, retries 0-5, timeout up to 1m and scan interval at least 1s")
		os.Exit(exitUsage)
	}
	if len(validation.IsDNS1123Subdomain(clusterDomain)) > 0 || (namespace != "" && len(validation.IsDNS1123Label(namespace)) > 0) {
		fmt.Fprintln(os.Stderr, "Invalid cluster domain or namespace")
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
		inventoryOptions: extra,
		Kubeconfig:       kubeconfig, KubeContext: kubeContext, Namespace: namespace, Discover: discover,
		SecretNamespaces: secretNamespaces,
		Endpoints:        endpoints, Listen: listen, Interval: interval, Timeout: timeout,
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
