package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"strings"

	"github.com/jasperjumelet/kubepqc/internal/assessment"
	"github.com/jasperjumelet/kubepqc/internal/evidence"
	"github.com/jasperjumelet/kubepqc/internal/inventory"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
)

type inventoryOptions struct {
	Extended, ConfigMaps, Opaque bool
	Artifacts, Nodes             string
}

func inventoryFinding(r inventory.Record) finding {
	state := r.State
	if state != "configured" {
		state = "inventory-only"
	}
	parts := []string{r.Kind}
	if r.Namespace != "" {
		parts = append(parts, r.Namespace)
	}
	parts = append(parts, r.Name)
	if r.Component != "" {
		parts = append(parts, r.Component)
	}
	f := finding{Resource: evidence.Asset{Kind: r.Kind, Namespace: r.Namespace, Name: r.Name},
		Target: strings.Join(parts, "/"), Source: "inventory/" + r.Domain, Classification: unknown, Severity: "info",
		Inventory: &inventoryDetails{Version: "v1alpha1", Domain: r.Domain, Component: r.Component, State: state,
			Properties: r.Properties, Certificates: r.Certificates, Algorithms: r.Algorithms, actions: r.Actions},
		Reasons: []string{fmt.Sprintf("%s evidence from %s", state, r.Domain)}}
	if r.Certificate != nil {
		f.setCertificateInventory(*r.Certificate)
		chain := assessment.AssessCertificateChain(assessment.CertificateChainInput{Certificates: r.Certificate.Chain, TrustValidation: assessment.TrustNotAssessed})
		f.CertificateChainAssessment = &chain
	}
	f.markCertificateIssues(r.Incomplete)
	return f
}
func appendRecords(found []finding, records []inventory.Record) []finding {
	for _, r := range records {
		found = append(found, inventoryFinding(r))
	}
	return found
}
func inventoryFamily(name string) string {
	flat := strings.NewReplacer("-", "", "_", "", " ", "").Replace(strings.ToUpper(name))
	switch {
	case strings.HasPrefix(flat, "MLDSA"):
		return "ml-dsa"
	case strings.HasPrefix(flat, "SLHDSA"):
		return "slh-dsa"
	case strings.HasPrefix(flat, "MLKEM"), strings.HasPrefix(flat, "X25519MLKEM"), strings.HasPrefix(flat, "SECP256R1MLKEM"), strings.HasPrefix(flat, "SECP384R1MLKEM"):
		return "ml-kem"
	}
	return ""
}

func extendedSources() []inventory.Source {
	all := inventory.WorkloadSources()
	all = append(all, inventory.IdentitySources()...)
	return append(all, inventory.PolicySources()...)
}

type issueRecorder func(string, string, error)

func (cfg dashboardConfig) collectInventory(ctx context.Context, client kubernetes.Interface, dyn dynamic.Interface, found []finding, listed map[string]int, unavailable *[]string, record issueRecorder) []finding {
	ns := cfg.Namespace
	if cfg.Opaque && cfg.Scan.IncludeSecrets {
		scopes := cfg.SecretNamespaces
		if scopes == nil {
			scopes = []string{ns}
		}
		for _, n := range scopes {
			opts := metav1.ListOptions{FieldSelector: "type=Opaque"}
			record(n, "opaqueSecrets", pages(ctx, opts, client.CoreV1().Secrets(n).List, func(p *corev1.SecretList) string {
				for i := range p.Items {
					if p.Items[i].Type == corev1.SecretTypeOpaque {
						listed["opaqueSecrets"]++
						found = appendRecords(found, inventory.OpaqueRecords(&p.Items[i]))
					}
				}
				return p.GetContinue()
			}))
		}
	}
	if cfg.ConfigMaps {
		record(ns, "configmaps", pages(ctx, metav1.ListOptions{}, client.CoreV1().ConfigMaps(ns).List, func(p *corev1.ConfigMapList) string {
			listed["configmaps"] += len(p.Items)
			for i := range p.Items {
				found = appendRecords(found, inventory.ConfigRecords(&p.Items[i]))
				found = appendRecords(found, inventory.PolicyConfigRecords(&p.Items[i]))
			}
			return p.GetContinue()
		}))
	}
	if !cfg.Extended {
		return found
	}
	if dyn == nil {
		record(ns, "extended-inventory", fmt.Errorf("dynamic API unavailable"))
		return found
	}
	for _, src := range extendedSources() {
		if src.Cluster && ns != "" {
			continue
		}
		if ctx.Err() != nil {
			record(ns, "extended-inventory", ctx.Err())
			break
		}
		gvr := schema.GroupVersionResource{Group: src.Group, Version: src.Version, Resource: src.Resource}
		key := gvr.GroupResource().String()
		var api dynamic.ResourceInterface = dyn.Resource(gvr)
		if !src.Cluster {
			api = dyn.Resource(gvr).Namespace(ns)
		}
		err := pages(ctx, metav1.ListOptions{}, api.List, func(p *unstructured.UnstructuredList) string {
			listed[key] += len(p.Items)
			for i := range p.Items {
				found = appendRecords(found, src.Inspect(&p.Items[i]))
			}
			return p.GetContinue()
		})
		// Kubernetes returns 404 for absent optional API groups or versions.
		// Never suppress a permission failure or lose other independent modules.
		if apierrors.IsNotFound(err) && src.Group != "" {
			*unavailable = append(*unavailable, key+"/"+src.Version)
			continue
		}
		record(ns, key, err)
	}
	return found
}

func (cfg dashboardConfig) importReports(ctx context.Context, found []finding, stats *scanStats) []finding {
	if cfg.Nodes != "" {
		var selected []string
		if inputs := os.Getenv("KUBEPQC_NODE_FILES"); inputs != "" {
			selected = strings.Split(inputs, ",")
		}
		for _, f := range found {
			if f.Resource.Kind != "node" || f.Inventory == nil || ctx.Err() != nil {
				continue
			}
			records, err := inventory.ReadNodeSnapshot(cfg.Nodes, f.Resource.Name, selected...)
			if err != nil {
				f.Inventory.Properties["Host cryptography"] = "Snapshot missing, stale or invalid"
				f.Inventory.actions = append(f.Inventory.actions, "Check the node collector and freshness of its snapshot")
				stats.Issues = append(stats.Issues, scanIssue{"node/" + f.Resource.Name, "Missing, invalid or stale node snapshot", ""})
				continue
			}
			f.Inventory.Properties["Host cryptography"] = "Snapshot received"
			found = appendRecords(found, records)
			if stats.Listed == nil {
				stats.Listed = map[string]int{}
			}
			stats.Listed["nodeSnapshots"]++
		}
	}
	if cfg.Artifacts != "" {
		records, count, gaps := inventory.Artifacts(ctx, cfg.Artifacts)
		found = appendRecords(found, records)
		if stats.Listed == nil {
			stats.Listed = map[string]int{}
		}
		stats.Listed["artifacts"] = count
		correlateImageEvidence(found)
		if gaps > 0 || count == 0 {
			stats.Issues = append(stats.Issues, scanIssue{"artifacts", fmt.Sprintf("Check input format, bounds and access (%d skipped, %d inspected)", gaps, count), ""})
		}
	}
	return found
}

// Link only a pre-existing, same-scan Service probe by exact reference and
// port. The scanner's connection is independent of the API server's client.
func linkControlPlaneServices(found []finding) {
	type endpoint struct{ source, port string }
	samples := map[endpoint]string{}
	for _, f := range found {
		if !strings.HasPrefix(f.Source, "service/") || f.TLSVersion == "" {
			continue
		}
		if _, port, err := net.SplitHostPort(f.Target); err == nil {
			samples[endpoint{f.Source, port}] = f.Target + " · " + f.TLSVersion + " · " + f.CipherSuite + " · " + f.NegotiatedGroup
		}
	}
	for _, f := range found {
		if f.Inventory == nil || f.Inventory.Domain != "control-plane" {
			continue
		}
		p := f.Inventory.Properties
		if p["Service name"] == "" || p["Service namespace"] == "" {
			continue
		}
		ref := endpoint{"service/" + p["Service namespace"] + "/" + p["Service name"], p["Service port"]}
		if sample := samples[ref]; sample != "" {
			p["Scanner to Service"] = strings.TrimSuffix(sample, " · ")
		} else {
			p["Scanner to Service"] = "No matching successful TLS probe"
		}
	}
}
