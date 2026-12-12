package main

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/jasperjumelet/kubepqc/internal/standards"
)

func buildReport(findings []finding) report {
	findings = mergeInventoryFindings(findings)
	generatedAt := time.Now().UTC()
	for i := range findings {
		if findings[i].HybridKEXSupported != nil && *findings[i].HybridKEXSupported {
			findings[i].HybridKEXNISTStandards = standards.ForAlgorithm("ml-kem")
		}
		findings[i].Evidence = normalizedEvidence(findings[i], generatedAt)
		findings[i].Resource = findings[i].Evidence[0].Asset
		findings[i].PQC = assessPQC(findings[i], generatedAt)
	}
	sort.Slice(findings, func(i, j int) bool {
		if findings[i].Target == findings[j].Target {
			return findings[i].Source < findings[j].Source
		}
		return findings[i].Target < findings[j].Target
	})
	r := newReport()
	r.GeneratedAt = generatedAt
	r.AssessmentVersion = "tls-pki/v2"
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
	r.NamespaceReadiness = make(map[string]namespaceScore)
	for _, f := range findings {
		r.Readiness.add(f)
		ns := f.Resource.Namespace
		if ns == "" {
			ns = "_unscoped"
		} // Cannot collide with a DNS namespace. Avoid empty JSON object keys.
		item := r.NamespaceReadiness[ns]
		item.Readiness.add(f)
		r.NamespaceReadiness[ns] = item
	}
	r.Score = r.Readiness.score()
	for ns, item := range r.NamespaceReadiness {
		item.Score = item.Readiness.score()
		r.NamespaceReadiness[ns] = item
	}
	return r
}

func (rd *readiness) add(f finding) {
	if !isEligibleTLSPath(f) {
		return
	}
	rd.EligiblePaths++
	if !hasConclusiveKEXEvidence(f) {
		rd.UnassessedPaths++
		return
	}
	rd.AssessedPaths++
	switch f.Classification {
	case hybridRequired:
		rd.HybridRequiredPaths++
	case hybridReady:
		rd.HybridAvailablePaths++
	default:
		rd.HybridNotObservedPaths++
	}
}

func (rd *readiness) score() *int {
	if rd.AssessedPaths == 0 {
		return nil
	}
	rd.CoveragePercent = rd.AssessedPaths * 100 / rd.EligiblePaths
	value := (rd.HybridRequiredPaths*100 + rd.HybridAvailablePaths*75) / rd.AssessedPaths
	return &value
}

// mergeInventoryFindings presents one open-port inventory row per Pod even
// when Kubernetes publishes that Pod through more than one EndpointSlice.
func mergeInventoryFindings(findings []finding) []finding {
	merged := make(map[string]finding)
	result := make([]finding, 0, len(findings))
	for _, f := range findings {
		if (!strings.HasPrefix(f.Source, "pod/") && !strings.HasPrefix(f.Source, "endpointslice/")) || len(f.OpenPorts) == 0 {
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
	for _, issue := range r.Scan.Issues {
		resource := issue.Resource
		if issue.Namespace != "" {
			resource += " in namespace " + issue.Namespace
		}
		fmt.Printf("Incomplete scan of %s: %s\n", resource, issue.Reason)
	}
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
		fmt.Printf("%s  %s%s  PQC %s  %s\n", f.Classification, f.Target, portInfo, f.PQC.Status, strings.Join(f.Reasons, "; "))
		for _, check := range f.PQC.Checks {
			fmt.Printf("  %s  %s  %s (%s)\n", check.Algorithm, check.Status, check.Method, check.Location)
		}
		if v := f.Inventory; v != nil {
			fmt.Printf("  %s (%s) %s\n", v.Domain, v.State, strings.Join(v.Algorithms, ", "))
			var keys []string
			for k := range v.Properties {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				fmt.Printf("  %s = %s\n", k, v.Properties[k])
			}
		}
		for _, action := range f.PQC.Actions {
			fmt.Printf("  - %s\n", action)
		}
	}
}
