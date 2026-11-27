package main

import (
	"context"
	"fmt"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
)

var pqcTransportPolicyGVR = schema.GroupVersionResource{
	Group: "security.kubelattice.io", Version: "v1alpha1", Resource: "pqctransportpolicies",
}

// reconcilePQCTransportPolicies evaluates namespaced policies from the latest
// scan. It intentionally publishes audit evidence only: traffic enforcement
// needs an explicit gateway, mesh, or application-server integration.
func reconcilePQCTransportPolicies(ctx context.Context, dynamicClient dynamic.Interface, findings []finding) {
	if dynamicClient == nil {
		return
	}
	policies, err := dynamicClient.Resource(pqcTransportPolicyGVR).List(ctx, metav1.ListOptions{})
	if err != nil {
		return // The CRD is optional and may not be installed yet.
	}
	for _, policy := range policies.Items {
		status := evaluatePQCTransportPolicy(policy, findings, time.Now().UTC())
		copy := policy.DeepCopy()
		if err := unstructured.SetNestedMap(copy.Object, status, "status"); err != nil {
			continue
		}
		_, _ = dynamicClient.Resource(pqcTransportPolicyGVR).Namespace(policy.GetNamespace()).UpdateStatus(ctx, copy, metav1.UpdateOptions{})
	}
}

func evaluatePQCTransportPolicy(policy unstructured.Unstructured, findings []finding, scannedAt time.Time) map[string]interface{} {
	requireHybrid, found, _ := unstructured.NestedBool(policy.Object, "spec", "requireHybridMLKEM")
	if !found {
		requireHybrid = true
	}
	rejectClassical, found, _ := unstructured.NestedBool(policy.Object, "spec", "rejectClassicalTLS13Fallback")
	if !found {
		rejectClassical = true
	}
	rejectTLS12, found, _ := unstructured.NestedBool(policy.Object, "spec", "rejectTLS12Fallback")
	if !found {
		rejectTLS12 = true
	}

	prefixes := []string{
		"ingress/" + policy.GetNamespace() + "/",
		"service/" + policy.GetNamespace() + "/",
	}
	checked, nonCompliant, unresolved := 0, []interface{}{}, []interface{}{}
	for _, finding := range findings {
		if !hasPrefix(finding.Source, prefixes) {
			continue
		}
		if finding.HybridKEXSupported == nil || finding.ClassicalKEXFallback == nil || finding.TLS12Fallback == nil {
			unresolved = append(unresolved, finding.Target)
			continue
		}
		checked++
		violations := policyViolations(finding, requireHybrid, rejectClassical, rejectTLS12)
		if len(violations) > 0 {
			nonCompliant = append(nonCompliant, fmt.Sprintf("%s: %s", finding.Target, strings.Join(violations, ", ")))
		}
	}

	status := map[string]interface{}{
		"observedGeneration":  int64(policy.GetGeneration()),
		"lastScanTime":        scannedAt.Format(time.RFC3339),
		"checkedTargets":      int64(checked),
		"nonCompliantTargets": nonCompliant,
		"unresolvedTargets":   unresolved,
	}
	switch {
	case checked == 0:
		if len(unresolved) > 0 {
			status["phase"] = "Unknown"
			status["message"] = "One or more in-scope TLS endpoints could not be assessed; this is not a compliant result"
		} else {
			status["phase"] = "NoTargets"
			status["message"] = "No discoverable TLS Ingress or Service endpoints were successfully probed in this namespace"
		}
	case len(unresolved) > 0:
		status["phase"] = "Unknown"
		status["message"] = "One or more in-scope TLS endpoints could not be assessed; this is not a compliant result"
	case len(nonCompliant) == 0:
		status["phase"] = "Compliant"
		status["message"] = "All successfully probed TLS endpoints meet this audit policy"
	default:
		status["phase"] = "NonCompliant"
		status["message"] = "One or more successfully probed TLS endpoints do not meet this audit policy"
	}
	return status
}

func hasPrefix(value string, prefixes []string) bool {
	for _, prefix := range prefixes {
		if strings.HasPrefix(value, prefix) {
			return true
		}
	}
	return false
}

func policyViolations(f finding, requireHybrid, rejectClassical, rejectTLS12 bool) []string {
	violations := []string{}
	if requireHybrid && !*f.HybridKEXSupported {
		violations = append(violations, "X25519MLKEM768 is not accepted")
	}
	if rejectClassical && *f.ClassicalKEXFallback {
		violations = append(violations, "classical TLS 1.3 fallback is accepted")
	}
	if rejectTLS12 && *f.TLS12Fallback {
		violations = append(violations, "TLS 1.2 fallback is accepted")
	}
	return violations
}
