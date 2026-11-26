package main

import (
	"context"
	"strings"

	"github.com/jasperjumelet/KubeLattice/internal/networkposture"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
)

// discoverCiliumEvidence is an adapter for a detected Cilium installation.
// Its product-facing results are deliberately vendor-neutral: they describe
// node transport and policy evidence, not the implementation name.
func discoverCiliumEvidence(ctx context.Context, client kubernetes.Interface, dynamicClient dynamic.Interface, namespace string) []finding {
	findings := []finding{}
	config, err := client.CoreV1().ConfigMaps("kube-system").Get(ctx, "cilium-config", metav1.GetOptions{})
	if err == nil {
		transport := networkposture.AssessCiliumTransport(config.Data)
		if transport.Encrypted {
			reason := "Node-to-node encryption is configured with " + transport.Mode + "; evidence: kube-system/cilium-config; this transport uses classical key exchange, not ML-KEM, so post-quantum transport is not detected"
			if transport.Tunnel != "" {
				reason += "; tunnel mode=" + transport.Tunnel
			}
			findings = append(findings, finding{Target: "node-to-node-transport", Source: "node-transport", Classification: nodeTransportClassical, Severity: "info", Reasons: []string{reason}})
		} else {
			findings = append(findings, finding{Target: "node-to-node-transport", Source: "node-transport", Classification: nodeTransportNotDetected, Severity: "medium", Reasons: []string{"No node-to-node encryption is configured in the detected transport configuration; evidence: kube-system/cilium-config. Cloud or physical underlay encryption is outside this scan."}})
		}
	}

	if dynamicClient == nil || !hasAPIResource(client, "cilium.io/v2", "ciliumnetworkpolicies") {
		return findings
	}
	policies, err := dynamicClient.Resource(schema.GroupVersionResource{Group: "cilium.io", Version: "v2", Resource: "ciliumnetworkpolicies"}).Namespace(namespace).List(ctx, metav1.ListOptions{})
	if err == nil {
		for _, policy := range policies.Items {
			if ciliumPolicyRequiresAuthentication(policy.Object) {
				findings = append(findings, ciliumMutualAuthFinding("network-policy/"+policy.GetNamespace()+"/"+policy.GetName(), "CiliumNetworkPolicy"))
			}
		}
	}
	if !hasAPIResource(client, "cilium.io/v2", "ciliumclusterwidenetworkpolicies") {
		return findings
	}
	policies, err = dynamicClient.Resource(schema.GroupVersionResource{Group: "cilium.io", Version: "v2", Resource: "ciliumclusterwidenetworkpolicies"}).List(ctx, metav1.ListOptions{})
	if err != nil {
		return findings
	}
	for _, policy := range policies.Items {
		if ciliumPolicyRequiresAuthentication(policy.Object) {
			findings = append(findings, ciliumMutualAuthFinding("cluster-network-policy/"+policy.GetName(), "CiliumClusterwideNetworkPolicy"))
		}
	}
	return findings
}

func ciliumMutualAuthFinding(target, evidenceSource string) finding {
	return finding{Target: target, Source: "network-policy", Classification: workloadMutualAuth, Severity: "info", Reasons: []string{"Workload mutual authentication is required by policy; evidence: " + evidenceSource + ". This is policy evidence, not a completed TLS or post-quantum verification."}}
}

func ciliumPolicyRequiresAuthentication(object map[string]interface{}) bool {
	for _, direction := range []string{"ingress", "egress"} {
		rules, _, _ := unstructured.NestedSlice(object, "spec", direction)
		for _, raw := range rules {
			rule, ok := raw.(map[string]interface{})
			if !ok {
				continue
			}
			mode, _, _ := unstructured.NestedString(rule, "authentication", "mode")
			if strings.EqualFold(mode, "required") {
				return true
			}
		}
	}
	return false
}
