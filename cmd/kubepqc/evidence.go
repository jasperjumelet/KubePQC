package main

import (
	"strings"
	"time"

	"github.com/jasperjumelet/kubepqc/internal/evidence"
)

// normalizedEvidence makes legacy findings consumable by later assessment and
// export layers without requiring discovery adapters to expose raw Kubernetes
// objects outside their own scope.
func normalizedEvidence(f finding, observedAt time.Time) []evidence.Observation {
	asset := evidence.Asset{Kind: "endpoint", Name: f.Target}
	state := evidence.Unknown
	confidence := "low"
	description := strings.Join(f.Reasons, "; ")

	switch {
	case f.Inventory != nil:
		asset = f.Resource
		state, confidence = evidence.InventoryOnly, "medium"
		if f.Inventory.State == "configured" {
			state = evidence.Configured
		}
	case f.Source == "service-inventory" || f.Source == "ingress-inventory":
		asset = kubernetesAsset(strings.TrimSuffix(f.Source, "-inventory"), f.Target)
		state, confidence = evidence.InventoryOnly, "high"
	case strings.HasPrefix(f.Source, "endpointslice/"):
		asset = kubernetesAsset("endpointslice", f.Source)
		state, confidence = evidence.InventoryOnly, "medium"
	case f.Source == "gateway":
		asset = kubernetesAsset("gateway", f.Target)
		state, confidence = evidence.Configured, "high"
	case f.Source == "tls-secret":
		asset = kubernetesAsset("secret", f.Target)
		state, confidence = evidence.InventoryOnly, "high"
	case f.Source == "cert-manager":
		asset = kubernetesAsset("certificate", f.Target)
		state, confidence = evidence.Configured, "high"
	case f.Source == "service-mesh":
		asset = kubernetesAsset("pod", f.Target)
		state, confidence = evidence.Configured, "medium"
	case strings.HasPrefix(f.Source, "pod/"):
		asset = kubernetesAsset("pod", f.Source)
		state, confidence = evidence.InventoryOnly, "medium"
	case strings.HasPrefix(f.Source, "ingress/"):
		asset = kubernetesAsset("ingress", f.Source)
		state, confidence = evidence.Negotiated, "high"
	case strings.HasPrefix(f.Source, "service/"):
		asset = kubernetesAsset("service", f.Source)
		state, confidence = evidence.Negotiated, "high"
	case f.Source == "explicit-endpoint":
		state, confidence = evidence.Negotiated, "high"
	}
	if isEligibleTLSPath(f) && f.TLSVersion == "" {
		state, confidence = evidence.Unknown, "low"
	}
	if f.NegotiatedGroup != "" {
		description = "Inspection handshake selected " + f.NegotiatedGroup
	}
	observations := []evidence.Observation{{
		Asset: asset, Source: f.Source, State: state, ObservedAt: observedAt,
		Confidence: confidence, Description: description,
	}}
	// A normal successful TLS connection is negotiated evidence. A successful
	// forced hybrid handshake is a distinct advertised/capability observation;
	// it must never be presented as ordinary traffic negotiation.
	for _, group := range []string{f.HybridProbeGroup, f.PureKEMProbeGroup} {
		if group == "" {
			continue
		}
		observations = append(observations, evidence.Observation{
			Asset: asset, Source: f.Source, State: evidence.Advertised,
			ObservedAt: observedAt, Confidence: "high",
			Description: "Forced " + group + " handshake accepted",
		})
	}
	return observations
}

func kubernetesAsset(kind, value string) evidence.Asset {
	parts := strings.Split(strings.TrimPrefix(value, kind+"/"), "/")
	if len(parts) >= 2 {
		return evidence.Asset{Kind: kind, Namespace: parts[0], Name: parts[1]}
	}
	return evidence.Asset{Kind: kind, Name: value}
}
