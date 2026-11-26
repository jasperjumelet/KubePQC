// Package networkposture contains small, provider-specific configuration
// assessments. It deliberately works on already-read metadata and never
// handles packets, private keys, or Secret material.
package networkposture

import "strings"

// CiliumTransport describes the node-to-node encryption configuration exposed
// by Cilium's cilium-config ConfigMap. It is configuration evidence, rather
// than a packet-level proof that every path is encrypted.
type CiliumTransport struct {
	Detected  bool
	Encrypted bool
	Mode      string
	Tunnel    string
}

// AssessCiliumTransport interprets the stable Cilium ConfigMap keys used for
// node encryption. WireGuard and IPsec protect traffic in transit today, but
// their currently deployed key exchanges are classical, not post-quantum.
func AssessCiliumTransport(data map[string]string) CiliumTransport {
	if data == nil {
		return CiliumTransport{}
	}

	result := CiliumTransport{Detected: true, Tunnel: strings.TrimSpace(data["tunnel"])}
	wireGuard := enabled(data["enable-wireguard"])
	ipsec := enabled(data["enable-ipsec"])
	switch {
	case wireGuard && ipsec:
		result.Encrypted = true
		result.Mode = "WireGuard and IPsec"
	case wireGuard:
		result.Encrypted = true
		result.Mode = "WireGuard"
	case ipsec:
		result.Encrypted = true
		result.Mode = "IPsec"
	default:
		result.Mode = "not configured"
	}
	return result
}

func enabled(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "true", "1", "yes", "on", "enabled":
		return true
	default:
		return false
	}
}
