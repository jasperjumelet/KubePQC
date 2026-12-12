package inventory

import (
	"encoding/json"
	"maps"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/util/yaml"
)

func networkSources() []Source {
	const (
		gateway = "gateway.networking.k8s.io"
		istio   = "networking.istio.io"
		linkerd = "policy.linkerd.io"
	)
	return []Source{
		policySource("networking.k8s.io", "v1", "ingressclasses", true, "network", "ingressclass", "Ingress class", func(p *policyRecord, o policyFields) {
			gatewayController(p, o.text("spec.controller"))
		}),
		policySource(gateway, "v1", "gatewayclasses", true, "network", "gatewayclass", "Gateway class", func(p *policyRecord, o policyFields) {
			gatewayController(p, o.text("spec.controllerName"))
		}),
		policySource(gateway, "v1", "httproutes", false, "network", "httproute", "Gateway HTTP route", func(p *policyRecord, o policyFields) {
			p.count("Parent references", len(o.list("spec.parentRefs")))
			backends := 0
			o.each("spec.rules", func(rule policyFields) {
				backends += len(rule.list("backendRefs"))
				rule.each("filters", func(f policyFields) {
					if f.text("requestRedirect.scheme") == "https" {
						p.note("HTTPS redirect", "Requested")
					}
				})
			})
			p.count("Backend references", backends)
			p.Properties["Backend TLS"] = "Unknown from route"
		}),
		policySource(gateway, "v1", "backendtlspolicies", false, "network", "backendtlspolicy", "Gateway backend TLS", func(p *policyRecord, o policyFields) {
			p.count("Policy targets", len(o.list("spec.targetRefs")))
			p.count("Backend CA references", len(o.list("spec.validation.caCertificateRefs")))
			p.enum("CA source", o.text("spec.validation.wellKnownCACertificates"), "System")
			if o.text("spec.validation.hostname") != "" {
				p.note("Hostname verification", "Configured")
			}
			p.action("Check policy acceptance and validate TLS to each backend")
		}),
		policySource("security.istio.io", "v1", "peerauthentications", false, "network", "peerauthentication", "Istio inbound TLS", func(p *policyRecord, o policyFields) {
			if o.object("spec.selector") != nil {
				p.note("Workload selector", "Present")
			}
			recordPeerMode(p, "Inbound mTLS", o.text("spec.mtls.mode"))
			ports := o.object("spec.portLevelMtls")
			p.count("Port overrides", len(ports))
			for _, raw := range ports {
				if port, ok := raw.(map[string]any); ok {
					recordPeerMode(p, "Overrides", policyFields(port).text("mode"))
				}
			}
			if p.Properties["Inbound mTLS"] == "" {
				p.Properties["Inbound mTLS"] = "Inherited or unspecified"
			}
		}),
		policySource(istio, "v1", "destinationrules", false, "network", "destinationrule", "Istio outbound TLS", func(p *policyRecord, o policyFields) {
			inspectTraffic := func(label string, policy policyFields) {
				tlsSettings(p, label, policy.object("tls"))
				policy.each("portLevelSettings", func(port policyFields) { tlsSettings(p, label+" port", port.object("tls")) })
			}
			inspectTraffic("Destination", o.object("spec.trafficPolicy"))
			o.each("spec.subsets", func(s policyFields) { inspectTraffic("Subset", s.object("trafficPolicy")) })
			p.Properties["Auto mTLS"] = "Requires effective proxy configuration"
		}),
		policySource(istio, "v1", "gateways", false, "network", "istiogateway", "Istio gateway", func(p *policyRecord, o policyFields) {
			p.count("Listeners", len(o.list("spec.servers")))
			o.each("spec.servers", func(s policyFields) {
				p.enum("Protocols", s.text("port.protocol"), "HTTP", "HTTPS", "TLS", "TCP", "GRPC", "GRPC-WEB", "HTTP2")
				tlsSettings(p, "Listener", s.object("tls"))
				p.flag("HTTPS redirect", s.at("tls.httpsRedirect"))
			})
		}),
		policySource(istio, "v1alpha3", "envoyfilters", false, "network", "envoyfilter", "Istio Envoy filter", func(p *policyRecord, o policyFields) {
			p.count("Patches", len(o.list("spec.configPatches")))
			o.each("spec.configPatches", func(patch policyFields) { envoySettings(p, patch.object("patch.value"), 0) })
		}),
		policySource(linkerd, "v1beta3", "servers", false, "network", "server", "Linkerd server", func(p *policyRecord, o policyFields) {
			p.enum("Proxy protocol", o.text("spec.proxyProtocol"), "HTTP/1", "HTTP/2", "gRPC", "opaque", "TLS", "unknown")
			p.enum("Access policy", o.text("spec.accessPolicy"), "deny", "all-authenticated", "all-unauthenticated", "cluster-authenticated", "cluster-unauthenticated", "audit")
			if strings.HasSuffix(p.Properties["Access policy"], "-unauthenticated") {
				p.action("Review whether inbound mesh authentication should be required")
			}
		}),
		policySource(linkerd, "v1alpha1", "meshtlsauthentications", false, "network", "meshtlsauthentication", "Linkerd TLS identity", func(p *policyRecord, o policyFields) {
			p.count("Identity matches", len(o.list("spec.identities")))
			p.count("Identity references", len(o.list("spec.identityRefs")))
			p.Properties["Policy attachment"] = "Unverified"
		}),
		policySource("gateway.envoyproxy.io", "v1alpha1", "clienttrafficpolicies", false, "network", "clienttrafficpolicy", "Envoy downstream TLS", func(p *policyRecord, o policyFields) {
			tlsSettings(p, "Listener", o.object("spec.tls"))
			p.count("Client trust references", len(o.list("spec.tls.clientValidation.caCertificateRefs")))
		}),
		policySource("kuma.io", "v1alpha1", "meshes", true, "network", "mesh", "Kuma", func(p *policyRecord, o policyFields) {
			selected := o.text("spec.mtls.enabledBackend")
			if selected != "" {
				p.note("mTLS backend", "Referenced")
				o.each("spec.mtls.backends", func(b policyFields) {
					if b.text("name") == selected {
						p.enum("CA type", b.text("type"), "builtin", "provided")
						p.enum("Peer mode", b.text("mode"), "STRICT", "PERMISSIVE")
					}
				})
			}
		}),
		policySource("consul.hashicorp.com", "v1alpha1", "servicedefaults", false, "network", "servicedefaults", "Consul Connect", func(p *policyRecord, o policyFields) {
			p.enum("mTLS mode", o.text("spec.mutualTLSMode"), "strict", "permissive")
			p.enum("Service protocol", o.text("spec.protocol"), "tcp", "http", "http2", "grpc")
		}),
		policySource("cilium.io", "v2", "ciliumnetworkpolicies", false, "network", "ciliumnetworkpolicy", "Cilium policy", func(p *policyRecord, o policyFields) {
			rule := func(o policyFields) {
				for _, dir := range []string{"ingress", "egress"} {
					o.each(dir, func(mapping policyFields) {
						p.enum(dir+" authentication", mapping.text("authentication.mode"), "required", "disabled", "test-always-fail")
						mapping.each("toPorts", func(ports policyFields) {
							if ports.object("terminatingTLS") != nil {
								p.note(dir+" proxy", "TLS termination requested")
							}
							if ports.object("originatingTLS") != nil {
								p.note(dir+" proxy", "TLS origination requested")
							}
						})
					})
				}
			}
			rule(o.object("spec"))
			o.each("specs", rule)
			p.Properties["Data encryption"] = "Unknown from network policy"
		}),
	}
}

func gatewayController(p *policyRecord, name string) {
	p.enum("Controller", name, "k8s.io/ingress-nginx", "nginx.org/ingress-controller", "nginx.org/gateway-controller",
		"ingress.k8s.aws/alb", "gateway.k8s.aws/alb", "k8s.io/ingress-gce", "traefik.io/ingress-controller",
		"gateway.envoyproxy.io/gatewayclass-controller", "istio.io/gateway-controller", "io.cilium/gateway-controller",
		"projectcontour.io/gateway-controller", "konghq.com/kic-gateway-controller")
	if name != "" && p.Properties["Controller"] == "" {
		p.note("Controller", "Other implementation")
	}
}

func recordPeerMode(p *policyRecord, field, mode string) {
	p.enum(field, mode, "STRICT", "PERMISSIVE", "DISABLE", "UNSET")
	if mode == "PERMISSIVE" || mode == "DISABLE" {
		p.action("Review Istio policy scope and plaintext compatibility before requiring mTLS")
	}
}

func tlsSettings(p *policyRecord, label string, tls policyFields) {
	if tls == nil {
		return
	}
	p.enum(label+" TLS mode", tls.text("mode"), "DISABLE", "SIMPLE", "MUTUAL", "OPTIONAL_MUTUAL", "ISTIO_MUTUAL", "PASSTHROUGH", "AUTO_PASSTHROUGH")
	if tls.text("mode") == "DISABLE" {
		p.action("Check the disabled TLS rule against the destination's authentication policy")
	}
	if tls.text("mode") == "PASSTHROUGH" || tls.text("mode") == "AUTO_PASSTHROUGH" {
		p.action("Inspect TLS at the terminating backend")
	}
	if tls.at("insecureSkipVerify") == true {
		p.note("Skip server verification", "true")
		p.action("Enable verification with the expected host and issuer")
	}
	for _, key := range []string{"credentialName", "clientCertificate", "serverCertificate", "caCertificates"} {
		if tls.text(key) != "" {
			p.note("Certificate configuration", "Referenced")
		}
	}
	for _, key := range []string{"minVersion", "minProtocolVersion", "tls_minimum_protocol_version", "tlsMinimumProtocolVersion"} {
		protocolVersion(p, "TLS minimum", tls.text(key))
	}
	for _, key := range []string{"maxVersion", "maxProtocolVersion", "tls_maximum_protocol_version", "tlsMaximumProtocolVersion"} {
		protocolVersion(p, "TLS maximum", tls.text(key))
	}
	for _, key := range []string{"ciphers", "cipherSuites", "cipher_suites", "ecdhCurves", "ecdh_curves", "signatureAlgorithms", "signature_algorithms"} {
		p.algorithms(tls.at(key))
	}
}

func protocolVersion(p *policyRecord, label, raw string) {
	v := strings.TrimPrefix(strings.ToUpper(raw), "TLS")
	v = strings.TrimPrefix(v, "V")
	v = strings.ReplaceAll(v, "_", ".")
	p.enum(label, v, "1.0", "1.1", "1.2", "1.3")
	if v == "1.0" || v == "1.1" {
		p.action("Review legacy TLS versions in the configuration")
	}
}

// Inspect only explicit TLS parameter blocks in an Envoy patch or bootstrap.
// The recursion bound keeps deeply nested configs from growing the stack.
func envoySettings(p *policyRecord, o policyFields, depth int) {
	if depth > 20 {
		return
	}
	for key, raw := range o {
		block, isBlock := raw.(map[string]any)
		switch key {
		case "tls_params", "tlsParams":
			if isBlock {
				tlsSettings(p, "Proxy", block)
			}
			continue
		case "common_tls_context", "commonTlsContext":
			if isBlock {
				p.note("Envoy TLS context", "Configured")
			}
		case "require_client_certificate", "requireClientCertificate":
			p.flag("Require client certificate", raw)
			continue
		}
		if isBlock {
			envoySettings(p, block, depth+1)
		}
		if items, ok := raw.([]any); ok {
			for _, item := range items {
				if child, ok := item.(map[string]any); ok {
					envoySettings(p, child, depth+1)
				}
			}
		}
	}
}

// Called only when ConfigMap inspection has been explicitly selected.
// Keys select supported formats. No file paths or arbitrary text are emitted.
func PolicyConfigRecords(cm *corev1.ConfigMap) []Record {
	out := extensionTrustRecords(cm)
	if cm.Name == "cilium-config" {
		p := newPolicyRecord("network", "configmap", cm.Namespace, cm.Name, "Cilium encryption")
		for _, field := range []string{"enable-ipsec", "enable-wireguard", "enable-encryption", "encrypt-node", "enable-ipsec-key-watcher", "enable-l7-proxy"} {
			p.flag(field, cm.Data[field])
		}
		p.Properties["Peer encryption"] = "Requires node evidence"
		out = append(out, p.Record)
	}
	if cm.Data["ssl-protocols"] != "" || cm.Data["ssl-ciphers"] != "" || cm.Data["ssl-ecdh-curve"] != "" {
		p := newPolicyRecord("network", "configmap", cm.Namespace, cm.Name, "NGINX TLS settings")
		for _, protocol := range strings.Fields(cm.Data["ssl-protocols"]) {
			protocolVersion(&p, "TLS protocols", protocol)
		}
		p.algorithms(cm.Data["ssl-ciphers"])
		p.algorithms(cm.Data["ssl-ecdh-curve"])
		p.flag("SSL redirect", cm.Data["ssl-redirect"])
		out = append(out, p.Record)
	}
	// Only inspect bounded, known configuration formats. Registry URLs,
	// account names, selector expressions and PEM data never enter these rows.
	files := 0
	for _, key := range slices.Sorted(maps.Keys(cm.Data)) {
		raw := cm.Data[key]
		if len(raw) == 0 {
			continue
		}
		envoy := slices.Contains([]string{"envoy.yaml", "envoy.yml", "envoy.json"}, key)
		if !envoy && !hasControlConfig(raw) {
			continue
		}
		files++
		if files > 8 || len(raw) > 128*1024 {
			p := newPolicyRecord("network", "configmap", cm.Namespace, cm.Name, "Configuration inspection")
			if !envoy {
				p.Domain = "control-plane"
			}
			p.Properties["Inspection"] = "Limit reached"
			p.action("Check configuration separately, inspection is limited to eight files and 128 KiB per file")
			out = append(out, p.Record)
			if files > 8 {
				break
			}
			continue
		}
		bytes, err := yaml.ToJSON([]byte(raw))
		if err != nil {
			continue
		}
		var data map[string]any
		if json.Unmarshal(bytes, &data) != nil {
			continue
		}
		o := policyFields(data)
		if row, ok := controlConfigRecord(cm, o); ok {
			out = append(out, row)
		} else if envoy {
			p := newPolicyRecord("network", "configmap", cm.Namespace, cm.Name, "Envoy bootstrap")
			envoySettings(&p, o, 0)
			if p.State == "configured" {
				out = append(out, p.Record)
			}
		}
	}
	return out
}

// A Service or named port identifies a potential path. It does not expose
// application handshakes or guarantee the destination's identity.
func ServiceRecords(s *corev1.Service) []Record {
	p := newPolicyRecord("network", "service", s.Namespace, s.Name, "Service transport")
	switch s.Spec.Type {
	case corev1.ServiceTypeLoadBalancer:
		p.note("Service", "LoadBalancer")
	case corev1.ServiceTypeExternalName:
		p.note("Service", "ExternalName")
	}
	for _, port := range s.Spec.Ports {
		names := []string{port.Name}
		if port.AppProtocol != nil {
			names = append(names, *port.AppProtocol)
		}
		for _, name := range names {
			for _, token := range strings.FieldsFunc(name, func(r rune) bool { return r == '-' || r == '/' }) {
				p.enum("Protocol hints", token, "http", "https", "tls", "mtls", "ssl", "grpc", "grpcs", "wss", "h2c", "kafka", "rabbitmq", "amqp", "amqps", "mqtt", "mqtts", "ldap", "ldaps", "ipsec", "wireguard", "openvpn")
			}
		}
	}
	if p.State != "configured" {
		return nil
	}
	p.Properties["Application transport"] = "Unverified"
	return []Record{p.Record}
}
