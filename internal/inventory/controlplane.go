package inventory

import (
	"path"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
)

// Component names, image names and labels are hints. They do not prove a
// binary or its identity. Do not equate arbitrary application etcd deployments
// with the Kubernetes backing store.
func controlComponent(pod *corev1.Pod, c *corev1.Container) string {
	candidates := []string{c.Name}
	if len(c.Command) > 0 {
		candidates = append(candidates, path.Base(c.Command[0]))
	}
	image, _, _ := strings.Cut(c.Image, "@")
	image, _, _ = strings.Cut(path.Base(image), ":")
	candidates = append(candidates, image)
	for _, candidate := range candidates {
		switch candidate {
		case "kube-apiserver", "kube-scheduler", "kube-controller-manager", "cloud-controller-manager", "etcd", "kubelet":
			if pod.Namespace == "kube-system" || pod.Labels["tier"] == "control-plane" || pod.Annotations["kubernetes.io/config.mirror"] != "" {
				return candidate
			}
		}
	}
	return ""
}

// ControlPlaneRecords uses the existing Pod list. Check the manifest only,
// never a process namespace, static pod directory, mounted Secret or URL.
func ControlPlaneRecords(pod *corev1.Pod) []Record {
	var rows []Record
	for i := range pod.Spec.Containers {
		c := &pod.Spec.Containers[i]
		component := controlComponent(pod, c)
		if component == "" {
			continue
		}
		p := newPolicyRecord("control-plane", "pod", pod.Namespace, pod.Name, c.Name)
		p.Properties["Control plane component"] = component
		p.Properties["Identification"] = "Pod metadata or executable hint"
		p.Properties["Runtime TLS"] = "Unconfirmed"
		// Reuse the workload allowlist for common TLS, token, OIDC, etcd and
		// kubelet switches. Additional settings below are component-specific.
		inspectContainerConfig(&p.Record, c, nil)
		switch component {
		case "kube-apiserver":
			p.Properties["Kubernetes object encryption"] = "Unknown"
			if p.Properties["encryption-provider-config"] != "" {
				p.Properties["Kubernetes object encryption"] = "Provider file referenced"
			}
			p.Properties["etcd disk encryption"] = "Unknown"
		case "etcd":
			p.Properties["etcd disk encryption"] = "Unknown"
		}
		tokens := slices.Concat(c.Command, c.Args)
		for i, tok := range tokens {
			if tok == "--" {
				break
			}
			if !strings.HasPrefix(tok, "--") {
				continue
			}
			name, value, explicit := strings.Cut(tok[2:], "=")
			if !explicit && i+1 < len(tokens) && !strings.HasPrefix(tokens[i+1], "-") {
				value, explicit = tokens[i+1], true
			}
			controlFlag(&p, component, name, value, explicit)
		}
		if component == "etcd" {
			for _, env := range c.Env {
				if env.ValueFrom != nil || !strings.HasPrefix(env.Name, "ETCD_") {
					continue
				}
				flag := strings.ToLower(strings.ReplaceAll(strings.TrimPrefix(env.Name, "ETCD_"), "_", "-"))
				switch flag {
				case "cert-file", "trusted-ca-file", "peer-cert-file", "peer-trusted-ca-file", "cipher-suites", "tls-min-version", "tls-max-version":
					facts := map[string]string{}
					inspectWorkloadFlag(&p.Record, facts, flag, env.Value, true)
					for key, val := range facts {
						p.note(key, val)
					}
				case "config-file", "auto-tls", "peer-auto-tls", "client-cert-auth", "peer-client-cert-auth", "listen-client-urls", "listen-peer-urls", "advertise-client-urls", "initial-advertise-peer-urls", "listen-metrics-urls":
					controlFlag(&p, component, flag, env.Value, true)
				}
			}
			if p.Properties["config-file"] != "" {
				p.action("Check the referenced etcd configuration file for effective settings")
			}

			slices.Sort(p.Algorithms)
			p.Algorithms = slices.Compact(p.Algorithms)
		}
		rows = append(rows, p.Record)
	}
	return rows
}

func controlFlag(p *policyRecord, component, key, value string, explicit bool) {
	switch key {
	case "authentication-kubeconfig", "authorization-kubeconfig", "kubeconfig", "bootstrap-kubeconfig", "config",
		"requestheader-client-ca-file", "proxy-client-cert-file", "authorization-config", "authorization-webhook-config-file",
		"admission-control-config-file", "token-auth-file", "service-account-signing-endpoint", "service-account-private-key-file",
		"cluster-signing-cert-file", "cluster-signing-kube-apiserver-client-cert-file", "cluster-signing-kubelet-serving-cert-file",
		"cluster-signing-kube-apiserver-client-kubelet-cert-file", "cluster-signing-legacy-unknown-cert-file", "root-ca-file",
		"tls-sni-cert-key", "config-file", "audit-webhook-config-file":
		if value != "" {
			p.note(key, "referenced")
		}
	case "use-service-account-credentials", "anonymous-auth", "authentication-token-webhook", "rotate-certificates", "rotate-server-certificates",
		"encryption-provider-config-automatic-reload", "auto-tls", "peer-auto-tls", "peer-client-cert-auth", "client-cert-auth":
		if !explicit {
			value = "true"
		}
		p.flag(key, value)
		if key == "anonymous-auth" && value == "true" {
			p.action("Review which unauthenticated requests are authorized")
		}
	case "authorization-mode":
		for _, mode := range strings.Split(value, ",") {
			p.enum("Authorization mode", mode, "Node", "Webhook", "RBAC", "ABAC", "AlwaysAllow", "AlwaysDeny")
			if mode == "AlwaysAllow" {
				p.action("Review unconditional authorization on the control plane component")
			}
		}
	case "listen-client-urls", "listen-peer-urls", "advertise-client-urls", "initial-advertise-peer-urls", "listen-metrics-urls":
		if component == "etcd" {
			recordTransport(p, key, value)
		}
	case "etcd-servers-overrides":
		if component == "kube-apiserver" {
			for _, entry := range strings.Split(value, ",") {
				_, servers, ok := strings.Cut(entry, "#")
				if ok {
					recordTransport(p, "etcd override", strings.ReplaceAll(servers, ";", ","))
				}
			}
		}
	}
}

func recordTransport(p *policyRecord, label, addresses string) {
	for endpoint := range strings.SplitSeq(addresses, ",") {
		scheme, _, ok := strings.Cut(strings.TrimSpace(endpoint), "://")
		if !ok {
			continue
		}
		p.enum(label, scheme, "HTTP", "HTTPS", "unix", "unixs")
		if strings.EqualFold(scheme, "http") {
			p.action("Review plaintext etcd listeners and clients, including the peer and metrics paths")
		}
	}
}

// Configuration documents might be examples or unused templates. Keep their
// evidence separate from Pod arguments and confirmed runtime observations.
func hasControlConfig(raw string) bool {
	for _, kind := range []string{"EncryptionConfiguration", "AuthenticationConfiguration", "AuthorizationConfiguration", "AdmissionConfiguration", "ClusterConfiguration", "KubeletConfiguration", "KubeSchedulerConfiguration"} {
		if strings.Contains(raw, kind) {
			return true
		}
	}
	return false
}

func controlConfigRecord(cm *corev1.ConfigMap, o policyFields) (Record, bool) {
	kind, version := o.text("kind"), o.text("apiVersion")
	p := newPolicyRecord("control-plane", "configmap", cm.Namespace, cm.Name, "")
	switch version {
	case "apiserver.config.k8s.io/v1", "apiserver.config.k8s.io/v1beta1", "apiserver.config.k8s.io/v1alpha1":
		switch kind {
		case "EncryptionConfiguration":
			return apiserverEncryption(cm, o), true
		case "AuthenticationConfiguration":
			p.count("JWT authenticators", len(o.list("jwt")))
			o.each("jwt", func(j policyFields) {
				if j.text("issuer.certificateAuthority") != "" {
					p.note("Issuer CA", "Provided")
				}
				if j.text("issuer.discoveryURL") != "" {
					p.note("Discovery URL", "Configured")
				}
			})
			p.flag("Anonymous authentication", o.at("anonymous.enabled"))
		case "AuthorizationConfiguration":
			o.each("authorizers", func(a policyFields) {
				p.enum("Authorizer", a.text("type"), "Webhook", "Node", "RBAC", "AlwaysAllow", "AlwaysDeny", "ABAC")
				p.enum("Webhook connection", a.text("webhook.connectionInfo.type"), "KubeConfigFile", "InClusterConfig")
			})
		case "AdmissionConfiguration":
			p.count("Configured plugins", len(o.list("plugins")))
			o.each("plugins", func(a policyFields) {
				p.enum("Admission webhook", a.text("name"), "ValidatingAdmissionWebhook", "MutatingAdmissionWebhook")
			})
		default:
			return Record{}, false
		}
	case "kubelet.config.k8s.io/v1beta1":
		if kind != "KubeletConfiguration" {
			return Record{}, false
		}
		p.flag("Anonymous authentication", o.at("authentication.anonymous.enabled"))
		p.flag("Webhook authentication", o.at("authentication.webhook.enabled"))
		p.enum("Authorization mode", o.text("authorization.mode"), "AlwaysAllow", "Webhook")
		if o.text("authentication.x509.clientCAFile") != "" {
			p.note("Client CA", "Referenced")
		}
		if o.text("tlsCertFile") != "" {
			p.note("Serving certificate", "Referenced")
		}
		p.flag("Certificate rotation", o.at("rotateCertificates"))
		p.flag("Serving certificate bootstrap", o.at("serverTLSBootstrap"))
		if text := o.text("tlsMinVersion"); text != "" {
			name := map[string]string{"VersionTLS10": "1.0", "VersionTLS11": "1.1", "VersionTLS12": "1.2", "VersionTLS13": "1.3"}[text]
			protocolVersion(&p, "TLS minimum", name)
		}
		p.algorithms(o.at("tlsCipherSuites"))
		if p.Properties["Authorization mode"] == "AlwaysAllow" {
			p.action("Review kubelet authorization and require authenticated clients")
		}
	case "kubescheduler.config.k8s.io/v1":
		if kind != "KubeSchedulerConfiguration" {
			return Record{}, false
		}
		if o.text("clientConnection.kubeconfig") != "" {
			p.note("Kubernetes API client", "Kubeconfig reference")
		}
	case "kubeadm.k8s.io/v1beta3", "kubeadm.k8s.io/v1beta4":
		if kind != "ClusterConfiguration" {
			return Record{}, false
		}
		p.enum("Requested PKI keys", o.text("encryptionAlgorithm"), "RSA-2048", "RSA-3072", "RSA-4096", "ECDSA-P256", "ECDSA-P384")
		p.algorithms(p.Properties["Requested PKI keys"])
		if o.object("etcd.local") != nil {
			p.note("etcd deployment", "Local")
		}
		if o.object("etcd.external") != nil {
			p.note("etcd deployment", "External")
			if o.text("etcd.external.caFile") != "" {
				p.note("External etcd CA", "Referenced")
			}
			if o.text("etcd.external.certFile") != "" {
				p.note("External etcd client certificate", "Referenced")
			}
			for _, e := range o.list("etcd.external.endpoints") {
				if endpoint, ok := e.(string); ok {
					recordTransport(&p, "External etcd transport", endpoint)
				}
			}
		}
	default:
		return Record{}, false
	}
	p.Component = kind
	p.Properties["Activation"] = "Unconfirmed"
	return p.Record, true
}

// EncryptionConfiguration can contain multiple resource selectors. A provider
// appearing after the first one can be present for decryption during rotation.
// No key names, contents, endpoints or selector strings enter the report.
func apiserverEncryption(cm *corev1.ConfigMap, o policyFields) Record {
	p := newPolicyRecord("control-plane", "configmap", cm.Namespace, cm.Name, "API storage encryption")
	p.count("Resource rule count", len(o.list("resources")))
	o.each("resources", func(rule policyFields) {
		for i, raw := range rule.list("providers") {
			item, _ := raw.(map[string]any)
			for _, name := range []string{"kms", "identity", "aescbc", "aesgcm", "secretbox"} {
				v, ok := item[name].(map[string]any)
				if !ok {
					continue
				}
				if i == 0 {
					p.note("First providers", name)
				} else {
					p.note("Additional providers", name)
				}
				switch name {
				case "kms":
					p.enum("KMS API", policyFields(v).text("apiVersion"), "v1", "v2")
					p.note("KMS envelope encryption", "Provider configured")
				case "identity":
					if i == 0 {
						p.action("Check resource selectors with identity first, which can write unencrypted data")
					}
				case "aescbc", "aesgcm":
					p.algorithms(name)
				}
			}
		}
	})
	p.Properties["etcd disk encryption"] = "Unknown"
	p.Properties["Use by API server"] = "Unconfirmed"
	p.action("Verify the active API server configuration, key rotation and re-encryption of existing etcd data")
	return p.Record
}
