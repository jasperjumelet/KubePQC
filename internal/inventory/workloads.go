package inventory

import (
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/validation"
)

// WorkloadSources omits pods because discovery already lists them. Cluster
// resources must never be requested for a namespace-scoped installation.
func WorkloadSources() []Source {
	sources := []Source{
		{Version: "v1", Resource: "nodes", Cluster: true, Inspect: nodeRecords},
		{Version: "v1", Resource: "namespaces", Cluster: true, Inspect: namespaceRecords},
	}
	for _, v := range []struct{ group, kind string }{
		{"", "replicationcontroller"}, {"apps", "deployment"}, {"apps", "replicaset"},
		{"apps", "statefulset"}, {"apps", "daemonset"}, {"batch", "job"}, {"batch", "cronjob"},
	} {
		sources = append(sources, Source{Group: v.group, Version: "v1", Resource: v.kind + "s", Inspect: func(obj *unstructured.Unstructured) []Record {
			return templateRecords(obj, v.kind)
		}})
	}
	return sources
}

func namespaceRecords(obj *unstructured.Unstructured) []Record {
	// Include the namespace itself in its filter, even without any workloads.
	r := Record{Domain: "workloads", Kind: "namespace", Namespace: obj.GetName(), Name: obj.GetName(), State: "inventory", Properties: map[string]string{}}
	labels := obj.GetLabels()
	for key, title := range map[string]string{
		"istio-injection": "Istio injection", "istio.io/dataplane-mode": "Istio dataplane",
		"kuma.io/sidecar-injection": "Kuma injection", "linkerd.io/inject": "Linkerd injection",
	} {
		value := labels[key]
		if key == "linkerd.io/inject" {
			value = obj.GetAnnotations()[key]
		}
		switch value {
		case "enabled", "disabled", "ambient", "ingress", "enrolled", "true", "false":
			r.Properties[title] = value
			r.State = "configured"
		}
	}
	if _, ok := labels["istio.io/rev"]; ok {
		r.Properties["Istio revision"] = "label present"
		r.State = "configured"
	}
	return []Record{r}
}

var (
	versionToken = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9.+_~-]{0,119}$")
	osImageToken = regexp.MustCompile("^([A-Za-z0-9][A-Za-z0-9 .()+_~-]*)(GNU/Linux)?[A-Za-z0-9 .()+_~-]*$")
	imageLeaf    = regexp.MustCompile("^[a-z0-9][a-z0-9._-]{0,127}$")
	imageDigest  = regexp.MustCompile("(^|@)(sha256:[a-f0-9]{64})$")
)

func nodeRecords(obj *unstructured.Unstructured) []Record {
	p := map[string]string{"Role labels": "Unspecified", "Host cryptography": "Requires host evidence"}
	labels := obj.GetLabels()
	var roles []string
	for _, role := range []string{"control-plane", "master", "worker"} {
		_, set := labels["node-role.kubernetes.io/"+role]
		if set || labels["kubernetes.io/role"] == role {
			roles = append(roles, role)
		}
	}
	if len(roles) > 0 {
		p["Role labels"] = strings.Join(roles, ", ")
	}
	for field, title := range map[string]string{
		"operatingSystem": "OS", "osImage": "OS image", "kernelVersion": "Kernel version",
		"architecture": "Architecture", "kubeletVersion": "Kubelet", "containerRuntimeVersion": "Runtime",
	} {
		value, _, _ := unstructured.NestedString(obj.Object, "status", "nodeInfo", field)
		switch field {
		case "osImage":
			if len(value) <= 120 && osImageToken.MatchString(value) {
				p[title] = value
			}
		case "containerRuntimeVersion":
			name, version, _ := strings.Cut(value, "://")
			if versionToken.MatchString(name) && versionToken.MatchString(version) {
				p[title] = name + " " + version
			}
		default:
			if versionToken.MatchString(value) {
				p[title] = value
			}
		}
	}
	return []Record{{Domain: "nodes", Kind: "node", Name: obj.GetName(), State: "inventory", Properties: p}}
}

func templateRecords(obj *unstructured.Unstructured, kind string) []Record {
	path := []string{"spec", "template", "spec"}
	if kind == "cronjob" {
		path = []string{"spec", "jobTemplate", "spec", "template", "spec"}
	}
	raw, _, _ := unstructured.NestedFieldNoCopy(obj.Object, path...)
	fields, _ := raw.(map[string]any)
	var spec corev1.PodSpec
	if fields == nil || runtime.DefaultUnstructuredConverter.FromUnstructured(fields, &spec) != nil {
		spec = corev1.PodSpec{}
	}
	base := workloadRecord(kind, obj.GetNamespace(), obj.GetName(), obj.GetOwnerReferences())
	return containerRecords(base, &spec, nil)
}

func workloadRecord(kind, ns, name string, owners []metav1.OwnerReference) Record {
	r := Record{Domain: "workloads", Kind: kind, Namespace: ns, Name: name, State: "inventory", Properties: map[string]string{}}
	for _, owner := range owners {
		if owner.Controller != nil && *owner.Controller && versionToken.MatchString(owner.Kind) && len(validation.IsDNS1123Subdomain(owner.Name)) == 0 {
			r.Properties["Controller"] = owner.Kind + " " + owner.Name
			break
		}
	}
	return r
}

// PodRecords represents each actual container separately from its controller
// template. No template inherits observed runtime status from a different pod.
func PodRecords(pod *corev1.Pod) []Record {
	base := workloadRecord("pod", pod.Namespace, pod.Name, pod.OwnerReferences)
	if len(validation.IsDNS1123Subdomain(pod.Spec.NodeName)) == 0 {
		base.Properties["Node"] = pod.Spec.NodeName
	}
	switch pod.Status.Phase {
	case corev1.PodPending, corev1.PodRunning, corev1.PodSucceeded, corev1.PodFailed, corev1.PodUnknown:
		base.Properties["Pod phase"] = string(pod.Status.Phase)
	}
	status := map[string]*corev1.ContainerStatus{}
	for _, group := range [][]corev1.ContainerStatus{pod.Status.ContainerStatuses, pod.Status.InitContainerStatuses, pod.Status.EphemeralContainerStatuses} {
		for i := range group {
			status[group[i].Name] = &group[i]
		}
	}
	return containerRecords(base, &pod.Spec, status)
}

func containerRecords(base Record, spec *corev1.PodSpec, status map[string]*corev1.ContainerStatus) []Record {
	var rows []Record
	if len(validation.IsDNS1123Subdomain(spec.ServiceAccountName)) == 0 {
		base.Properties["Service account"] = spec.ServiceAccountName
	}
	if spec.HostNetwork {
		base.Properties["Host network"] = "enabled"
	}
	volumes := make(map[string]*corev1.Volume, len(spec.Volumes))
	for i := range spec.Volumes {
		volumes[spec.Volumes[i].Name] = &spec.Volumes[i]
	}
	add := func(c *corev1.Container, role string) {
		r := base
		r.Component = c.Name
		r.Properties = maps.Clone(base.Properties)
		r.Properties["Container type"] = role
		inspectImage(&r, c.Image)
		if s, ok := status[c.Name]; ok {
			if match := imageDigest.FindStringSubmatch(s.ImageID); match != nil {
				r.Properties["Runtime image digest"] = match[2]
			}
			switch {
			case s.State.Running != nil:
				r.Properties["Container status"] = "running"
			case s.State.Terminated != nil:
				r.Properties["Container status"] = "terminated"
			case s.State.Waiting != nil:
				r.Properties["Container status"] = "waiting"
			}
		}
		inspectContainerConfig(&r, c, volumes)
		rows = append(rows, r)
	}
	for i := range spec.Containers {
		add(&spec.Containers[i], "regular")
	}
	for i := range spec.InitContainers {
		c := &spec.InitContainers[i]
		role := "init"
		if c.RestartPolicy != nil && *c.RestartPolicy == corev1.ContainerRestartPolicyAlways {
			role = "native sidecar"
		}
		add(c, role)
	}
	for i := range spec.EphemeralContainers {
		add((*corev1.Container)(&spec.EphemeralContainers[i].EphemeralContainerCommon), "ephemeral")
	}
	if len(rows) == 0 {
		base.Properties["Container inventory"] = "Unavailable"
		base.Actions = []string{"Check the Pod or workload template for missing or unreadable containers"}
		return []Record{base}
	}
	return rows
}

// Match exact container or image names only. A matching name cannot prove
// which binary is running, its version, or that it handles any traffic.
var agentHints = map[string]string{
	"kube-apiserver": "Kubernetes API server", "kube-scheduler": "Kubernetes scheduler",
	"kube-controller-manager": "Kubernetes controller manager", "kube-proxy": "Kubernetes proxy",
	"etcd": "etcd", "istio-proxy": "Istio proxy", "proxyv2": "Istio proxy", "istiod": "Istio control plane",
	"linkerd-proxy": "Linkerd proxy", "linkerd-identity": "Linkerd identity",
	"envoy": "Envoy", "envoy-gateway": "Envoy Gateway", "nginx": "NGINX", "nginx-ingress-controller": "NGINX Ingress",
	"traefik": "Traefik", "haproxy": "HAProxy", "kuma-dp": "Kuma data plane", "consul-dataplane": "Consul dataplane",
	"cilium": "Cilium", "cilium-agent": "Cilium agent", "cilium-envoy": "Cilium Envoy", "calico-node": "Calico",
	"kube-flannel": "Flannel", "flannel": "Flannel", "antrea-agent": "Antrea", "aws-node": "AWS VPC CNI",
	"csi-node-driver-registrar": "CSI registration", "node-driver-registrar": "CSI registration",
	"csi-provisioner": "CSI provisioning", "csi-attacher": "CSI attachment", "csi-snapshotter": "CSI snapshots",
	"spire-agent": "SPIRE agent", "spire-server": "SPIRE server", "vault": "Vault", "cert-manager-controller": "cert-manager",
	"postgres": "PostgreSQL", "mysql": "MySQL", "kafka": "Kafka", "rabbitmq": "RabbitMQ",
}

func inspectImage(r *Record, ref string) {
	if match := imageDigest.FindStringSubmatch(ref); match != nil && match[1] == "@" {
		r.Properties["Pinned image digest"] = match[2]
	}
	leaf := ""
	// Do not export the registry, repository path, tag or arbitrary URI.
	if !strings.Contains(ref, "://") && !strings.HasPrefix(ref, "/") && (!strings.Contains(ref, "@") || r.Properties["Pinned image digest"] != "") {
		untagged, _, _ := strings.Cut(ref, "@")
		candidate, _, _ := strings.Cut(untagged[strings.LastIndexByte(untagged, '/')+1:], ":")
		if imageLeaf.MatchString(candidate) {
			leaf = candidate
			r.Properties["Image name"] = leaf
		}
	}
	for _, token := range []string{r.Component, leaf} {
		if hint, ok := agentHints[token]; ok {
			r.Properties["Component hint"] = hint
			break
		}
	}
}

func inspectContainerConfig(r *Record, c *corev1.Container, volumes map[string]*corev1.Volume) {
	facts := map[string]string{}
	for _, probe := range []*corev1.Probe{c.ReadinessProbe, c.LivenessProbe, c.StartupProbe} {
		if probe != nil && probe.HTTPGet != nil && probe.HTTPGet.Scheme == corev1.URISchemeHTTPS {
			facts["Health check"] = "HTTPS configured"
		}
	}
	for _, mount := range c.VolumeMounts {
		v := volumes[mount.Name]
		if v == nil {
			continue
		}
		if v.CSI != nil {
			facts["CSI volume"] = "mount configured"
			switch v.CSI.Driver {
			case "csi.spiffe.io", "csi-driver-spiffe", "spiffe.csi.cert-manager.io":
				facts["SPIFFE CSI driver"] = "referenced"
			case "secrets-store.csi.k8s.io":
				facts["Secrets Store CSI driver"] = "referenced"
			}
		}
		if v.Projected != nil {
			for _, src := range v.Projected.Sources {
				switch {
				case src.ServiceAccountToken != nil:
					facts["Service account token"] = "projected"
				case src.PodCertificate != nil:
					facts["Pod certificate"] = "projected"
				case src.ClusterTrustBundle != nil:
					facts["Cluster trust bundle"] = "projected"
				}
			}
		}
	}
	for _, env := range c.Env {
		inspectApplicationEnvironment(r, facts, env)
	}
flags:
	for _, tokens := range [][]string{c.Command, c.Args} {
		for i, tok := range tokens {
			if tok == "--" {
				break flags
			}
			if !strings.HasPrefix(tok, "--") {
				continue
			}
			key, value, hasValue := strings.Cut(tok[2:], "=")
			if !hasValue && i+1 < len(tokens) && !strings.HasPrefix(tokens[i+1], "-") {
				value, hasValue = tokens[i+1], true
			}
			inspectWorkloadFlag(r, facts, key, value, hasValue)
		}
	}
	if len(facts) > 0 {
		r.State = "configured"
		maps.Copy(r.Properties, facts)
	}
	if facts["Node.js peer verification"] == "Disabled" || facts["Vault skip verification"] == "true" {
		r.Actions = append(r.Actions, "Review the application TLS verification bypass and configure trusted issuers")
	}
	if mode := facts["PostgreSQL TLS mode"]; mode == "disable" || mode == "allow" || mode == "prefer" {
		r.Actions = append(r.Actions, "Confirm the database connection policy and require verified TLS for remote traffic")
	}
	if mode := facts["Kafka security protocol"]; mode == "PLAINTEXT" || mode == "SASL_PLAINTEXT" {
		r.Actions = append(r.Actions, "Review the configured plaintext Kafka transport and check for end-to-end TLS")
	}
	if facts["kubelet-insecure-tls"] == "true" {
		r.Actions = append(r.Actions, "Review the configured kubelet TLS verification bypass and confirm the trusted CA")
	}
	if facts["etcd HTTP endpoint"] != "" {
		r.Actions = append(r.Actions, "Confirm whether API server connections to etcd use the configured plaintext endpoint")
	}
	if min := facts["Minimum TLS version"]; min == "TLS 1.0" || min == "TLS 1.1" {
		r.Actions = append(r.Actions, "Check compatibility before raising the configured minimum TLS version")
	}
	slices.Sort(r.Algorithms)
	r.Algorithms = slices.Compact(r.Algorithms)
}

func setBoolFlag(facts map[string]string, label, value string) {
	if b, err := strconv.ParseBool(value); err == nil {
		facts[label] = strconv.FormatBool(b)
	}
}

// Return fixed labels, bounded canonical algorithms and explicit booleans.
// Never serialize arbitrary arguments, environment values or file paths.
func inspectWorkloadFlag(r *Record, facts map[string]string, key, value string, hasValue bool) {
	switch key {
	case "encryption-algorithm", "key-wrap-algorithm", "key-agreement-algorithm", "jwt-algorithm", "hash-algorithm", "kdf-algorithm":
		configuredApplicationAlgorithm(r, facts, value)
	case "kms-provider", "crypto-provider", "openssl-provider", "tls-provider":
		providerHint(facts, value)
	case "tls-cipher-suites", "tls-curve-preferences", "tls-curves", "cipher-suites", "tls-signature-algorithms", "oidc-signing-algs":
		if value != "" && len(value) <= 4096 {
			if key == "oidc-signing-algs" {
				facts["OIDC signing algorithms"] = "configured"
			} else {
				facts["TLS parameters"] = "configured"
			}
			r.Algorithms = append(r.Algorithms, Algorithms(value)...)
		}
	case "tls-min-version", "tls-max-version":
		var version string
		switch strings.ToLower(value) {
		case "versiontls10", "tls1.0", "tlsv1.0", "1.0":
			version = "TLS 1.0"
		case "versiontls11", "tls1.1", "tlsv1.1", "1.1":
			version = "TLS 1.1"
		case "versiontls12", "tls1.2", "tlsv1.2", "1.2":
			version = "TLS 1.2"
		case "versiontls13", "tls1.3", "tlsv1.3", "1.3":
			version = "TLS 1.3"
		default:
			return
		}
		if key == "tls-min-version" {
			facts["Minimum TLS version"] = version
		} else {
			facts["Maximum TLS version"] = version
		}
	case "kubelet-insecure-tls", "enable-wireguard", "enable-ipsec", "enable-node-encryption", "client-cert-auth", "peer-client-cert-auth":
		// A bare boolean enables the option. An explicit empty value is invalid.
		if !hasValue {
			value = "true"
		}
		setBoolFlag(facts, key, value)
	case "etcd-servers":
		for endpoint := range strings.SplitSeq(value, ",") {
			if strings.HasPrefix(endpoint, "https://") {
				facts["etcd HTTPS endpoint"] = "configured"
			}
			if strings.HasPrefix(endpoint, "http://") {
				facts["etcd HTTP endpoint"] = "configured"
			}
		}
	case "tls-cert-file", "cert-file", "client-ca-file", "trusted-ca-file", "peer-trusted-ca-file", "peer-cert-file",
		"etcd-cafile", "etcd-certfile", "kubelet-certificate-authority", "kubelet-client-certificate", "encryption-provider-config",
		"service-account-signing-key-file", "service-account-key-file", "oidc-issuer-url", "oidc-ca-file", "authentication-config",
		"authentication-token-webhook-config-file", "service-account-issuer":
		if value != "" {
			facts[key] = "referenced"
		}
	}
}

// Only recognize explicit settings. Do not resolve envFrom, Secret or
// ConfigMap values, inspect connection strings, or tokenize arbitrary text.
func inspectApplicationEnvironment(r *Record, facts map[string]string, env corev1.EnvVar) {
	switch env.Name {
	case "OPENSSL_CONF":
		facts["OpenSSL configuration"] = "environment reference"
	case "OPENSSL_MODULES":
		facts["OpenSSL provider path"] = "environment reference"
	case "SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE", "NODE_EXTRA_CA_CERTS", "PGSSLROOTCERT", "VAULT_CACERT", "GRPC_DEFAULT_SSL_ROOTS_FILE_PATH":
		facts["CA bundle"] = "environment reference"
	case "SERVER_SSL_KEY_STORE", "SERVER_SSL_TRUST_STORE", "KAFKA_SSL_TRUSTSTORE_LOCATION", "KAFKA_SSL_KEYSTORE_LOCATION":
		facts["Key or trust store"] = "environment reference"
	case "PGSSLCERT", "VAULT_CLIENT_CERT":
		facts["Client certificate"] = "environment reference"
	case "SPIFFE_ENDPOINT_SOCKET":
		facts["SPIFFE workload API"] = "environment reference"
	case "AWS_KMS_KEY_ID", "AZURE_KEY_VAULT_KEY_ID", "GOOGLE_KMS_KEY_NAME", "KMS_KEY_ID":
		facts["KMS key"] = "environment reference"
	case "DATA_ENCRYPTION_KEY_ID", "DEK_ID":
		facts["Data encryption key"] = "environment reference"
	case "KEY_ENCRYPTION_KEY_ID", "KEK_ID":
		facts["Key encryption key"] = "environment reference"
	}
	if env.ValueFrom != nil || len(env.Value) > 256 {
		return
	}
	v := env.Value
	switch env.Name {
	case "FELIX_WIREGUARDENABLED":
		setBoolFlag(facts, "Calico WireGuard", v)
	case "ENVELOPE_ENCRYPTION_ENABLED":
		setBoolFlag(facts, "Envelope encryption", v)
	case "SERVER_SSL_ENABLED":
		setBoolFlag(facts, "Application server TLS", v)
	case "VAULT_SKIP_VERIFY":
		setBoolFlag(facts, "Vault skip verification", v)
	case "NODE_TLS_REJECT_UNAUTHORIZED":
		if v == "0" {
			facts["Node.js peer verification"] = "Disabled"
		}
	case "PGSSLMODE":
		switch v {
		case "disable", "allow", "prefer", "require", "verify-ca", "verify-full":
			facts["PostgreSQL TLS mode"] = v
		}
	case "KAFKA_SECURITY_PROTOCOL", "KAFKA_CFG_SECURITY_PROTOCOL":
		switch v {
		case "SSL", "SASL_SSL", "PLAINTEXT", "SASL_PLAINTEXT":
			facts["Kafka security protocol"] = v
		}
	case "ENCRYPTION_ALGORITHM", "KEY_WRAP_ALGORITHM", "KEY_AGREEMENT_ALGORITHM", "JWT_ALGORITHM", "HASH_ALGORITHM", "KDF_ALGORITHM", "TLS_GROUP", "TLS_CIPHER_SUITE":
		configuredApplicationAlgorithm(r, facts, v)
	case "KMS_PROVIDER", "CRYPTO_PROVIDER", "OPENSSL_PROVIDER", "TLS_PROVIDER":
		providerHint(facts, v)
	}
}

func providerHint(facts map[string]string, value string) {
	if len(value) > 64 {
		return
	}
	name := strings.ToLower(value)
	switch name {
	case "default", "legacy", "fips", "oqsprovider", "openssl", "boringssl", "libressl", "gnutls", "bouncycastle", "pkcs11", "aws-kms", "azure-key-vault", "gcp-kms", "vault":
		providers := []string{name}
		if recorded := facts["Provider hint"]; recorded != "" {
			providers = append(providers, strings.Split(recorded, ", ")...)
		}
		slices.Sort(providers)
		facts["Provider hint"] = strings.Join(slices.Compact(providers), ", ")
	}
}

var appAlgorithm = regexp.MustCompile(`(?i)^(?:` +
	`aes[-_]?(?:128|192|256)(?:[-_](?:gcm|cbc|ctr|kw))?|chacha20-poly1305|` +
	`rsa[-_]?(?:oaep|pss)(?:[-_]256)?|(?:rs|es|ps|hs)(?:256|384|512)|eddsa|ecdh(?:-es)?|` +
	`(?:x25519|secp256r1|secp384r1)?ml[-_]?kem[-_]?(?:512|768|1024)|ml[-_]?dsa[-_]?(?:44|65|87)|` +
	`slh[-_]?dsa(?:[-_](?:shake|sha2)[-_](?:128|192|256)[sf])?|` +
	`tls_(?:aes_128_gcm_sha256|aes_256_gcm_sha384|chacha20_poly1305_sha256)|` +
	`bcrypt|scrypt|argon2(?:id|i|d)?|pbkdf2|hkdf|(?:(?:pbkdf2[-_]hmac|hkdf|hmac)[-_])?sha[-_]?(?:1|224|256|384|512)|sha3[-_](?:224|256|384|512))$`)

var joseKeyWrap = regexp.MustCompile(`^(ECDH-ES\+)?A(128|192|256)KW$`)

func configuredApplicationAlgorithm(r *Record, facts map[string]string, value string) {
	if len(value) > 64 {
		return
	}
	if m := joseKeyWrap.FindStringSubmatch(value); m != nil {
		facts["Key wrapping"] = "AES-KW"
		value = m[1] + "AES-" + m[2]
	} else if !appAlgorithm.MatchString(value) {
		return
	}
	facts["Application algorithms"] = "explicit settings"
	r.Algorithms = append(r.Algorithms, Algorithms(value)...)
}
