# Control plane inventory

Enable `scanner.extendedInventory` in Helm or pass `--extended-inventory`
with Kubernetes discovery. To inspect configuration documents separately,
enable `scanner.includeConfigMaps` or `--include-configmaps`. These options
use read-only Kubernetes lists. ConfigMap access exposes every value to the
scanner process in the selected scope. Restrict its permissions accordingly.

| Scope | API group and version | Resources |
| --- | --- | --- |
| Selected namespace or all namespaces | core/v1 | pods |
| Selected namespace or all namespaces, opt-in | core/v1 | configmaps |
| Cluster-wide installation only | admissionregistration.k8s.io/v1 | validatingwebhookconfigurations, mutatingwebhookconfigurations |
| Cluster-wide installation only | apiregistration.k8s.io/v1 | apiservices |

## Reading a finding

A `control-plane` Pod record identifies the Pod and container. A matching
executable, container or image name is a hint when the Pod is in
`kube-system`, carries the `tier=control-plane` label or has a mirror Pod
annotation. An application can use similar names. For managed clusters
with hidden components, use the provider's control plane evidence. A
missing Pod leaves the corresponding runtime settings unknown.

| Component | Evidence to review |
| --- | --- |
| [API server](https://kubernetes.io/docs/reference/command-line-tools-reference/kube-apiserver/) | TLS versions, cipher and curve hints, client CAs, proxy and kubelet certificates, verification bypasses, authentication and authorization references, service account signing, OIDC, etcd transports and provider file references |
| [etcd](https://etcd.io/docs/v3.6/op-guide/configuration/) | Client, peer and metrics schemes, peer and client certificate requirements, TLS versions, cipher and CA hints in arguments or selected literal environment variables |
| Scheduler and controller managers | Kubeconfig, delegated authentication, authorization, signer and TLS configuration references |
| [Kubelet](https://kubernetes.io/docs/reference/config-api/kubelet-config.v1beta1/) | Serving certificate bootstrap, rotation, CA references, client authentication, authorization and TLS configuration when visible |

A component may run outside Kubernetes. The adapter does not enter a
container, fetch the kubelet configuration endpoint or open referenced
files. It records allowlisted settings and references. Confirm the effective
configuration separately, especially when etcd uses a config file.

The optional ConfigMap reader recognizes single YAML or JSON documents for
[API server configuration](https://kubernetes.io/docs/reference/config-api/apiserver-config.v1/),
[kubeadm](https://kubernetes.io/docs/reference/config-api/kubeadm-config.v1beta4/),
[kube-scheduler](https://kubernetes.io/docs/reference/config-api/kube-scheduler-config.v1/)
and kubelet. The first eight candidate files per ConfigMap share the limit
with Envoy configuration. Each file must be at most 128 KiB. A document
could be a template. Confirm which file each component actually loads.

## Kubernetes object encryption and etcd

Three independent questions matter during review.

1. Does the API server configure TLS to etcd? Check client and peer
   connections separately, including any endpoint overrides.
2. Which [encryption providers](https://kubernetes.io/docs/tasks/administer-cluster/encrypt-data/)
   are active for the relevant resources? A provider file reference alone
   leaves this unknown. For an `EncryptionConfiguration` document the
   scanner summarizes first and additional providers across resource
   rules. Review selectors with `identity` first and verify re-encryption
   of older objects after key changes.
3. Is the underlying etcd disk encrypted? This remains unknown from both
   the Kubernetes provider document and TLS settings. Obtain independent
   backing-store evidence.

## Admission and aggregation

[Admission webhooks](https://kubernetes.io/docs/reference/access-authn-authz/extensible-admission-controllers/)
have one registration row per webhook. [API aggregation](https://kubernetes.io/docs/concepts/extend-kubernetes/api-extension/apiserver-aggregation/)
distinguishes local API groups from Services and flags explicitly disabled
peer verification. Check the Service namespace, name and port on each
remote registration. Omitted ports default to 443. Cluster registrations
keep their cluster scope, even when the Service has a namespace. A URL-only
webhook requires review with its operator.

Additional certificate rows describe the supplied CA bundles, including
the client and front proxy CAs from
`kube-system/extension-apiserver-authentication` when ConfigMap inspection
is enabled. Review certificate parsing errors independently from the
registration. A CA bundle provides no evidence about the live certificate,
negotiated algorithms, trusted identity or FIPS module validation. The
registration reader never connects to a webhook URL or named Service.
It stops after 256 webhook entries or once collected rows reach 512
before the next entry, recording an action for skipped entries.

The report retains resource identity, validated Service references, fixed
settings, canonical algorithm labels, actions and [redacted public
certificate metadata](pki-identity.md). Report exports and persisted scan
history use these same findings. Raw flags, paths, URLs, tokens, private keys,
provider secrets and policy bodies are excluded. Treat cluster and Service
identifiers as operational data when sharing reports.
