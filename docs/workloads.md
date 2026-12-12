# Workload and SSH inventory

Start with the namespace where your team owns the workloads. A workload
template describes intent. Compare it with the Pods as well as the
[image BOMs](bom-import.md) for the actual builds. After a rotation, check
the [certificate worklist](certificate-review.md) and verify the serving
path with a representative client.

The following Helm values enable the workload inventory in the release
namespace. The mesh and SSH settings are independent opt-ins.

```yaml
scanner:
  workloads: true
  meshPolicies: true
  sshInventory: true
  includeSecrets: false
```

For CLI discovery use `--discover --workloads --include-secrets=false`
with the intended namespace. Add `--mesh-policies` or `--ssh-inventory` as needed.
See the [Helm documentation](../charts/kubepqc/README.md) for cluster-wide
scope and TLS Secret permissions.

## Access and boundaries

| Switch | API group and version | Resources | Verb |
| --- | --- | --- | --- |
| Existing Kubernetes discovery | core/v1 | pods | list |
| `workloads` | apps/v1 | deployments, replicasets, daemonsets, statefulsets | list |
| `workloads` | batch/v1 | cronjobs, jobs | list |
| `meshPolicies` with `workloads` | security.istio.io/v1 | peerauthentications | list |
| `meshPolicies` with `workloads` | policy.linkerd.io/v1alpha1 | meshtlsauthentications | list |
| `nodeInventory` | core/v1 | nodes, cluster-wide only | list |

These list permissions expose full objects to the scanner, which can include
literal environment settings. The collector keeps selected identifiers and
fixed configuration labels only. The optional SSH inventory uses existing
declarations and operator-provided metadata. It adds no API permissions.
These adapters make no SSH connections, shell calls or registry requests.
They never execute inside containers or require host filesystem access.

## What a workload record means

`workloads/v1` uses the report timestamp and namespace scope. Each entry
in `workloads.containers` represents a controller template or a Pod container.

- A template has `status=template` and no Pod name. Scaled-to-zero workloads
  remain visible. A Pod has a separate row for each app, init, [native
  sidecar](https://kubernetes.io/docs/concepts/workloads/pods/sidecar-containers/)
  and ephemeral container. Regular containers retain the app role even when
  their name suggests a proxy.
- Ownership follows [controller references](https://kubernetes.io/docs/concepts/overview/working-with-objects/owners-dependents/)
  with an exact API version, kind, namespace, name and UID. ReplicaSets
  owned by a listed Deployment and Jobs owned by a listed CronJob contribute
  their Pods to that parent. Their intermediate templates are omitted.
  Standalone Jobs and ReplicaSets retain their own templates. Missing links
  leave the nearest confirmed object visible. A name prefix cannot identify
  a controller.
- `image` contains the sanitized final name, with the registry, repository
  path and tag removed. Compare [immutable image digests](https://kubernetes.io/docs/concepts/containers/images/)
  across Pods. `digestSource=image-id` indicates an explicit repository
  digest from the corresponding status entry. `pinned` comes from a digest
  specified in the container reference. `runtime-id` records a bare runtime
  SHA-256 ID, which can refer to an image configuration. Check that the
  build inventory refers to the same artifact before relying on a match.
  A matching name alone cannot establish identity.
- `inventory-only` describes metadata. `configured` means the scanner
  recognized a configuration hint or certificate mount. The bounded set
  includes known JWT algorithm names, TLS versions and groups, mTLS modes,
  HTTPS health checks, selected projected certificates and CSI mounts.
  Configuration comes from literal, recognized flags and environment
  settings. The scanner omits unknown values, shell expressions and
  referenced environment values. Conflicting declarations can coexist.
- `secrets` includes mounted references that explicitly select `tls.crt`
  or mount all keys of an already observed TLS Secret. The collector checks
  direct and projected volumes per container. It skips dynamic subpaths
  and never fetches a Secret by reference. A declaration cannot establish
  whether the application loaded a key or served a certificate.

## Mesh policies

Exact container or image names can suggest Istio, Linkerd, Envoy, Kuma or
Consul. Treat these as low-confidence hints. Operators can enable the
separate policy inventory to investigate declarations in the same scope.

[Istio PeerAuthentication](https://istio.io/latest/docs/reference/config/security/peer_authentication/)
records the top-level mTLS mode. `UNSET` leaves inheritance unresolved.
`selector=workload` indicates match labels. `namespace` indicates no workload
filter. Root-namespace rules, per-port overrides, inheritance and effective
traffic policy remain unassessed. [Linkerd MeshTLSAuthentication](https://linkerd.io/docs/reference/authorization-policy/)
records `IDENTITIES` when identity entries are declared. Its target remains
unknown because enforcement depends on a separate authorization policy.
Labels, identities and service account references stay out of the report.
A missing API version appears in `scan.unavailable`. A denied list appears
in `scan.issues`. Neither result establishes the absence of mTLS.

## Nodes and SSH

Enable `scanner.nodeInventory` only with `rbac.clusterWide=true` and an empty
`scanner.namespace`. The CLI equivalent is `--node-inventory` with cluster-wide
discovery. `nodes/v1` records sanitized OS, kernel and container runtime
metadata reported by Kubernetes. Cluster nodes are hidden when a specific
namespace is selected. Package versions and effective SSH settings require
separately reviewed data.

Supply a dedicated read-only `--node-dir` or set `scanner.nodeConfigMap` to
an existing ConfigMap in the release namespace. Use the exact Kubernetes
node name as the file prefix. For a node named `worker-1`, an illustrative
`worker-1.packages` contains one package and version per line.

```text
openssl 3.5.1
openssh-server 9.9p2
```

With SSH inventory enabled, `worker-1.sshd` accepts reviewed effective settings.
Supply only public algorithm names. Never include a key, credential or
complete system configuration.

```text
kexalgorithms mlkem768x25519-sha256,curve25519-sha256
hostkeyalgorithms ssh-ed25519,rsa-sha2-512
```

Use already resolved values. Conditional blocks and includes are unsupported.
Unrecognized algorithms are omitted and mark the settings as partial. An
absent file leaves the corresponding metadata unknown. A node can be
recreated under the same name, so verify your input against the current
node before relying on package or SSH evidence.

For workloads, SSH inventory identifies declared TCP port 22, TCP ports
named `ssh`, `sshd` or `sftp` and selected literal key exchange settings.
A port hint has low confidence. It cannot establish that SSH is available.
Check [OpenSSH key exchange and host authentication](https://www.openssh.org/pq.html)
independently. A configured hybrid group cannot establish that a specific
session selected it. Package presence cannot establish runtime use or
module validation. None of these declarations contributes to the TLS score.

The dashboard, JSON exports and [optional history](storage.md) can retain
workload relationships, software versions and configuration hints. Limit
access to authorized operators and apply the same retention controls used
for the rest of the report.
