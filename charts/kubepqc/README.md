# KubePQC

[![Artifact Hub](https://img.shields.io/endpoint?url=https://artifacthub.io/badge/repository/kubepqc&style=flat-square)](https://artifacthub.io/packages/helm/kubepqc/kubepqc)
[![Helm chart version](https://img.shields.io/badge/Helm%20Chart-0.2.0-dev-0F1689?style=flat-square&logo=helm&logoColor=white)](https://artifacthub.io/packages/helm/kubepqc/kubepqc)
[![License](https://img.shields.io/badge/License-Apache--2.0-D97706?style=flat-square&logo=apache&logoColor=white)](https://github.com/jasperjumelet/kubepqc/blob/main/LICENSE)
[![Security policy](https://img.shields.io/badge/Security-Policy-16A34A?style=flat-square&logo=github&logoColor=white)](https://github.com/jasperjumelet/kubepqc/security/policy)

<!-- release-version: 0.2.0-dev -->

KubePQC scans Kubernetes TLS endpoints and certificates. Optional workload,
image, mesh and node inventories help teams plan post-quantum migration.
The scanner provides a dashboard, JSON and CycloneDX exports, and Prometheus
metrics. It does not export private keys, raw traffic, Secret values or
kubeconfig contents.

`Hybrid-Ready` is evidence that an endpoint accepts a tested TLS 1.3
hybrid ML-KEM key-exchange group. It is not evidence that ordinary
client traffic negotiated hybrid KEX, nor that the certificate uses
post-quantum authentication.

## Local installation

Use the local chart with an image built from this checkout and loaded into
Minikube as `kubepqc:local-0.2.0-dev`. Older published images lack the new scanner flags,
history API and readiness probe. This chart defaults to **one namespace**.
On upgrades, explicitly set `rbac.clusterWide=true` to retain all-namespace
discovery. Review permissions before enabling Secret inventory cluster-wide.

Use Helm 3.8 or newer. For every Minikube operation, stop unless the current
context is exactly `minikube`. Commands below run from the repository root.

```sh
test "$(kubectl config current-context)" = minikube || exit 1
helm --kube-context minikube upgrade --install kubepqc ./charts/kubepqc \
  --namespace kubepqc-system --create-namespace \
  --set image.repository=kubepqc,image.tag=local-0.2.0-dev,image.pullPolicy=Never
```

For cluster-wide scans with minimal access, add
`--set rbac.clusterWide=true,scanner.includeSecrets=false`. Enable Secrets
only after reviewing the implications below. For a single existing namespace,
set `scanner.namespace`. Helm creates the Role and RoleBinding there, with the
ServiceAccount in the release namespace.

## Configuration

| Value | Default | Description |
| --- | --- | --- |
| `image.repository` | `ghcr.io/jasperjumelet/kubepqc` | KubePQC container image repository. |
| `image.tag` | chart app version | Image tag to deploy. |
| `scanner.scanInterval` | `5m` | Interval between active scans. |
| `scanner.timeout` | `8s` | Timeout for each TLS handshake. |
| `scanner.namespace` | empty | An explicit namespace overrides cluster-wide discovery. |
| `scanner.clusterDomain` | `cluster.local` | DNS suffix for Service probes. |
| `scanner.includeSecrets` | `false` | Enable TLS Secret inventory and its list permission. |
| `scanner.clusterCertificates` | `false` | Include issued CSRs and cluster CA bundles. Requires cluster-wide discovery. |
| `scanner.workloads` | `false` | Inventory controller templates, Pod containers, image identities and selected configuration. |
| `scanner.meshPolicies` | `false` | List Istio and Linkerd authentication declarations. Requires `workloads`. |
| `scanner.sshInventory` | `false` | Include declared SSH hints and supplied effective SSH settings. Requires `workloads` or `nodeInventory`. |
| `scanner.nodeInventory` | `false` | Read Node OS, kernel and container runtime status. Requires cluster-wide discovery. |
| `scanner.bomConfigMap` | empty | Existing ConfigMap in the release namespace containing image CycloneDX JSON files. Requires `workloads`. |
| `scanner.nodeConfigMap` | empty | Existing ConfigMap in the release namespace containing reviewed node metadata. Requires `nodeInventory`. |
| `scanner.secretNamespaces` | `[]` | Limit Secret discovery to these existing namespaces during cluster-wide scans. |
| `scanner.allowClusterWideSecrets` | `false` | With Secret discovery enabled, explicitly grant access to all Secrets in the cluster. Incompatible with a namespace list. |
| `scanner.includePodEndpoints` | `false` | Opt in to TCP checks on ready EndpointSlice addresses. This can create substantial traffic. |
| `scanner.trustedCABundle` | empty | Additional PEM CA roots for private PKI. |
| `scanner.trustClusterCA` | `false` | Trust the mounted service account CA for all TLS probes. Requires that mount. Mutually exclusive with `trustedCABundle`. |
| `rbac.clusterWide` | `false` | With no explicit namespace, switch from release namespace to all namespaces. |
| `rbac.updatePolicyStatus` | `false` | Opt in to writing policy audit results. |
| `rbac.create` | `true` | Set false to provide your own RBAC for the scanner scope. |
| `networkPolicy.enabled` | `true` | Restrict inbound traffic to the dashboard and bundled PostgreSQL. Requires a CNI enforcing NetworkPolicy. |
| `networkPolicy.dashboardIngress` | `[]` | Explicit ingress rules for authorized HTTP proxies or metrics scrapers. |
| `service.type` | `ClusterIP` | Kubernetes service type for the dashboard. |
| `history.enabled` | `false` | Persist redacted snapshots in PostgreSQL. |
| `history.existingSecret` | empty | Name of a pre-existing Secret in the release namespace. |
| `history.external` | `false` | Use a supplied PostgreSQL URL instead of creating a database. |
| `history.scope` | release namespace/name | Unique per scanning installation. Namespace, Secret access and optional inventory modules partition history automatically. |
| `history.limit` | `100` | Keep this many snapshots per scope, from 1 to 10,000. |
| `history.postgres.size` | `5Gi` | Requested storage for the bundled PostgreSQL PVC. |
| `history.postgres.storageClass` | empty | Use the cluster default StorageClass unless specified. |

## Certificate review

Open **Certificate worklist** for a read-only view grouped by certificate
fingerprint. Review expiry, renewal status, shared keys and migration steps
across locations. Check coverage gaps before scheduling changes.

To include issued CSRs and configured CA bundles without Secret access,
use these values. Leave `scanner.namespace` empty.

```yaml
rbac:
  clusterWide: true
scanner:
  clusterCertificates: true
  includeSecrets: false
```

This expands discovery to all namespaces and adds the cluster permissions
below. Configured CA bundles alone cannot establish active use or trust.
See [certificate review](../../docs/certificate-review.md) for priorities,
coverage limits, privacy and the `certificates/v1` report index.

## Workloads, images and nodes

Start with a single namespace and enable only the sources your team needs.
The following values add controller inventory without Secret access.

```yaml
scanner:
  workloads: true
  includeSecrets: false
```

Open **Workloads** to compare declared templates with Pods. With
`scanner.meshPolicies=true`, **Service mesh** also shows configured peer
authentication metadata. `scanner.sshInventory=true` adds passive SSH
hints to **Nodes & SSH**. A proxy or declared port alone cannot confirm
mTLS, an SSH service or a negotiated algorithm.

- **Images.** Set `scanner.bomConfigMap` to mount
  [per-image CycloneDX files](../../docs/bom-import.md). Use inventories
  from trusted builds or the [offline scanner](../../docs/image-scan.md).
  Join by exact image digest. The deployment never pulls images to inspect
  their contents.
- **Nodes.** Set `scanner.nodeInventory=true` with `rbac.clusterWide=true`
  and an empty `scanner.namespace`. `scanner.nodeConfigMap` can supply
  `<node>.packages` and, with SSH inventory enabled, `<node>.sshd`.
  Use only [reviewed metadata](../../docs/workloads.md). No host mounts,
  Pod exec or SSH connections are needed.

Both ConfigMaps are optional, mounted read-only and managed separately
from the chart. Create them in the release namespace before referencing
them. Restrict write access to trusted publishers. Never include private
key material, credentials or full system configuration. Mounted input
adds no ConfigMap API permission to the scanner.

## RBAC

To collect Service, Pod and routing inventory across the cluster while
limiting TLS Secret reads to two application namespaces, use the following
values. Both namespaces must exist before installation.

```yaml
rbac:
  clusterWide: true
scanner:
  includeSecrets: true
  secretNamespaces: [payments, edge]
```

This creates a Role and RoleBinding in each listed namespace. The ClusterRole
has no Secret permissions. The scanner requests each namespace separately.
An empty list with Secret discovery enabled fails closed for cluster-wide
scans unless `scanner.allowClusterWideSecrets` is explicitly enabled.
For local CLI use, the equivalent list is `--secret-namespaces=payments,edge`
with `--include-secrets=true`. Inspect the scope in **Scan details**.

| API group | Resource | Verb | Purpose |
| --- | --- | --- | --- |
| core | `services` | list | Service inventory and TLS target selection |
| core | `pods` | list | Linkerd sidecars, mounted Secret references and optional container inventory |
| core | `nodes` | list | OS and runtime metadata with `scanner.nodeInventory`, cluster-wide only |
| `apps` | `deployments`, `replicasets`, `daemonsets`, `statefulsets` | list | Controller templates and ownership with `scanner.workloads` |
| `batch` | `jobs`, `cronjobs` | list | Job templates and ownership with `scanner.workloads` |
| `security.istio.io` | `peerauthentications` | list | Peer authentication declarations with `scanner.meshPolicies` |
| `policy.linkerd.io` | `meshtlsauthentications` | list | Mesh identity declarations with `scanner.meshPolicies` |
| core | `secrets` | list | TLS Secret certificates, only when enabled |
| `networking.k8s.io` | `ingresses` | list | Ingress inventory and TLS target selection |
| `gateway.networking.k8s.io` | `gateways` | list | Gateway v1 listener inventory when installed |
| `cert-manager.io` | `certificates` | list | Certificate metadata when installed |
| `certificates.k8s.io` | `certificatesigningrequests`, `clustertrustbundles` | list | Issued chains and trust bundles when `scanner.clusterCertificates` is enabled |
| `apiregistration.k8s.io` | `apiservices` | list | APIService CA bundles when `scanner.clusterCertificates` is enabled |
| `admissionregistration.k8s.io` | `validatingwebhookconfigurations`, `mutatingwebhookconfigurations` | list | Webhook CA bundles when `scanner.clusterCertificates` is enabled |
| `discovery.k8s.io` | `endpointslices` | list | Optional pod endpoint TCP checks |
| `security.kubepqc.io` | `pqctransportpolicies` | list | Opt-in policy evaluation |
| `security.kubepqc.io` | `pqctransportpolicies/status` | update | Opt-in audit status publication |

Listing Pod and workload objects exposes their full specifications to the
scanner, including any literal environment variables. The inventory keeps
selected metadata and recognized configuration hints. SSH inventory adds no
RBAC rules. The scanner requests TLS Secrets with a type selector, but Kubernetes
`list` allows reading **all Secret contents in scope**. This includes database
credentials if the release namespace is in scope. Keep inventory disabled
where that access is inappropriate. The database pod mounts no API token.
The supplied policy CRD is cluster-scoped installation metadata even when
the scanner uses a namespaced Role. Use Helm's `--skip-crds` on installation
when the CRD is managed separately or policy reporting is unnecessary.

## Optional PostgreSQL

Provision an Opaque Secret named `kubepqc-db` in the release namespace using
your secret manager. For the bundled database supply two distinct random
keys, `postgres-password` for initialization and `password` for the application.
Add these values to the local install command using a values file.

```yaml
history:
  enabled: true
  existingSecret: kubepqc-db
  limit: 100
```

The bundled PostgreSQL 17 instance uses a single PVC, SCRAM and an internal
headless Service. Its connection is unencrypted. For production, use
`history.external=true` and provide a Secret key `url` with
`sslmode=verify-full`. Set a unique `history.scope` when sharing a database.
See [storage and retention](../../docs/storage.md) for sizing, access,
rotation, backups and recovery.

**Changes** can [compare scans](../../docs/changes.md) using an earlier saved
report or the previous in-memory snapshot. Restarts clear in-memory history.
Use distinct history scopes for different clusters and trust boundaries.
Changing the contents of a mounted ConfigMap does not change the history
scope. Verify the input source when comparing library or SSH evidence.

## Dashboard and metrics

Use a local port-forward for private dashboard access.

```sh
test "$(kubectl config current-context)" = minikube || exit 1
kubectl --context=minikube -n kubepqc-system port-forward \
  service/kubepqc-kubepqc 8080:8080
```

Open `http://localhost:8080`. The application also serves `/api/report`,
`/api/previous`, `/api/history`, `/api/history/{id}`, `/api/cbom`, `/metrics`,
`/readyz` and `/healthz`. [Download CBOM](../../docs/cbom.md) exports the
selected namespace scope. The JSON report includes the entire scan.
Filters never restrict a caller's access to other namespaces.
No authentication is built in. Keep it private or use an authenticated proxy.
Review all policies selecting these pods because ingress grants are additive.

## Links and support

- Website: [kubepqc.com](https://www.kubepqc.com)
- Source and issues: [github.com/jasperjumelet/kubepqc](https://github.com/jasperjumelet/kubepqc)
- Support and bug reports: [GitHub Issues](https://github.com/jasperjumelet/kubepqc/issues)
- Security reports: [GitHub Security Policy](https://github.com/jasperjumelet/kubepqc/security/policy)
