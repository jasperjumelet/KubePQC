# KubePQC

[![Artifact Hub](https://img.shields.io/endpoint?url=https://artifacthub.io/badge/repository/kubepqc&style=flat-square)](https://artifacthub.io/packages/helm/kubepqc/kubepqc)
[![Helm chart version](https://img.shields.io/badge/Helm%20Chart-0.2.0-dev-0F1689?style=flat-square&logo=helm&logoColor=white)](https://artifacthub.io/packages/helm/kubepqc/kubepqc)
[![License](https://img.shields.io/badge/License-Apache--2.0-D97706?style=flat-square&logo=apache&logoColor=white)](https://github.com/jasperjumelet/kubepqc/blob/main/LICENSE)
[![Security policy](https://img.shields.io/badge/Security-Policy-16A34A?style=flat-square&logo=github&logoColor=white)](https://github.com/jasperjumelet/kubepqc/security/policy)

<!-- release-version: 0.2.0-dev -->

KubePQC inventories Kubernetes resources, probes selected Service ports and
Ingress hosts for TLS capabilities, and exposes a dashboard, JSON reports
and Prometheus metrics. Review DNS and outbound access before widening
discovery. Ingress names can resolve outside the cluster.

`Hybrid-Ready` records acceptance of a tested TLS 1.3 hybrid ML-KEM group
on one sampled connection. Check ordinary client negotiation, certificate
public keys and signatures, and trust separately. See the [evidence
model](../../docs/evidence-model.md) and [NIST assessment
boundaries](../../docs/nist-alignment.md).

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

## Choose the evidence you need

The default installation scans the release namespace. To inventory
visible cluster resources across all namespaces, use this values file.
Secret reads, ConfigMap inspection, host access and file imports stay off.

```yaml
rbac:
  clusterWide: true
scanner:
  extendedInventory: true
```

| Area | Evidence and limits |
| --- | --- |
| [Control plane](../../docs/control-plane.md) | Visible component Pods, admission webhooks and aggregated APIs. Optional ConfigMap inspection adds authentication, TLS and encryption provider settings. Hidden control planes and etcd disk encryption remain unknown. |
| [Worker and control-plane nodes](../../docs/node-files.md) | Node roles and versions require cluster-wide extended inventory. OS cryptography requires a separate snapshot per node. Check missing or stale reports. |
| [Workloads](../../docs/workloads.md) | Controller templates, Pods, init containers, sidecars and declared crypto settings. Verify which libraries a running process uses separately. |
| [Network and service mesh](../../docs/network.md) | Proxy and gateway settings, network policies and mesh authentication rules. Check actual traffic and policy attachment per path. |
| [Certificates and PKI](../../docs/pki-identity.md) | Public certificate chains, issuers, requests and trust references. Explicitly select any ConfigMap or Secret inputs. A private key marker calls for operator review. |

Check **Scan details** for unavailable APIs and permission failures.
Coverage depends on API visibility and the selected inputs. Dashboard
filters change the view only. Restrict access to the entire report.

## Configuration

| Value | Default | Description |
| --- | --- | --- |
| `image.repository` | `ghcr.io/jasperjumelet/kubepqc` | KubePQC container image repository. |
| `image.tag` | chart app version | Image tag to deploy. |
| `scanner.scanInterval` | `5m` | Interval between active scans. |
| `scanner.timeout` | `8s` | Timeout for each TLS handshake. |
| `scanner.maxConcurrency` | `8` | Maximum simultaneous probes. See [scan scheduling](../../docs/scanner-scheduling.md). |
| `scanner.retryAttempts` | `1` | Additional attempts for transient failures. |
| `scanner.namespace` | empty | An explicit namespace overrides cluster-wide discovery. |
| `scanner.clusterDomain` | `cluster.local` | DNS suffix for Service probes. |
| `scanner.extendedInventory` | `false` | Add the resource lists in [extended permissions](#extended-permissions). |
| `scanner.includeConfigMaps` | `false` | Inspect public certificates and selected configuration formats throughout the discovery scope. |
| `scanner.includeOpaque` | `false` | Inspect Opaque Secrets for public certificates and key markers. Requires `scanner.includeSecrets=true`. |
| `scanner.sbomConfigMap`, `scanner.sbomDigests` | empty | Existing ConfigMap in the release namespace and 1–32 reviewed digest keys for small JSON SBOMs. Replaces the artifact claim. No API read grant. |
| `scanner.artifactClaim` | empty | Dedicated claim for reviewed inputs under cluster-wide discovery. |
| `nodeReports.existingClaim` | empty | Node snapshot claim. Requires cluster-wide extended inventory. |
| `nodeReports.collect` | `false` | Deploy the Linux collector. Requires `nodeReports.existingClaim`. |
| `nodeReports.files` | `[proc-crypto]` | Allowlisted host files for the collector. The default reads kernel Crypto API entries. |
| `nodeReports.certificateLayout` | `kubeadm` | Select `kubeadm` or `minikube` paths for selected public certificate inputs. |
| `nodeReports.nodeSelector` | `{}` | Additional placement labels for the Linux collector. |
| `scanner.includeSecrets` | `false` | Enable TLS Secret inventory and its list permission. |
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
| `history.external` | `false` | Connect to an existing PostgreSQL database using the URL in the selected Secret. |
| `history.scope` | release namespace/name | Unique per scanning installation. Input scope further partitions history. |
| `history.limit` | `100` | Keep this many snapshots per scope, from 1 to 10,000. |
| `history.postgres.size` | `5Gi` | Requested storage for the bundled PostgreSQL PVC. |
| `history.postgres.storageClass` | empty | Use the cluster default StorageClass unless specified. |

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

### Base and optional permissions

With `rbac.create=true`, the chart grants `list` on these resources in
the discovery scope. The Secret selection above applies independently.

| Enabled by | API group | Resources |
| --- | --- | --- |
| Always | core | `services`, `pods` |
| Always | `networking.k8s.io` | `ingresses` |
| Always | `gateway.networking.k8s.io` | `gateways` |
| Always | `cert-manager.io` | `certificates` |
| `scanner.includeSecrets` | core | `secrets` |
| `scanner.includeConfigMaps` | core | `configmaps` |
| `scanner.includePodEndpoints` | `discovery.k8s.io` | `endpointslices` |
| `rbac.updatePolicyStatus` | `security.kubepqc.io` | `pqctransportpolicies` |

`rbac.updatePolicyStatus=true` also grants `update` on
`security.kubepqc.io` resource `pqctransportpolicies/status`. The policy
CRD is a cluster-wide installation object. Use Helm's `--skip-crds` on
installation when the CRD is managed separately or policy reporting is
unnecessary.

Kubernetes `list` exposes complete objects to the scanner, including Pod
arguments and literal environment values. **Secret list access covers all
Secret types and contents in the granted namespaces**, including database
credentials there. The TLS and Opaque type selectors limit requests only.
`scanner.includeOpaque` uses the existing Secret grant. ConfigMap access
follows the full discovery scope, including any sensitive values stored
there. The `scanner.secretNamespaces` setting applies only to Secrets.

### Extended permissions

`scanner.extendedInventory=true` adds these `list` grants. Namespaced
resources follow the selected namespace or all namespaces. Cluster rows
apply only with `rbac.clusterWide=true` and an empty `scanner.namespace`.

| Scope | API group | Resources |
| --- | --- | --- |
| Namespaced | core | `replicationcontrollers`, `serviceaccounts` |
| Namespaced | `apps` | `deployments`, `replicasets`, `daemonsets`, `statefulsets` |
| Namespaced | `batch` | `jobs`, `cronjobs` |
| Namespaced | `cert-manager.io` | `issuers`, `certificaterequests` |
| Namespaced | `certificates.k8s.io` | `podcertificaterequests` |
| Namespaced | `security.istio.io` | `peerauthentications` |
| Namespaced | `networking.istio.io` | `destinationrules`, `gateways`, `envoyfilters` |
| Namespaced | `policy.linkerd.io` | `servers`, `meshtlsauthentications` |
| Namespaced | `gateway.networking.k8s.io` | `backendtlspolicies`, `httproutes` |
| Namespaced | `gateway.envoyproxy.io` | `clienttrafficpolicies` |
| Namespaced | `cilium.io` | `ciliumnetworkpolicies` |
| Namespaced | `consul.hashicorp.com` | `servicedefaults` |
| Cluster | core | `nodes`, `namespaces` |
| Cluster | `certificates.k8s.io` | `certificatesigningrequests`, `clustertrustbundles` |
| Cluster | `cert-manager.io` | `clusterissuers` |
| Cluster | `spire.spiffe.io` | `clusterspiffeids`, `clusterfederatedtrustdomains` |
| Cluster | `admissionregistration.k8s.io` | `validatingwebhookconfigurations`, `mutatingwebhookconfigurations` |
| Cluster | `apiregistration.k8s.io` | `apiservices` |
| Cluster | `networking.k8s.io` | `ingressclasses` |
| Cluster | `gateway.networking.k8s.io` | `gatewayclasses` |
| Cluster | `kuma.io` | `meshes` |

### Optional file inputs

Use separate existing persistent volume claims in the release namespace
for node snapshots and reviewed artifacts. The scanner mounts both inputs
read-only. Each requires cluster-wide discovery. File imports use the mounted volumes directly and require no extra API grants.

- **Node snapshots** require extended inventory. Set
  `nodeReports.existingClaim` to import snapshots. To collect them with
  the Linux DaemonSet, also set `nodeReports.collect=true`. Use dedicated
  ReadWriteMany storage writable by UID/GID 65532. The collector uses
  read-only `hostPath` file mounts and has no API token. Verify every
  selected path on each eligible node before rollout. See [node file
  selection and placement](../../docs/node-files.md).
- **Reviewed artifacts** use `scanner.artifactClaim`. Keep credentials and
  private keys off the volume. A declared image digest can help correlate
  a software bill of materials with a workload. Verify the binding
  independently. See [artifact formats and limits](../../docs/supply.md).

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

## Dashboard and metrics

Use a local port-forward to keep the dashboard private.

```sh
test "$(kubectl config current-context)" = minikube || exit 1
kubectl --context=minikube -n kubepqc-system port-forward \
  service/kubepqc-kubepqc 8080:8080
```

Open `http://localhost:8080`. The application also serves `/api/report`,
`/api/history`, `/api/history/{id}`, `/metrics`, `/readyz` and `/healthz`.
No authentication is built in. Keep it private or use an authenticated proxy.
Review all policies selecting these pods because ingress grants are additive.

## Links and support

- [KubePQC website](https://www.kubepqc.com)
- [Source code](https://github.com/jasperjumelet/kubepqc)
- [Support and bug reports](https://github.com/jasperjumelet/kubepqc/issues)
- [Security policy](https://github.com/jasperjumelet/kubepqc/security/policy)
