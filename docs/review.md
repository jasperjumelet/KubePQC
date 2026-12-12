# Engineering review of KubePQC

Baseline `2d62dcd`. The user-facing problem was that a single green status
could conceal an unreadable API, a failed handshake or an untrusted
certificate. Existing strengths were a bounded scheduler, local processing,
a standards vocabulary and existing CIRCL signature checks. These remain.

## Findings and changes

| Priority | Baseline behavior and consequence | Change and test |
| --- | --- | --- |
| High | Source prefixes alone turned failed probes into negotiated evidence. A failed fallback socket could raise the score. | Require a completed handshake, preserve unknowns on transport errors and detect contradictory samples. Real loopback handshakes and negative alert tests. |
| High | Live reasons assumed every signature was classical. An OID or unrelated chain member could mislead triage. | Distinct public-key, signature, negotiated-group and path fields. Validate issuer matching, parameter profiles, body bounds and the actual selected trust path. Seven generated certificate cases. |
| High | A denied Secret API terminated discovery, discarding independent work. Optional collectors silently dropped failures. | Page resource lists, filter TLS Secrets server-side, record partial results and continue. Fake Kubernetes clients exercise denied and disabled Secret access. |
| High | Default cluster-wide reads and automatic audit writes gave the scanner more authority than it needed. | Default namespaced Role and RoleBinding. Status updates require explicit opt-in and use the selected namespace. Test rendered RBAC and policy phases. |
| High | The initial scan blocked the HTTP server and API/database failures could expose diagnostics. | Separate liveness, readiness and history health. Sanitize errors, publish immutable JSON, restrict HTTP methods and use a strict browser policy. |
| Medium | Most orchestration lived in one CLI file and the dashboard duplicated the scan path. | One pipeline shared by CLI and HTTP, with separate discovery, transport, certificate, assessment and report code. |
| Medium | The old page prioritized a global hybrid score, omitted namespace triage and specially handled only ML-DSA. | React views start from the inventory. Every row exposes evidence and actions. Backend metrics follow namespace selection. Invalid checks take priority. |
| Medium | Reports disappeared on restart. | Opt-in PostgreSQL, exact scoped JSON, retention and history API. Real database reconnect, concurrency and rollback tests. |
| Medium | The old development image combined production and demo binaries. | Separate Docker targets, compiled local assets, updated client-go and CIRCL dependencies, lockfiles, CI and dependency checks. |

## Minikube findings

The first install exposed a startup race. An application pod could exit
while the bundled PostgreSQL server was still initializing. The bundled
profile now waits for database readiness with a credential-free init
container. Existing external database deployments keep their original
startup behavior.

Cluster-wide Service discovery no longer requires blanket Secret access.
The chart disables the Secret collector by default. When enabled for a
specific list of namespaces, each namespace has its own Role and RoleBinding.
Only the selected namespaces are queried for TLS Secrets. The API separates
historical reports by discovery namespace and Secret selection.

### Verification on 12 December 2026

A local single-node Minikube run used Kubernetes 1.37.0, Helm 4.1.4 and
PostgreSQL 17.12. The packaged chart was installed with limited permissions
and upgraded in place. Optional policy CRDs and writes were left disabled.

- The CLI and the in-cluster scanner both passed all seven
  [certificate fixtures](../test/integration/minikube/README.md).
  The cluster-wide run restricted Secret inventory to the test namespace.
  Chrome verified saved scans, namespace and family filters, an invalid
  signature, the details view and persistent light and dark themes.
- A saved report matched the original bytes after replacing the database
  pod and the scanner pod. The database reused its 5 GiB volume. During a
  second, combined restart both replacement pods reached readiness without
  another restart, preserved the previous snapshot and saved a new one. Previous
  scope IDs returned HTTP 404 when the namespace or Secret selection changed.
- The API Service negotiated X25519MLKEM768 with the scanner. Its certificate
  was untrusted with the image's root set and verified with the mounted local
  CA enabled. The service also accepted classical key exchange and TLS 1.2.
  These are observations of a test endpoint. They say nothing about other
  clients, all replicas or the security of an entire cluster.
- The final local profile keeps the cluster-wide inventory with Secret access
  off. Test snapshots stay in their own history scopes. No performance,
  disaster recovery or enforcement guarantees follow from this run.

### Extended inventory verification

The updated local release exercised one control-plane node, including
the API server, controller manager, scheduler and etcd mirror Pods.
The tokenless collector supplied 157 certificate entries including 150
system CAs. All had a key algorithm and size, signature, issuer digest,
expiry, type and classification. It parsed three public SSH keys.
Fifteen of sixteen supplied files were readable. SSH includes were omitted
and the service account public key was rejected. The console reports the
limited coverage. The collector stayed non-root.

An isolated namespace exercise verified seven public certificate fixtures
and additional Opaque Secret and ConfigMap entries. The namespace was
deleted. The regular scanner keeps Secret and ConfigMap list access off.
A stored extended scan was byte-identical to the report served by the API.
The scanner image configuration digest matched the runtime identifier.
A limited CycloneDX document with the two selected crypto dependencies
from the actual binary linked to the corresponding containers. This
exercise covers those Go dependencies only. No application runtime or
traffic reports were supplied. Fake Kubernetes client tests exercised
two nodes, namespace restrictions, denied access, optional API versions
and scope isolation.

## Residual risk

1. The dashboard has no identity layer. NetworkPolicy depends on the cluster
   CNI. An authorized user can download the whole configured scope. Keep the
   service private and isolate installations for tenants.
2. Kubernetes RBAC cannot grant a TLS-only Secret list. A compromised scanner
   with list permission can read all Secrets in scope. Disable that adapter
   or restrict its namespace. Restrict outbound access for tenant-controlled
   hostnames and EndpointSlice addresses.
3. Neither wildcard hosts nor one Service sample establish coverage of every
   replica. Gateway references are configuration only. TLS clients can reject
   unsupported certificates before showing a chain. Revocation checking and direct traffic
   capture remain outside the scanner. Application and hop observations
   depend on reviewed imports and their actual coverage.
4. The built-in database has no transport TLS, backup or high availability.
   A failed history write has no durable retry queue. Large reports need
   load tests. The browser downloads an entire snapshot before filtering.
5. The readiness score measures the tested hybrid KEX offers on assessed
   paths. It cannot certify a cluster. The older classification field remains
   for compatibility. Prefer the individual checks and follow-up actions.

## Console review

The old dashboard had blue surface gradients, a glowing status dot, tracked
uppercase labels, uneven spacing and a wide evidence column. The redesign
uses a four-pixel spacing scale, graphite navigation, a single family of line
icons, readable text and tabular figures. Color represents check status in the
algorithm comparison. A detail panel keeps long identifiers out of the table.
Keyboard focus, mobile navigation, a persisted theme switch and static local
assets support routine operational use. The theme preference is separate
from scan data. See [web documentation](../web/README.md) for credits.
