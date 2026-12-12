# KubePQC

<!-- release-version: 0.2.0-dev -->

KubePQC helps platform engineers plan post-quantum migration in Kubernetes.
Start with TLS endpoints and certificates, then trace cryptographic
dependencies to workloads and images. Each view distinguishes the evidence
collected from the checks that still need to be done.

**Development branch.** Build this checkout locally. Published 0.1.x images
do not contain the React console, the new flags or the PostgreSQL history API.

## Investigate a namespace

1. Open **Scan details**. Check the scan scope, API failures and number of
   assessed TLS paths. A complete TLS sample can still miss a denied API.
2. Choose a namespace. Counts, algorithm evidence and hybrid readiness follow
   the selection. A Service with several ports can have several findings.
3. Filter by kind, algorithm, evidence status or TLS posture. Select **Needs
   action** for follow-up work. Open a row to inspect the negotiated group,
   the restricted offer, certificate identifiers, signatures and trust.
4. Use **Latest scan** to inspect saved snapshots when history is enabled.
   **Export JSON** downloads the entire selected snapshot, including rows
   hidden by filters. Protect exported inventory like cluster metadata.
5. The theme button switches between light and dark. Only this preference
   persists in the browser.

| Finding | How to interpret it |
| --- | --- |
| Validated | The inspection handshake selected ML-KEM or one specific certificate signature was verified. Read the check and its location. |
| Discovered | A key, signature identifier or restricted offer was observed without that stronger proof. |
| Invalid | A supplied signature failed its matching verification check. |
| Not observed | The checks found no recognized PQC evidence in the assessed material. |
| Unknown | Evidence is insufficient. Check the error category and retry. |
| Inventory only | Configuration or reachability metadata. No conclusion about TLS use. |

**Needs action is independent.** For example, a valid ML-DSA signature
can coexist with an expired certificate. A validated check never certifies
an entire resource, production traffic or a FIPS 140-3 module. See the
[evidence contract](docs/evidence-model.md) and [NIST boundaries](docs/nist-alignment.md).

## Plan a certificate change

Open **Certificate worklist** to see one row per certificate fingerprint,
including intermediates and supplied roots. Start with expired or invalid
certificates, check expiries within 30 days and plan replacements for
classical keys and issuer signatures. The review is read-only.

The namespace filter limits the locations shown. Priorities reflect the
entire scan, so a shared CA can need attention because of evidence in another
namespace. Clear the filter to investigate all locations. Export the filtered
worklist as CSV to share the selected tasks with a team.

Use **Certificate sources** to inspect individual findings. With TLS Secret
inventory enabled, check which Pods mount a Secret and which Ingress,
Gateway or cert-manager resources reference it. After rotation, compare
the leaf fingerprint in the Secret with the one served for the same explicit
Ingress host. A different leaf can indicate a pending reload or another TLS
terminator. Confirm the result with the intended client. See the
[certificate review guide](docs/certificate-review.md) for coverage gaps,
key reuse, priority rules and the `certificates/v1` report index.

## Trace a dependency and verify a rollout

Start with `scanner.workloads=true` in the [Helm chart](charts/kubepqc/README.md).
This adds read-only access to workload controllers in the selected scope.
Secret access, mesh policies, SSH and node inventory are separate options.
For CLI discovery, use `--workloads --include-secrets=false` with an explicit
namespace. Add `--bom-dir` for local image inventory files. Unlike the
chart, the CLI enables Secret inventory by default during discovery.

1. Open **Workloads**. Compare controller templates with Pod containers,
   including init containers and native sidecars. Check the image digest
   and any declared TLS certificate mounts. Templates also cover workloads
   scaled to zero.
2. Use **Images** and **Libraries** to find builds that share a dependency.
   Supply [CycloneDX image inventories](docs/bom-import.md) from your build
   pipeline, or [scan a local image archive](docs/image-scan.md) offline.
   Only matching image digests qualify. Confirm that the runtime and build
   tool identify the same artifact. A tag alone cannot establish that match.
3. Review **Service mesh** and **Nodes & SSH** where relevant. Proxy hints,
   mTLS declarations, package lists and SSH settings describe potential use.
   [Workload and node coverage](docs/workloads.md) explains the sources,
   permissions and checks needed to confirm actual use.
4. Open **CBOM** to trace component references. **Download CBOM** exports
   the selected namespace scope in [CycloneDX 1.6 JSON](docs/cbom.md).
   Text and component filters affect the table only. The export describes
   the scan. Use a separate BOM per image for import.
5. After rollout, use **Changes** to [compare scans](docs/changes.md).
   Check for a new image digest, rotated key and the expected TLS behavior.
   Without PostgreSQL the latest scan can use the previous in-memory result
   until the scanner restarts. A missing observation cannot prove a fix.

## Scope

- Services with likely TLS TCP ports and concrete Ingress hostnames receive
  active handshakes. Names, appProtocol, ports 443, 8443, 9443 and 10443 or
  the annotation `security.kubepqc.io/tls-ports: "8444,10443"` select Service
  ports. Service DNS uses the configurable cluster domain. Headless, external
  and skipped Services are listed as inventory. Ingress hostnames can resolve
  outside the cluster. Review DNS and egress before enabling broad discovery.
- TLS Secrets and live peers share the [certificate verifier](docs/slh-dsa-interoperability.md).
  The public key, issuer signature, path trust and key exchange are separate.
  The scanner never stores raw certificates, key bytes or Secret data.
- Gateway API v1 TLS/HTTPS listeners, cert-manager Certificates and Linkerd
  enrollment are configuration evidence. Optional EndpointSlice TCP checks
  report open advertised ports. No node mounts, Pod exec or packet capture.
- One active sample does not cover every load-balanced backend. Optional
  inventory adds selected configuration and dependency metadata. It makes
  no SSH connections and does not pull images or inspect live host files.
  Application-level cryptographic operations and database encryption can
  remain unobserved. Inventory alone never changes the hybrid TLS score.

## Build and preview

Use Go 1.26+ (1.27 for native ML-DSA TLS and standalone ML-KEM-1024),
Node.js 22 and npm. No JavaScript runtime or CDN is needed in the image.

```sh
npm --prefix web ci --ignore-scripts
npm --prefix web test
npm --prefix web run build
go vet ./...
go test ./...
go build -o bin/kubepqc ./cmd/kubepqc
```

For a local [synthetic preview](web/README.md), run `npm --prefix web run preview`
and visit [127.0.0.1:4187](http://127.0.0.1:4187). The sample data never ships
in the scanner. To inspect an authorized local TLS service without accessing
Kubernetes, use `bin/kubepqc --serve --endpoint localhost:8443`. The console
binds to [127.0.0.1:8080](http://127.0.0.1:8080). Supply `--ca-file` for
a private root. Do not pass passwords, raw IP addresses or URL paths.
Without `--serve`, output defaults to JSON. Use `--output cbom` for CycloneDX
or `--output text` for a text summary. A partial Kubernetes scan still prints
its report and exits nonzero. A negative finding alone does not cause a
nonzero exit.

## Helm and PostgreSQL

Start with the [local Helm chart](charts/kubepqc/README.md). Build the image
from this checkout with `docker build -t kubepqc:local-0.2.0-dev .` and load it into the
approved Minikube profile. The chart defaults to its release namespace,
read-only discovery, a private ClusterIP, inbound NetworkPolicy and
in-memory storage. NetworkPolicy requires support from your CNI. **There is
no built-in authentication.** Use port-forwarding or an authenticated reverse
proxy. A filter is never an authorization boundary.

For cluster-wide discovery with a persistent history, use
[examples/cluster-history.yaml](examples/cluster-history.yaml) with the local
chart. Create its referenced Secret through your secret manager first.
This local example explicitly trusts the mounted Minikube CA on all TLS probes.
The default chart uses system roots. Restart after a CA rotation.
The chart disables Secret inventory by default. Live TLS probes remain available.
To include certificates from selected namespaces only, set
`scanner.includeSecrets=true` and `scanner.secretNamespaces=[payments,edge]`
in the cluster-wide profile. Kubernetes allows reading **all Secrets** in
each selected namespace, even with a TLS-only selector. See the
[chart permissions](charts/kubepqc/README.md#rbac) before enabling it.

For cluster PKI inventory, set `scanner.clusterCertificates=true` with
`rbac.clusterWide=true` and leave `scanner.namespace` empty. The chart adds
cluster-wide `list` permissions on CSRs, ClusterTrustBundles, APIServices and
admission webhook configurations. The scanner inspects issued certificates
and configured CA bundles even with Secret inventory disabled. Deployment
and client trust remain unconfirmed for these sources.

The bundled PostgreSQL 17 StatefulSet uses a PVC and a restricted login.
It is intended for isolated installations. Use a managed database with
verified TLS for production. See [storage, retention and recovery](docs/storage.md).
History is opt-in. The default retention when enabled is 100 snapshots.

## Operations

| Route | Purpose |
| --- | --- |
| `GET /healthz` | Process liveness, independent of scan duration |
| `GET /readyz` | First scan completed and configured database reachable |
| `GET /api/report` | Latest snapshot, 503 before the first result |
| `GET /api/previous` | Previous in-memory snapshot, 404 until a second scan completes |
| `GET /api/cbom` | [CycloneDX export](docs/cbom.md) of the latest or a saved scan with optional namespace selection |
| `GET /api/history`, `GET /api/history/{id}` | Recent snapshots and individual historical reports in this scope |
| `GET /metrics` | Readiness, coverage, errors and persistence health |

The optional namespaced `PQCTransportPolicy` CRD only publishes audit status
with `rbac.updatePolicyStatus=true` or `--update-policy-status`. No traffic is
blocked. Missing observations cannot produce a compliant verdict. Review
[RBAC](charts/kubepqc/README.md), [scheduling](docs/scanner-scheduling.md),
[architecture](ARCHITECTURE.md), [review](docs/review.md) and
[roadmap](ROADMAP.md) before rollout.

For integration, follow the [Minikube-only instructions](test/integration/minikube/README.md)
and [repository rules](AGENTS.md). `docker build --target demo -t kubepqc:hybrid-demo .`
builds the separate TLS fixture. The default runtime contains only the scanner.

KubePQC uses [Apache 2.0](LICENSE). See [contributing](CONTRIBUTING.md),
[security reporting](SECURITY.md) and [release documentation](docs/publishing-helm-chart.md).
