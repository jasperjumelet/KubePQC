# KubePQC

<!-- release-version: 0.2.0-dev -->

KubePQC inventories Kubernetes TLS endpoints and certificate material for
platform engineers. It answers three questions per finding. Which algorithm
was found? What was actually verified? What needs attention?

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
  report open advertised ports. One Service sample can miss other replicas.

## Extended inventory

Enable `scanner.extendedInventory` in Helm or `--extended-inventory` with
discovery. The [Minikube profile](examples/cluster-history.yaml) enables
read-only API discovery. ConfigMap, Secret and host inputs are separate.

| Console view | Evidence available | What still needs confirmation |
| --- | --- | --- |
| [Control plane](docs/control-plane.md) | Pod flags, API registrations, webhook CA bundles, API Service TLS handshakes | Hidden components, effective etcd disk encryption and other client paths |
| [Nodes & OS](docs/node-files.md) | Node versions and optional local Linux snapshots with packages, SSH, kernel algorithms and public certificate details | Coverage per host, loaded libraries and provider selection |
| [Workloads](docs/workloads.md) and [Images & SBOMs](docs/supply.md) | Pod and template containers, crypto settings, exact-digest links to reviewed image exports and reported operations | Contents of missing images and use outside the supplied observations |
| [Network & mesh](docs/network.md) | Services, ingress, gateway and mesh settings, [traffic observations](docs/supply.md#traffic-samples) | Other routes, backends, trust and enforcement |
| [Certificates & PKI](docs/pki-identity.md) | Certificate types, key sizes, signatures, issuers, expiry, CSRs and identity configuration | Actual trust, revocation and active credentials |

**Check coverage first.** A scan can list every Pod while having no
application usage samples. The dashboard counts Pod containers with supplied
image evidence separately. The hybrid KEX score uses assessed TLS paths only.
No Pod exec, packet capture or privileged container is required.
For Linux host evidence, review the [collector profile](docs/node-files.md)
and only choose public files present on the selected nodes.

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
Without `--serve`, output is JSON or `--output text`. A partial Kubernetes
scan still prints its report and exits nonzero. A negative finding alone does
not cause a nonzero exit.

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
