# KubePQC

[![Artifact Hub](https://img.shields.io/endpoint?url=https://artifacthub.io/badge/repository/kubepqc&style=flat-square)](https://artifacthub.io/packages/search?repo=kubepqc)
[![Helm chart version](https://img.shields.io/badge/Helm%20Chart-0.1.1-0F1689?style=flat-square&logo=helm&logoColor=white)](https://artifacthub.io/packages/helm/kubepqc/kubepqc)
[![License](https://img.shields.io/badge/License-Apache--2.0-D97706?style=flat-square&logo=apache&logoColor=white)](LICENSE)
[![Security policy](https://img.shields.io/badge/Security-Policy-16A34A?style=flat-square&logo=github&logoColor=white)](SECURITY.md)

<!-- release-version: 0.1.1 -->

KubePQC is a Kubernetes-native TLS and post-quantum readiness inventory,
evolving toward a NIST-aligned Enterprise Post-Quantum Cryptography Discovery,
Assessment and Readiness Platform. Today it actively probes discoverable
endpoints from inside the cluster and shows observed cryptographic posture in a
local dashboard. It never exports private keys, raw traffic, or Secret values.

KubePQC is open source under the [Apache-2.0 License](LICENSE). Community
standards and reporting paths are in [CONTRIBUTING.md](CONTRIBUTING.md),
[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), and [SECURITY.md](SECURITY.md).

> KubePQC is an evidence tool, not a guarantee that a workload is secure or quantum-safe. `Hybrid-Ready` confirms hybrid key-exchange capability; it does not imply post-quantum certificate authentication.

> A NIST algorithm mapping identifies a standardized algorithm only. It is not
> cryptographic implementation validation or a FIPS 140-3 module-validation
> claim. See [NIST alignment and assessment boundaries](docs/nist-alignment.md).

## Features

- Discovers TLS Secrets, Ingresses, and ClusterIP Services. Optional EndpointSlice TCP checks are inventory-only and disabled by default because they can create substantial traffic in large clusters.
- Makes real TLS handshakes and reports TLS version, cipher suite, certificate information, expiry, and hybrid KEX support.
- Inventories certificate public-key and signature algorithms independently, including signature OIDs, issuer, subject, and validity for TLS Secrets and live TLS endpoints.
- Tests `X25519MLKEM768` support with Go's TLS implementation.
- Distinguishes `Hybrid-Ready` from `Hybrid-Required` by testing classical-only fallback.
- Provides a local dashboard, JSON report API, health endpoint, and Prometheus metrics.
- Runs as a non-root container with read-only RBAC and no required external egress.

## Quick start with Helm

KubePQC is installed as a `ClusterIP` service by default. The standard chart performs cluster-wide, read-only inventory. Review the RBAC permissions before installation.

```sh
helm upgrade --install kubepqc \
  oci://ghcr.io/jasperjumelet/charts/kubepqc \
  --version 0.1.1 \
  --namespace kubepqc-system \
  --create-namespace
```

Use the local chart during development:

```sh
helm upgrade --install kubepqc ./charts/kubepqc \
  --namespace kubepqc-system \
  --create-namespace \
  --set image.repository=ghcr.io/jasperjumelet/kubepqc \
  --set image.tag=0.1.1
```

Open the dashboard without exposing it externally:

```sh
kubectl -n kubepqc-system port-forward service/kubepqc-kubepqc 8080:8080
```

Then visit [http://localhost:8080](http://localhost:8080). The machine-readable endpoints are `/api/report`, `/metrics`, and `/healthz`.

## Configuration

The default values are in [charts/kubepqc/values.yaml](charts/kubepqc/values.yaml).

| Value | Default | Purpose |
| --- | --- | --- |
| `scanner.scanInterval` | `5m` | Interval between active scans. |
| `scanner.timeout` | `8s` | Per TLS handshake timeout. |
| `scanner.maxConcurrency` | `8` | Maximum active network probes; discovered work is queued rather than fanned out unboundedly. |
| `scanner.retryAttempts` | `1` | Extra attempts for timeout and temporary network failures only. |
| `scanner.includePodEndpoints` | `false` | Opt in to inventory-only TCP checks of ready EndpointSlice addresses; this can create substantial traffic in large clusters. |
| `scanner.trustedCABundle` | empty | Additional PEM CA roots for internal TLS. |
| `rbac.clusterWide` | `true` | Enables cluster-wide read-only inventory. |
| `image.repository` / `image.tag` | GHCR / chart version | Container to deploy. |

For a namespace-restricted installation, set `rbac.clusterWide=false`, configure `scanner.namespace`, and provide an equivalent namespace-scoped `Role` and `RoleBinding` for the ServiceAccount.

See [scanner scheduling](docs/scanner-scheduling.md) for queueing,
cancellation, retry, error-category, and evidence-preservation semantics.

### Selecting Service TLS paths

KubePQC scores Service ports only when Kubernetes metadata identifies them as
TLS (for example, a port named `https` or `tls`, `appProtocol: https`, or port
`443`, `8443`, `9443`, or `10443`). This prevents metrics, databases, and
other ordinary TCP ports from lowering TLS evidence coverage. Include a
non-standard TLS listener explicitly:

```yaml
metadata:
  annotations:
    security.kubepqc.io/tls-ports: "8444,10443"
```

EndpointSlice open-port discovery remains inventory-only and never affects the
readiness score.

## Namespace PQC audit policies

The chart installs the namespaced `PQCTransportPolicy` custom resource. Create
one in the namespace whose discoverable TLS Ingress and Service endpoints you
want to assess. KubePQC writes the latest result to `.status` after each
scan; this first version is audit-only and never changes or blocks traffic.

Helm installs CRDs when it performs a new chart installation. For an existing
KubePQC release, apply the CRD from the chart before upgrading the release;
Helm deliberately does not upgrade CRDs automatically. Review and apply it in
your approved cluster-management workflow.

```yaml
apiVersion: security.kubepqc.io/v1alpha1
kind: PQCTransportPolicy
metadata:
  name: require-hybrid-tls
  namespace: payments
spec:
  requireHybridMLKEM: true
  rejectClassicalTLS13Fallback: true
  rejectTLS12Fallback: true
```

Check it with `kubectl --context=minikube -n payments get pqctransportpolicy require-hybrid-tls -o yaml` in a Minikube test environment. A `Compliant` status means every discovered in-scope endpoint accepted `X25519MLKEM768` and rejected both classical-only TLS 1.3 and TLS 1.2. `Unknown` means one or more in-scope endpoints could not be assessed; `NoTargets` means none were discovered. Neither is a compliant result.

## Internal certificate authorities

KubePQC validates certificates by default. Do not use `--insecure-skip-verify` outside short-lived diagnostics. Supply a private CA bundle through Helm instead:

```yaml
scanner:
  trustedCABundle: |
    -----BEGIN CERTIFICATE-----
    ...
    -----END CERTIFICATE-----
```

## Prometheus

The dashboard exposes metrics at `/metrics`:

- `kubepqc_findings_total`
- `kubepqc_readiness_score` (emitted only when at least one live TLS path was assessed)
- `kubepqc_readiness_eligible_paths`
- `kubepqc_readiness_assessed_paths`
- `kubepqc_last_scan_timestamp_seconds`

## Post-quantum terminology

`Hybrid-Ready` means an endpoint accepts TLS 1.3 `X25519MLKEM768` hybrid key exchange. This is useful protection against store-now-decrypt-later attacks when it is negotiated. The dashboard's Hybrid KEX readiness score covers only assessed live TLS paths; it is not a general PQC-security score. It always presents evidence coverage alongside the score and is `Not rated` when no live TLS path was assessed.

Most deployed certificates are still RSA or ECDSA signed. A `Hybrid-Ready` endpoint is therefore not fully PQC-authenticated. See [ARCHITECTURE.md](ARCHITECTURE.md) for the architecture and roadmap.

Certificate findings include independent `certificatePublicKey*` and
`certificateSignature*` fields in JSON. KubePQC recognizes classical RSA and
ECDSA and reserves explicit `unsupported` inventory status for standardized
ML-DSA and SLH-DSA OIDs that the current Go X.509 parser cannot validate
(or `post-quantum` when a supported parser recognizes them). For recognized
ML-DSA-44/65/87 certificate signatures, KubePQC separately records a
cryptographic signature-check result for every available chain certificate;
this does not make the chain trusted or overcome Go's X.509/TLS limitation.
Unrecognized OIDs remain `unknown`; they are never reported as either
classical or post-quantum. See [the certificate signature inventory](docs/evidence-model.md#certificate-signature-inventory)
for field and evidence semantics.

The report exposes `schemaVersion`, `evidenceVersion`, and `nistCatalogVersion`;
observed hybrid ML-KEM capability
and recognized ML-DSA and SLH-DSA certificate algorithms include direct FIPS
203, FIPS 204, and FIPS 205 mappings in their inventory metadata. The current
scope is Kubernetes TLS/PKI discovery, not a complete enterprise cryptographic
inventory. The staged platform plan is in [ROADMAP.md](ROADMAP.md).

See [docs/evidence-model.md](docs/evidence-model.md) for the exact edge,
certificate-trust, cert-manager, and Linkerd-enrollment evidence semantics.
See [ROADMAP.md](ROADMAP.md) for the current delivery plan and explicit
non-goals.

## Local development

Requirements: Go 1.24+, Docker, Helm, and a Kubernetes cluster for integration testing.

```sh
go test ./...
go vet ./...
helm lint charts/kubepqc
docker build -t kubepqc:dev .
go run ./cmd/kubepqc --endpoint example.com:443 --output text
```

Minikube integration testing is intentionally restricted to the `minikube` context. See [AGENTS.md](AGENTS.md).

### Integration fixtures

All local Kubernetes validation assets live in
[test/integration/minikube](test/integration/minikube): the scanner dashboard,
TLS demo workloads, test RBAC, and the Minikube-only validation script. They
are not installed by Helm and must never be used as production manifests.

```sh
bash test/integration/minikube/validate.sh
```

The script refuses to run unless the active context is exactly `minikube` and
checks that condition before every Kubernetes call.

## Release process

Publish a multi-architecture image, sign it, package the chart, and publish the chart as an OCI artifact:

```sh
docker buildx build --platform linux/amd64,linux/arm64 \
  -t ghcr.io/jasperjumelet/kubepqc:0.1.1 --push .
cosign sign --yes ghcr.io/jasperjumelet/kubepqc:0.1.1
make package
helm push dist/kubepqc-0.1.1.tgz oci://ghcr.io/jasperjumelet/charts
```

Before a production release, run the complete CI suite, scan dependencies and images, generate an SBOM, and review the rendered Helm manifests.

For the public GHCR OCI chart workflow, package visibility setup, versioning,
and Artifact Hub discovery, see [docs/publishing-helm-chart.md](docs/publishing-helm-chart.md).

## Contributing

Contributions are welcome. Start with [CONTRIBUTING.md](CONTRIBUTING.md): it
explains the local checks, Minikube-only integration boundary, pull-request
expectations, evidence-model requirements, and the project's data-handling
rules. Please report vulnerabilities privately under [SECURITY.md](SECURITY.md)
rather than in a public issue.

New contributors can also use the [contributor guide](docs/CONTRIBUTOR-GUIDE.md)
for a repository map, project guardrails, and a set of bounded first tasks.

## Security

Please report vulnerabilities privately through GitHub Security Advisories for this repository. Do not include private keys, kubeconfigs, or customer endpoint details in public issues.
