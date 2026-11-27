# KubeLattice

KubeLattice is a Kubernetes-native TLS and post-quantum readiness inventory. It actively probes discoverable endpoints from inside the cluster and shows the observed cryptographic posture in a local dashboard. It never exports private keys, raw traffic, or Secret values.

> KubeLattice is an evidence tool, not a guarantee that a workload is secure or quantum-safe. `Hybrid-Ready` confirms hybrid key-exchange capability; it does not imply post-quantum certificate authentication.

## Features

- Discovers TLS Secrets, Ingresses, ClusterIP Services, and ready EndpointSlice addresses.
- Makes real TLS handshakes and reports TLS version, cipher suite, certificate information, expiry, and hybrid KEX support.
- Tests `X25519MLKEM768` support with Go's TLS implementation.
- Distinguishes `Hybrid-Ready` from `Hybrid-Required` by testing classical-only fallback.
- Inventories configured node-to-node encryption and workload mutual-authentication policy, clearly separating classical transport encryption from ML-KEM post-quantum evidence.
- Provides a local dashboard, JSON report API, health endpoint, and Prometheus metrics.
- Runs as a non-root container with read-only RBAC and no required external egress.

## Quick start with Helm

KubeLattice is installed as a `ClusterIP` service by default. The standard chart performs cluster-wide, read-only inventory. Review the RBAC permissions before installation.

```sh
helm upgrade --install kubelattice \
  oci://ghcr.io/jasperjumelet/charts/kubelattice \
  --version 0.1.0 \
  --namespace kubelattice-system \
  --create-namespace
```

Use the local chart during development:

```sh
helm upgrade --install kubelattice ./charts/kubelattice \
  --namespace kubelattice-system \
  --create-namespace \
  --set image.repository=ghcr.io/jasperjumelet/kubelattice \
  --set image.tag=0.1.0
```

Open the dashboard without exposing it externally:

```sh
kubectl -n kubelattice-system port-forward service/kubelattice-kubelattice 8080:8080
```

Then visit [http://localhost:8080](http://localhost:8080). The machine-readable endpoints are `/api/report`, `/metrics`, and `/healthz`.

## Configuration

The default values are in [charts/kubelattice/values.yaml](charts/kubelattice/values.yaml).

| Value | Default | Purpose |
| --- | --- | --- |
| `scanner.scanInterval` | `5m` | Interval between active scans. |
| `scanner.timeout` | `8s` | Per TLS handshake timeout. |
| `scanner.includePodEndpoints` | `true` | Probe ready EndpointSlice addresses in addition to Services. |
| `scanner.trustedCABundle` | empty | Additional PEM CA roots for internal TLS. |
| `rbac.clusterWide` | `true` | Enables cluster-wide read-only inventory. |
| `image.repository` / `image.tag` | GHCR / chart version | Container to deploy. |

For a namespace-restricted installation, set `rbac.clusterWide=false`, configure `scanner.namespace`, and provide an equivalent namespace-scoped `Role` and `RoleBinding` for the ServiceAccount.

## Namespace PQC audit policies

The chart installs the namespaced `PQCTransportPolicy` custom resource. Create
one in the namespace whose discoverable TLS Ingress and Service endpoints you
want to assess. KubeLattice writes the latest result to `.status` after each
scan; this first version is audit-only and never changes or blocks traffic.

Helm installs CRDs when it performs a new chart installation. For an existing
KubeLattice release, apply the CRD from the chart before upgrading the release;
Helm deliberately does not upgrade CRDs automatically. Review and apply it in
your approved cluster-management workflow.

```yaml
apiVersion: security.kubelattice.io/v1alpha1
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

KubeLattice validates certificates by default. Do not use `--insecure-skip-verify` outside short-lived diagnostics. Supply a private CA bundle through Helm instead:

```yaml
scanner:
  trustedCABundle: |
    -----BEGIN CERTIFICATE-----
    ...
    -----END CERTIFICATE-----
```

## Prometheus

The dashboard exposes metrics at `/metrics`:

- `kubelattice_findings_total`
- `kubelattice_readiness_score`
- `kubelattice_last_scan_timestamp_seconds`

## Post-quantum terminology

`Hybrid-Ready` means an endpoint accepts TLS 1.3 `X25519MLKEM768` hybrid key exchange. This is useful protection against store-now-decrypt-later attacks when it is negotiated.

Most deployed certificates are still RSA or ECDSA signed. A `Hybrid-Ready` endpoint is therefore not fully PQC-authenticated. See [ARCHITECTURE.md](ARCHITECTURE.md) for the architecture and roadmap.

See [docs/evidence-model.md](docs/evidence-model.md) for the exact edge, certificate-trust, cert-manager, and service-mesh evidence semantics.
See [docs/node-transport-evidence.md](docs/node-transport-evidence.md) for node-transport and workload-authentication evidence semantics.

## Local development

Requirements: Go 1.24+, Docker, Helm, and a Kubernetes cluster for integration testing.

```sh
go test ./...
go vet ./...
helm lint charts/kubelattice
docker build -t kubelattice:dev .
go run ./cmd/kubelattice --endpoint example.com:443 --output text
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
  -t ghcr.io/jasperjumelet/kubelattice:0.1.0 --push .
cosign sign --yes ghcr.io/jasperjumelet/kubelattice:0.1.0
helm package charts/kubelattice --destination dist
helm push dist/kubelattice-0.1.0.tgz oci://ghcr.io/jasperjumelet/charts
```

Before a production release, run the complete CI suite, scan dependencies and images, generate an SBOM, and review the rendered Helm manifests.

## Security

Please report vulnerabilities privately through GitHub Security Advisories for this repository. Do not include private keys, kubeconfigs, or customer endpoint details in public issues.
