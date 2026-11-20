# pqc-audit

`pqc-audit` is an in-cluster-friendly TLS and post-quantum readiness inventory CLI. It makes real TLS handshakes; it never reads private keys or sends certificate material anywhere.

See [ARCHITECTURE.md](ARCHITECTURE.md) for the recommended split between the lightweight in-cluster agent and an optional multi-cluster control plane.

## What the MVP does

- Probes explicit public or internal TLS endpoints.
- Optionally discovers Kubernetes `Ingress` objects and TLS `Secret` certificates through the current kubeconfig.
- Reports negotiated TLS version/cipher, leaf-certificate details and expiry.
- Tests whether the endpoint accepts Go 1.24's `X25519MLKEM768` hybrid key-exchange group, without claiming the server selected it in its default handshake.
- Emits machine-readable JSON for a future CRD controller, Prometheus exporter, SARIF/CBOM export, or hosted control plane.

## Requirements

- Go 1.24+ (the hybrid group is available in Go 1.24).
- Network access to the target endpoint(s). Kubernetes discovery needs ordinary read access to `secrets` and `ingresses`.

## Run

```sh
go run ./cmd/pqc-audit --endpoint https://example.com --output text
go run ./cmd/pqc-audit --discover --namespace production --output json
```

For endpoints using an internal CA, either configure the CA in the host trust store or use `--insecure-skip-verify` only for diagnostics.

## Container and RBAC

Build an image with `docker build -t pqc-audit:dev .`. The image runs as non-root and includes CA roots. [deploy/rbac.yaml](deploy/rbac.yaml) is the minimal read-only RBAC baseline for `--discover`; it deliberately grants no write permissions. For a production installation, bind a namespace-scoped `Role` instead when all target workloads live in known namespaces.

## Dashboard and Minikube

The dashboard performs active discovery and probing of Ingresses, TLS Secrets, ClusterIP Services, and ready EndpointSlice addresses. It does not passively inspect every packet, and a failed TLS handshake is shown as `Unknown`, not as proof that an application is insecure.

For Minikube only, build and load the image, then apply the manifests. Always include the explicit context flag:

```sh
docker build -t pqc-audit:dev .
minikube image load -p minikube pqc-audit:dev
kubectl --context=minikube apply -f deploy/rbac.yaml
kubectl --context=minikube apply -f deploy/dashboard.yaml
kubectl --context=minikube -n pqc-audit port-forward service/pqc-audit 8080:8080
```

Open `http://localhost:8080`. The API is available at `/api/report` and the health endpoint at `/healthz`.

To validate trusted internal TLS locally, use [deploy/tls-demo.yaml](deploy/tls-demo.yaml) with a private CA mounted into the scanner through `--ca-file`. This test fixture is intentionally separate from the normal dashboard deployment and must never be reused as production PKI.

`deploy/hybrid-tls-demo.yaml` is a separate Go TLS 1.3 test server. When deployed with a certificate signed by the demo CA, it should show as `Hybrid-Ready`; its certificate remains classically signed, so it is not `PQC-Ready`.

## Helm chart

The chart is at `charts/pqc-audit`. Before public release, publish a signed image to the repository named in `values.yaml` (or override `image.repository` and `image.tag`). Install it with:

```sh
helm upgrade --install pqc-audit ./charts/pqc-audit \
  --namespace pqc-audit --create-namespace \
  --set image.repository=ghcr.io/YOUR_ORG/pqc-audit \
  --set image.tag=YOUR_VERSION
```

The default chart inventory is cluster-wide and therefore creates a read-only ClusterRole. Restrict it to an approved namespace and provide a namespace-scoped Role/RoleBinding when cluster-wide discovery is not approved. To package a public release, run `helm lint charts/pqc-audit` followed by `helm package charts/pqc-audit`, then publish the resulting `.tgz` to an OCI registry or a chart repository.

## Classification semantics

`Hybrid-Ready` means the server completed a TLS 1.3 handshake when `X25519MLKEM768` was the only offered group. Its certificate is usually still classically signed, so this is not full PQC authentication. `PQC-Ready` is reserved for a future certificate-algorithm detector with standardized PQ signature support. `Quantum-Vulnerable` includes TLS 1.2-only endpoints, endpoints rejecting the hybrid group, and classical certificate signatures.

## Operator path

The next production increment is a Kubebuilder controller that schedules this scanner per Ingress/Secret, writes a namespaced `TLSReadinessReport` status object, and exposes counters. Keep the webhook, remote control plane, and licensing layer separate from the scanner so the community build remains locally verifiable.
