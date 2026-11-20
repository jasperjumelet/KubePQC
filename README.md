# pqc-audit

`pqc-audit` is an in-cluster-friendly TLS and post-quantum readiness inventory CLI. It makes real TLS handshakes; it never reads private keys or sends certificate material anywhere.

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

## Classification semantics

`Hybrid-Ready` means the server completed a TLS 1.3 handshake when `X25519MLKEM768` was the only offered group. Its certificate is usually still classically signed, so this is not full PQC authentication. `PQC-Ready` is reserved for a future certificate-algorithm detector with standardized PQ signature support. `Quantum-Vulnerable` includes TLS 1.2-only endpoints, endpoints rejecting the hybrid group, and classical certificate signatures.

## Operator path

The next production increment is a Kubebuilder controller that schedules this scanner per Ingress/Secret, writes a namespaced `TLSReadinessReport` status object, and exposes counters. Keep the webhook, remote control plane, and licensing layer separate from the scanner so the community build remains locally verifiable.
