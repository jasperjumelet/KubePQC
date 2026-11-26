# Minikube integration validation

This directory contains every Kubernetes workload used to validate KubeLattice
locally. They are test fixtures, not chart templates or production deployment
assets. The chart in `charts/kubelattice` remains the supported installation
method.

## Safety boundary

These fixtures are for the `minikube` context only. The validation script
checks the active context before every Kubernetes call and always passes
`--context=minikube`. It never changes contexts.

## Fixtures

- `fixtures/scanner-dashboard.yaml`: a local scanner dashboard deployment.
- `fixtures/tls-demo.yaml`: conventional internal TLS endpoint.
- `fixtures/hybrid-tls-demo.yaml`: TLS 1.3 endpoint requiring
  `X25519MLKEM768`; expected result is `Hybrid-Required`, not fully
  PQC-authenticated, because its certificate remains classical.

The two TLS fixtures require test-only TLS Secrets. Do not commit certificates,
keys, kubeconfigs, or generated CA files. Keep generated material under a
temporary directory outside this repository.

## Run when Minikube is available

```sh
bash test/integration/minikube/validate.sh
```

The script first checks API readiness. It then applies the read-only scanner
RBAC and fixtures. It does not install or modify a CNI, service mesh, cloud
network configuration, or any workload outside `kubelattice-system`.

## Node transport interpretation

The scanner reports node transport independently from TLS:

- `Node-Transport-Classical` means configured encryption was found, but not
  ML-KEM post-quantum transport.
- `Node-Transport-Not-Detected` means that the discovered transport adapter
  did not show node encryption. It is not proof that a cloud underlay is
  plaintext.

See [node-transport-evidence.md](../../../docs/node-transport-evidence.md)
for the full evidence model.
