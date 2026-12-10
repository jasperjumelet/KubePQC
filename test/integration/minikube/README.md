# Minikube integration validation

This directory contains every Kubernetes workload used to validate KubePQC
locally. They are test fixtures, not chart templates or production deployment
assets. The chart in `charts/kubepqc` remains the supported installation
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
- `certfixtures`: generates temporary TLS Secret data for classical, ML-DSA
  incomplete, and mixed PQC/classical chain-inventory cases. It does not
  create a live TLS server and never writes key material to this repository.

The validation script generates the certificate-inventory Secret fixtures in a
temporary directory. Do not commit certificates, keys, kubeconfigs, or
generated CA files. The TLS endpoint fixtures still require their test-only
Secrets before application.

## Run when Minikube is available

```sh
bash test/integration/minikube/validate.sh
```

The script first checks API readiness, then applies the read-only scanner RBAC
and dashboard fixture, creates only the named test TLS Secrets in
`kubepqc-system`, and checks the scanner's JSON output. It does not install or
modify a CNI, service mesh, cloud network configuration, or any workload
outside `kubepqc-system`.
