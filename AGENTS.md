# KubePQC agent guidelines

## Purpose

KubePQC is a NIST-aligned Enterprise Post-Quantum Cryptography Discovery,
Assessment and Readiness Platform, beginning with an in-cluster TLS and
certificate scanner. Prefer small, auditable Go changes that preserve the
product's privacy promise: scanning happens locally and private keys, raw
traffic, certificate private material, Secret values, bearer tokens,
kubeconfigs, and source code must never be exported or logged.

## NIST alignment and assessment claims

- Treat NIST alignment as an architectural requirement for discovery,
  normalization, assessment, risk scoring, and reporting. Consult
  `docs/nist-alignment.md` before adding or changing cryptographic evidence,
  a standards mapping, a score, or report schema.
- Use `internal/standards` as the sole code-owned vocabulary for NIST
  identifiers. Catalog changes require a reviewed authoritative source,
  effective date, compatibility note, catalog-version update, and unit tests.
- Preserve separate fields and wording for algorithm standardization,
  implementation support, cryptographic validation, and assessment. A mapping
  to FIPS 203, FIPS 204, or FIPS 205 never implies correct implementation,
  approved use, or FIPS 140-3 module validation.
- Only report FIPS 140-3 validation when authoritative validation evidence
  identifies the module, version, operating environment, provider, source, and
  validation identifier. Missing evidence is `unknown`, never `validated`.
- Preserve configured, advertised, negotiated, inventory-only, and unknown
  evidence states. A forced hybrid handshake demonstrates only the tested
  capability; it does not prove ordinary traffic negotiated hybrid KEX.
- Keep certificate public-key, certificate-signature, transport KEX, trust,
  and module-validation evidence independent. Recognizing a PQC OID does not
  prove trusted PQC authentication.
- Risk and migration recommendations must be explainable and versioned. Do not
  infer asset ownership or business criticality from a hostname, namespace,
  port, or package name; preserve unknown inputs and evidence coverage.

## Platform evolution

- Build each discovery domain as an independently testable module behind the
  shared asset/evidence contract; do not expand the CLI into a monolith.
- Every new adapter needs explicit scope, least-privilege access, evidence and
  confidence semantics, retention/redaction rules, unit tests, and documented
  non-claims before it is enabled by default.
- Keep centralized storage, external integrations, host collectors, and cloud
  adapters opt-in. They must not require public egress or broaden data access
  beyond the module's documented scope.
- Maintain backward-compatible report evolution. Version new inventory,
  assessment, and CBOM/export schemas, and retain catalog/policy versions so
  historical conclusions are reproducible.

## Kubernetes safety: Minikube only

**All Kubernetes commands, tests, deployments, and cleanup actions in this repository must target the `minikube` context only. No other configured kubeconfig context may be read from, selected, modified, or used.**

Before any command that communicates with Kubernetes (including `kubectl`, `helm`, `kustomize`, `minikube`, Go client-go code, port forwarding, log retrieval, or test setup), agents must:

1. Run `kubectl config current-context`.
2. Stop unless its exact output is `minikube`.
3. Invoke the command with `--context=minikube` even after the check.

Examples:

```sh
kubectl config current-context
kubectl --context=minikube get namespaces
helm --kube-context minikube upgrade --install kubepqc ./charts/kubepqc
```

Never use context-changing commands such as `kubectl config use-context`. Never list or inspect other contexts (`kubectl config get-contexts`, kubeconfig parsing that reveals them, or equivalent client-go discovery). Do not set or rely on `KUBECONFIG` paths that might select a different context.

If the current context is not `minikube`, do not attempt to correct it. Tell the user and wait for them to switch it themselves.

## Change standards

- Use Go 1.24 or newer; the scanner relies on Go's `X25519MLKEM768` support.
- Run `gofmt` on changed Go files, then `go vet ./...` and `go test ./...` before reporting completion.
- Keep Kubernetes permissions least-privilege. Document every requested API group, resource, and verb. Default to namespace-scoped roles when possible.
- Never use `--insecure-skip-verify` in manifests or production defaults. It is an explicit diagnostic-only CLI option.
- Do not log secret data, private keys, bearer tokens, full certificate PEM, or kubeconfig contents.
- Treat a successful forced-hybrid handshake as proof of hybrid KEX capability only. Do not claim that the default server handshake negotiated hybrid KEX unless measured directly.
- Keep paid/licensed features isolated from the community scanner and fully functional offline when a license is present.

## Testing and delivery

- Unit tests must not require a Kubernetes cluster or external network.
- Integration tests must be explicitly labeled and must follow the Minikube-only rules above.
- For image builds, use non-root runtime images and avoid embedding credentials or development kubeconfigs.
- Report exactly what was verified and any environment limitation; do not represent scaffolding as a completed operator, admission controller, compliance exporter, or security certification.
