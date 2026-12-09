# Architecture

KubePQC is evolving toward a NIST-aligned enterprise PQC discovery,
assessment, and readiness platform. Its current implementation remains a
Kubernetes-focused scanner; the target architecture must not be used to imply
that unimplemented enterprise modules are available.

## Current state

KubePQC 0.1 is a single Go binary that performs periodic full-list discovery,
active local TLS probes, and in-memory report serving. The Helm chart runs that
binary as a non-root Deployment. `PQCTransportPolicy` is an audit-only CRD:
the binary evaluates it after a scan and updates its status; it does not
reconcile resources continuously or enforce traffic policy.

This is intentionally a scanner, not yet an operator or controller. The
current design is suitable for a small cluster and for validating evidence
semantics. Probe execution is bounded and cancellable, but discovery adapters
still need independent tests and the product needs informer-driven
reconciliation before it should be positioned as a production-scale
controller.

The current transition boundary is deliberately small: `internal/evidence`
owns the versioned non-secret observation contract, `internal/assessment`
owns pure hybrid-KEX interpretation, and `internal/report` owns report-schema
versioning. The CLI retains legacy finding fields while it emits normalized
evidence alongside them, so downstream users can migrate without a flag-day
schema break. Kubernetes discovery, report assembly, and CRD publication are
not yet extracted and must not acquire new discovery domains until this split
is completed.

## Target modular architecture

The in-cluster product should stay small, self-contained, and Go-native. It is
the first discovery module, not the platform's sole architecture:

```text
discovery modules -> evidence normalizers -> shared cryptographic inventory
                                      -> assessment engine -> reports / CBOM / integrations
```

Each discovery module has an explicit scope, privilege set, evidence contract,
and retention policy. It reports non-secret normalized evidence, never raw
credentials, private keys, Secret values, raw traffic, full certificate
material, or source code by default. The assessment engine is policy- and
catalog-versioned, so reports can distinguish asset evidence from a later risk
or migration conclusion.

The Kubernetes chart should not require public egress or a JavaScript server
runtime. It needs a read-only Kubernetes identity, local probe results, and an
optional CA bundle. Centralized storage, integrations, and enterprise adapters
are future separately deployable components; they must be opt-in and designed
with access controls and data retention boundaries.

Certificate algorithm inventory is kept in a dedicated internal package. Its
OID-to-family table is deliberately data-only and emits `classical`,
`post-quantum`, `unsupported`, or `unknown` independently for public keys and
signatures.
Both live-probe and TLS-Secret adapters map that same metadata into the report
schema, including direct NIST algorithm-standard mappings, so adding a future
ML-DSA or SLH-DSA parser does not require changing scanner scheduling, KEX
classification, or report consumers. Algorithm standardization, implementation
support, and FIPS 140-3 module validation are separate fields and claims.

## Production milestones

1. Define and test the shared asset/evidence/assessment schema, versioned NIST
   catalog, and JSON/CBOM export contracts before adding unrelated adapters.
2. Complete namespace-scoped chart RBAC so the documented restricted mode is
   directly installable and test it with rendered manifests.
3. Extract discovery, scan, report, and policy packages from the current CLI
   orchestration, preserving the public report schema and evidence wording.
4. Add bounded, cancellable concurrent probes, per-target rate limits, and
   deterministic retry/error classification.
5. Replace periodic full-list discovery with informer-driven reconciliation and
   a `TLSReadinessReport` CRD.
6. Add Gateway API and QUIC inventory adapters, each with explicit evidence
   semantics and tests.
7. Export Prometheus metrics and use authenticated/authorized dashboard access.
8. Add SBOM, image signing, vulnerability scanning, release provenance, chart
   tests, and a documented support/security policy.
9. Add history and policy enforcement only after the core evidence model and
   false-positive handling are stable.

## Cryptographic terminology

`Hybrid-Ready` means the endpoint accepts the TLS 1.3 `X25519MLKEM768` hybrid key-exchange group. It protects session establishment against store-now-decrypt-later attacks when that group is negotiated.

It does **not** mean PQC authentication. A certificate signed with RSA or ECDSA remains classically signed. A genuinely PQC-authenticated public endpoint requires interoperable TLS/X.509 support for a post-quantum signature algorithm and a trusted issuing chain; it is not broadly deployable with stock browsers and Go's standard library today.
