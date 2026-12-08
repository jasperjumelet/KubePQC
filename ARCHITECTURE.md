# Architecture

## Current state

KubePQC 0.1 is a single Go binary that performs periodic full-list discovery,
active local TLS probes, and in-memory report serving. The Helm chart runs that
binary as a non-root Deployment. `PQCTransportPolicy` is an audit-only CRD:
the binary evaluates it after a scan and updates its status; it does not
reconcile resources continuously or enforce traffic policy.

This is intentionally a scanner, not yet an operator or controller. The
current design is suitable for a small cluster and for validating evidence
semantics. It needs bounded concurrency, cancellation, independently testable
discovery adapters, and informer-driven reconciliation before it should be
positioned as a production-scale controller.

## Target in-cluster architecture

The in-cluster product should stay small, self-contained, and Go-native:

```text
Kubernetes API + network probes -> Go controller/agent -> CRD status + Prometheus -> embedded dashboard
```

The chart should not require an external database, public egress, or a
JavaScript server runtime. It needs a read-only Kubernetes identity, local
probe results, and an optional CA bundle.

Certificate algorithm inventory is kept in a dedicated internal package. Its
OID-to-family table is deliberately data-only and emits `classical`,
`post-quantum`, `unsupported`, or `unknown` independently for public keys and
signatures.
Both live-probe and TLS-Secret adapters map that same metadata into the report
schema, so adding a future ML-DSA or SLH-DSA parser does not require changing
scanner scheduling, KEX classification, or report consumers.

## Production milestones

1. Complete namespace-scoped chart RBAC so the documented restricted mode is
   directly installable and test it with rendered manifests.
2. Extract discovery, scan, report, and policy packages from the current CLI
   orchestration, preserving the public report schema and evidence wording.
3. Add bounded, cancellable concurrent probes, per-target rate limits, and
   deterministic retry/error classification.
4. Replace periodic full-list discovery with informer-driven reconciliation and
   a `TLSReadinessReport` CRD.
5. Add Gateway API and QUIC inventory adapters, each with explicit evidence
   semantics and tests.
6. Export Prometheus metrics and use authenticated/authorized dashboard access.
7. Add SBOM, image signing, vulnerability scanning, release provenance, chart
   tests, and a documented support/security policy.
8. Add history and policy enforcement only after the core evidence model and
   false-positive handling are stable.

## Cryptographic terminology

`Hybrid-Ready` means the endpoint accepts the TLS 1.3 `X25519MLKEM768` hybrid key-exchange group. It protects session establishment against store-now-decrypt-later attacks when that group is negotiated.

It does **not** mean PQC authentication. A certificate signed with RSA or ECDSA remains classically signed. A genuinely PQC-authenticated public endpoint requires interoperable TLS/X.509 support for a post-quantum signature algorithm and a trusted issuing chain; it is not broadly deployable with stock browsers and Go's standard library today.
