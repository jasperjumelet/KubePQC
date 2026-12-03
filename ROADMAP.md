# Roadmap

This roadmap describes the work needed to move KubePQC from its current
single-cluster scanner into a dependable community release. It is intentionally
evidence-led: a completed item must state what was measured, what was inferred,
and what remains unknown.

## Current baseline

- TLS 1.3 endpoints are actively probed for forced `X25519MLKEM768` support,
  classical TLS 1.3 fallback, and TLS 1.2 fallback.
- The scanner inventories Kubernetes TLS-related resources, produces a local
  dashboard/API/metrics endpoint, and has a Helm chart with read-only
  cluster-wide RBAC by default.
- Istio and Linkerd observations are configuration evidence only. They do not
  prove every workload-to-workload route negotiated mTLS.

## Before the first public stable release

1. **Correctness and scale** — replace periodic full-cluster lists with
   informer-driven reconciliation; bound probe concurrency, add cancellation,
   per-target rate limits, and deterministic retry/error classification.
2. **Security hardening** — authenticate and authorize dashboard/report access;
   verify the rendered RBAC remains least-privilege; add resource-limit and
   malformed-input tests. Keep all scanning local and prohibit telemetry by
   default.
3. **Test coverage** — add unit tests for discovery, policy status transitions,
   timeout/cancellation, certificate trust, and rendered chart values. Keep
   Kubernetes tests in the explicit Minikube-only integration suite.
4. **Release assurance** — publish multi-architecture images, SBOMs, signed
   images, provenance/attestations, dependency and image-vulnerability scans,
   and release notes. Verify a clean install and upgrade in Minikube.
5. **Documentation** — document all RBAC rules and upgrade/rollback behaviour;
   publish sample reports and a clear support/version policy. Submit the OCI
   chart to Artifact Hub after the first tagged release.

## Next capabilities

1. Add Gateway API and QUIC/HTTP/3 inventory adapters, each with an explicit
   evidence model and tests.
2. Improve service-mesh coverage for Istio and Linkerd configuration, while
   preserving the distinction between observed configuration and negotiated
   transport evidence.
3. Add a `TLSReadinessReport` CRD for durable, namespaced scan results and
   owner-aware reconciliation.
4. Improve policy ergonomics and false-positive handling before considering any
   enforcement feature. The community scanner remains audit-only unless a
   separately designed enforcement integration is accepted.

## Explicit non-goals for the community scanner

- Exporting private keys, raw traffic, Secret values, kubeconfigs, or endpoint
  inventories to an external service.
- Calling a forced-hybrid probe evidence that the server's ordinary client
  traffic negotiated hybrid KEX.
- Claiming PQC certificate authentication when the observed certificate chain
  remains RSA or ECDSA.
- Presenting a scanner finding as a security certification.
