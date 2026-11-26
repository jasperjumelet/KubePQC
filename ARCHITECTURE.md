# Production architecture

## Recommended split

The in-cluster product should stay small, self-contained, and Go-native:

```text
Kubernetes API + network probes -> Go controller/agent -> CRD status + Prometheus -> embedded dashboard
```

The community chart should not require an external database, public egress, or JavaScript server runtime. It needs a read-only Kubernetes identity, local probe results, and an optional CA bundle.

For paid multi-cluster management, use a separate control plane:

```text
Cluster agents -> authenticated metadata API -> PostgreSQL/object storage -> React UI
```

Use React for the multi-cluster browser UI. Use Next.js only if its server-rendering, authentication, and API gateway features are wanted; do not run it in every customer cluster. Store only posture metadata and report history centrally—never private keys, raw TLS traffic, kubeconfigs, or Secret values.

## Production milestones

1. Replace periodic full-list discovery with informer-driven reconciliation and a `TLSReadinessReport` CRD.
2. Add bounded, cancellable concurrent probes and per-target rate limits.
3. Add Gateway API, cert-manager, service-mesh, node-transport/policy, and QUIC inventory adapters. A configuration-based node-transport adapter is present; packet-level transport verification remains a future integration.
4. Export Prometheus metrics and use authenticated/authorized dashboard access.
5. Add SBOM, image signing, vulnerability scanning, release provenance, chart tests, and a documented support/security policy.
6. Add history and policy enforcement only after the core evidence model and false-positive handling are stable.

## Cryptographic terminology

`Hybrid-Ready` means the endpoint accepts the TLS 1.3 `X25519MLKEM768` hybrid key-exchange group. It protects session establishment against store-now-decrypt-later attacks when that group is negotiated.

It does **not** mean PQC authentication. A certificate signed with RSA or ECDSA remains classically signed. A genuinely PQC-authenticated public endpoint requires interoperable TLS/X.509 support for a post-quantum signature algorithm and a trusted issuing chain; it is not broadly deployable with stock browsers and Go's standard library today.
