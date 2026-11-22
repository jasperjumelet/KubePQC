# Cryptographic evidence model

KubeLattice separates endpoint capability evidence from certificate trust evidence.

## Edge / Ingress

An Ingress finding represents the TLS termination point reachable through its configured hostname. It does not prove that the connection from that edge to the backend Service is encrypted.

For each TLS endpoint KubeLattice performs three handshakes:

1. A normal inspection handshake to collect TLS version, cipher suite, and certificate chain.
2. A forced `X25519MLKEM768` TLS 1.3 handshake to determine hybrid capability.
3. A TLS 1.3 handshake restricted to classical `X25519` and `P-256` to determine whether classical fallback remains allowed.
4. A TLS 1.2-only handshake to determine whether the pre-hybrid protocol remains enabled.

| Result | Meaning |
| --- | --- |
| `Hybrid-Required` | Hybrid probe succeeds, while both classical-only TLS 1.3 and TLS 1.2-only probes fail. |
| `Hybrid-Ready` | Hybrid probe succeeds and classical fallback remains possible. |
| `Quantum-Vulnerable` | TLS 1.3 hybrid capability was not observed, or the endpoint only supports TLS 1.2. |

Certificate validation is reported separately. An untrusted private CA does not hide observed hybrid capability, but it prevents a claim that the endpoint is correctly trusted.

`Hybrid-Required` concerns the TLS **key-exchange group**, not the certificate. A server may require the ML-KEM hybrid group while still presenting an RSA or ECDSA certificate. That protects session establishment from classical-key-exchange fallback but is not yet PQC certificate authentication.

## Workload mTLS

Service-mesh evidence is configuration evidence, not a synthetic active mTLS test:

- An `istio-proxy` or `linkerd-proxy` container is evidence that a workload is mesh-enrolled.
- An Istio `PeerAuthentication` with `mtls.mode: STRICT` is evidence of declared strict mTLS policy.
- A mesh sidecar alone does not prove that all workloads or every route use mTLS.

KubeLattice intentionally labels these findings `Mesh-Observed` until it can correlate policy, enrollment, and traffic-level evidence.

## cert-manager

When the optional `cert-manager.io/v1` API is installed, KubeLattice records Certificate resources, Ready conditions, and their target Secret names. This lets the dashboard distinguish managed certificate inventory from unmanaged TLS Secrets.
