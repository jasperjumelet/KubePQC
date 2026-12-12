# Cryptographic evidence model

KubePQC separates endpoint capability evidence from certificate trust evidence.
Reports carry `schemaVersion` and `evidenceVersion`. The normalized evidence
record identifies the asset, discovery source, observation time, confidence,
and state (`configured`, `advertised`, `negotiated`, `inventory-only`, or
`unknown`). Assessment conclusions remain separate from those raw observations.

## Finding contract

The additive fields keep the `v1alpha1` report and evidence envelopes.
`assessmentVersion: tls-pki/v2` identifies the rule set. `resource` records
kind, namespace and name without parsing DNS names in the UI. Multiple
listeners or ports can create separate findings for one resource.

- `pqc.checks[]` holds family, exact algorithm, method, location, status and
  standard references. Public-key identifiers are discoveries. A verified
  ML-DSA or SLH-DSA signature validates that signature alone, possibly a
  self-signature or an issuer signature. A selected ML-KEM group validates
  the scanner's own inspection handshake.
- `pqc.status` summarizes individual checks in the order invalid, validated,
  discovered. With no PQC check, use not-observed for conclusive material,
  unknown for missing evidence or inventory-only for untested configuration.
  Never interpret a status as a conclusion about the whole resource.
- `pqc.actions` can remain nonempty regardless of status. Check missing
  issuers, invalid signatures, trust, classical fallback, expired certificates
  and renewals within 30 days. `pqc.moduleValidation` stays unknown.
- `scan.issues` records API gaps separately from `scan.listed` object counts.
  `scope` records the namespace and enabled adapters. `namespaceReadiness`
  uses the same scoring function as the full scan. The reserved `_unscoped` key
  identifies explicit endpoints.

## Hybrid KEX readiness score

The readiness score is a **Hybrid KEX readiness** measure for live TLS paths
that KubePQC was able to assess. It is not a general security score, a
post-quantum certification, or proof that ordinary client traffic negotiated
hybrid KEX.

Only explicitly requested endpoints, Ingress termination points, and Service
paths are eligible. TLS Secrets, cert-manager Certificates, mesh enrollment,
open-port inventory, and cluster-discovery errors are intentionally excluded:
they are useful inventory or configuration evidence, but do not demonstrate a
live TLS key exchange.

Service paths enter the TLS scope only when the Service port indicates TLS:
its name or `appProtocol` contains a TLS protocol marker, or its port is one
of `443`, `8443`, `9443`, or `10443`. To include a non-standard TLS port,
annotate the Service with a comma-separated port list:

```yaml
metadata:
  annotations:
    security.kubepqc.io/tls-ports: "8444,10443"
```

Other TCP ports remain open-port inventory and do not reduce readiness
coverage. A TLS handshake failure on an eligible path is still reported as
needs-assessment evidence, with its error category and remediation hint.

For every eligible path with conclusive hybrid, TLS 1.3 classical-fallback, and
TLS 1.2-fallback probes, KubePQC assigns:

| Observed KEX posture | Points |
| --- | ---: |
| Hybrid KEX required | 100 |
| Hybrid KEX available with fallback | 75 |
| Hybrid KEX not observed | 0 |

The score is the equal-weight average of those assessed paths. Equal weights
are deliberate: KubePQC does not infer business impact from names, ports, or
namespaces. A future policy may add user-supplied, auditable criticality
weights.

KubePQC reports eligible, assessed, and unassessed path counts plus evidence
coverage (`assessed / eligible`). It returns no score when zero paths were
assessed, rather than reporting `0/100`. Unreachable and inconclusive paths
reduce coverage and prevent a complete-readiness conclusion; they are not
silently treated as either secure or vulnerable.

Certificate trust and certificate signature algorithms remain separate from
this score. A classical certificate does not erase observed hybrid KEX
capability, while hybrid KEX does not establish PQC certificate authentication.

## Certificate signature inventory

KubePQC describes the chain supplied during the initial successful TLS
inspection or in a TLS Secret. It retains metadata only. PEM/DER bytes,
private keys and raw TLS traffic stay out of reports, metrics and logs.
Additional adapters can supply [PKI](pki-identity.md) or [node certificate
metadata](node-files.md). The following fields are additive.

| Field group | Meaning |
| --- | --- |
| `certificatePublicKey*` | Subject public-key algorithm, family, OID, legacy status, explicit recognition, and Go X.509 validation support. |
| `certificateSignature*` | Certificate signature algorithm, family, OID, legacy status, explicit recognition, and Go X.509 validation support. |
| `certificateSignatureVerification` | ML-DSA or SLH-DSA signature-check result, distinct from algorithm recognition and certificate trust. |
| `certificateChain` | Non-secret algorithm and PQC-signature verification inventory for each available certificate, leaf to root. |
| `certificateIssuer`, `certificateSubject` | X.509 distinguished names on the TLS path or TLS Secret. Other adapters omit the subject and hash the issuer. |
| `certificateType`, `certificateClassification` | Type by constraints and EKU, plus algorithm composition. A mixed key and signature indicate a mixed certificate, independent of transport. |
| `tlsSamples` | Selected version, cipher and optional group for each successful offer. Each offer can reach a different Service backend. |
| `inventory` | Versioned v1alpha1 domain, component, evidence state, normalized properties, algorithms and optional node certificate entries. |
| `certificateNotBefore`, `certificateExpiresAt` | Certificate validity bounds in UTC. |

The older `certificateAlgorithm` and `certificateBits` fields are preserved for
report consumers; they mirror signature name and public-key size respectively.
New consumers should use the independent field groups above.

`classical` identifies algorithms KubePQC can recognize today, including RSA
and ECDSA. `post-quantum` is reserved for recognized PQC algorithms supported
by the active Go X.509 parser. `unsupported` means the OID is a standardized
post-quantum algorithm that KubePQC recognizes but the bundled Go X.509 parser
does not yet fully implement. The initial table includes ML-DSA-44/65/87 and
all FIPS 205 SLH-DSA SHA2 and SHAKE parameter sets. `unknown` is an
unrecognized OID and is never treated as either classical or post-quantum.

To avoid overloading that legacy status, every public-key and signature
algorithm also includes `recognition` (`recognized` or `unknown`) and
`x509ValidationSupport` (`supported`, `unsupported`, or `unknown`). For
example, an ML-DSA-65 OID is `recognized` even when its Go X.509 validation
support is `unsupported`; these values make implementation detection and
parser capability independently visible to API consumers.

This is an inventory, not proof of PQC authentication. In particular, a leaf
certificate with an `unsupported` ML-DSA or SLH-DSA OID still needs a
supported TLS/X.509 implementation, chain validation, and an issuing chain
that can be assessed before it can support an authentication claim.

Recognized ML-DSA and SLH-DSA algorithms additionally carry direct NIST
algorithm-standard references in their inventory metadata: FIPS 204 and FIPS
205 respectively. The top-level report records the NIST catalog version used
for those mappings. A standard reference means only that the algorithm is
standardized; it does not validate the implementation or its cryptographic
module. See [NIST alignment](nist-alignment.md) for the full claim boundary.

### ML-DSA verification and X.509 compatibility

KubePQC verifies pure ML-DSA-44, ML-DSA-65, and ML-DSA-87 certificate
signatures with the matching issuer public key, using the FIPS 204 parameter
set named by the certificate signature OID. `verified` means that signature
math succeeded for the supplied certificate bytes; it does not establish
chain trust, certificate validity, name constraints, or FIPS 140-3 module
validation. `invalid` means the bytes failed that check. `unsupported` means
the algorithm was recognized but its issuer key, chain material, or encoding
did not permit the ML-DSA check. Classical signatures remain verified only by
the Go X.509 path validator.

The bundled Go 1.27 build can negotiate ML-DSA TLS and validate ML-DSA
paths when supported by its selected crypto module. Older builds can lack
that capability. CIRCL checks individual signatures independently. A peer
that fails during TLS negotiation may expose no certificate at all. The
[certificate profiles](slh-dsa-interoperability.md) include ML-KEM public
keys, pure ML-DSA, pure SLH-DSA and HashSLH-DSA.

## Edge / Ingress

An Ingress finding represents the TLS termination point reachable through its configured hostname. It does not prove that the connection from that edge to the backend Service is encrypted.

A successful inspection is followed by three capability handshakes:

1. The default TLS client supplies the negotiated version, cipher, certificate
   material and [selected key exchange](https://go.dev/doc/go1.25#cryptotls).
2. A TLS 1.3 offer restricted to X25519MLKEM768, SecP256r1MLKEM768 and
   SecP384r1MLKEM1024 measures hybrid support. It records the group selected,
   without claiming that every offered group is supported.
3. A TLS 1.3 offer of X25519, P-256, P-384 and P-521 measures classical fallback.
4. A TLS 1.2-only offer measures pre-hybrid protocol fallback.

After an explicit rejection of the **default** handshake, a Go 1.27 build
can separately try a restricted standalone MLKEM1024 offer. A success is
capability evidence only. No default group, trusted path or readiness score
is inferred. Timeouts, disconnects, generic network errors and inconsistent
samples leave affected probes inconclusive. Explicit TLS alerts rejecting an
offer are scoped to that client and sample.

The normal inspection handshake is `negotiated` evidence for that probe. A
successful forced-hybrid handshake is separately recorded as `advertised`
capability evidence; it does not establish that ordinary traffic negotiated
hybrid KEX.

| Result | Meaning |
| --- | --- |
| `Hybrid-Required` | Hybrid probe succeeds, while the peer explicitly rejects both the classical-only TLS 1.3 and TLS 1.2 offers. |
| `Hybrid-Ready` | Hybrid probe succeeds and classical fallback remains possible. |
| `Quantum-Vulnerable` | TLS 1.3 hybrid capability was not observed, or the endpoint only supports TLS 1.2. |
| `Unknown` | No conclusion could be reached for the finding. For an eligible live TLS path, this reduces readiness evidence coverage. |

Certificate validation is reported separately. An untrusted private CA does not hide observed hybrid capability, but it prevents a claim that the endpoint is correctly trusted.

`Hybrid-Required` concerns the TLS **key-exchange group**, not the certificate. A server may require the ML-KEM hybrid group while still presenting an RSA or ECDSA certificate. That protects session establishment from classical-key-exchange fallback but is not yet PQC certificate authentication.

## Gateway API

The optional gateway.networking.k8s.io/v1 list records configured HTTPS/TLS
listener names, ports and direct Secret references. It reads no Secret via
a reference, including cross-namespace references. A passthrough listener
is not evidence of termination. No Gateway address is probed.

## Linkerd workload enrollment

Linkerd evidence is configuration evidence, not a synthetic active mTLS test:

- A `linkerd-proxy` container is evidence that a workload is Linkerd-enrolled.
- A Linkerd sidecar alone does not prove that all workloads or every route use mTLS.

KubePQC labels these findings `Mesh-Observed` until it can correlate enrollment
and traffic-level evidence.

## cert-manager

When the optional `cert-manager.io/v1` API is installed, KubePQC records Certificate resources, Ready conditions, and their target Secret names. This lets the dashboard distinguish managed certificate inventory from unmanaged TLS Secrets.
