# Cryptographic evidence model

KubePQC separates endpoint capability evidence from certificate trust evidence.
Reports carry `schemaVersion` and `evidenceVersion`. The normalized evidence
record identifies the asset, discovery source, observation time, confidence,
and state (`configured`, `advertised`, `negotiated`, `inventory-only`, or
`unknown`). Assessment conclusions remain separate from those raw observations.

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

KubePQC records the leaf certificate presented by each successful live TLS
probe and the first certificate in every discovered Kubernetes TLS Secret.
This is certificate metadata only: PEM/DER bytes, private keys, and raw TLS
traffic are never added to a finding, report, metric, or log.

Each finding includes these independent JSON fields:

| Field group | Meaning |
| --- | --- |
| `certificatePublicKey*` | Subject public-key algorithm, family, OID, legacy status, explicit recognition, and Go X.509 validation support. |
| `certificateSignature*` | Certificate signature algorithm, family, OID, legacy status, explicit recognition, and Go X.509 validation support. |
| `certificateSignatureVerification` | ML-DSA or SLH-DSA signature-check result, distinct from algorithm recognition and certificate trust. |
| `certificateChain` | Non-secret algorithm and PQC-signature verification inventory for each available certificate, leaf to root. |
| `certificateIssuer`, `certificateSubject` | X.509 distinguished names. |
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

Go's standard `crypto/x509` parser currently does not parse ML-DSA public
keys or certificate signatures. It therefore cannot build or trust-validate
an ML-DSA certificate chain, and stock Go TLS cannot negotiate such a chain.
KubePQC decodes only the necessary ASN.1 algorithm identifiers, public keys,
signed TBSCertificate bytes, and signature bytes in memory; none are retained
in findings, reports, or logs. This limited verifier is an inventory aid, not
a replacement X.509 implementation.

## Edge / Ingress

An Ingress finding represents the TLS termination point reachable through its configured hostname. It does not prove that the connection from that edge to the backend Service is encrypted.

For each TLS endpoint KubePQC performs up to four handshakes:

1. A normal inspection handshake to collect TLS version, cipher suite, and certificate chain.
2. A forced `X25519MLKEM768` TLS 1.3 handshake to determine hybrid capability.
3. A TLS 1.3 handshake restricted to classical `X25519` and `P-256` to determine whether classical fallback remains allowed.
4. A TLS 1.2-only handshake to determine whether the pre-hybrid protocol remains enabled.

The normal inspection handshake is `negotiated` evidence for that probe. A
successful forced-hybrid handshake is separately recorded as `advertised`
capability evidence; it does not establish that ordinary traffic negotiated
hybrid KEX.

| Result | Meaning |
| --- | --- |
| `Hybrid-Required` | Hybrid probe succeeds, while both classical-only TLS 1.3 and TLS 1.2-only probes fail. |
| `Hybrid-Ready` | Hybrid probe succeeds and classical fallback remains possible. |
| `Quantum-Vulnerable` | TLS 1.3 hybrid capability was not observed, or the endpoint only supports TLS 1.2. |
| `Unknown` | No conclusion could be reached for the finding. For an eligible live TLS path, this reduces readiness evidence coverage. |

Certificate validation is reported separately. An untrusted private CA does not hide observed hybrid capability, but it prevents a claim that the endpoint is correctly trusted.

`Hybrid-Required` concerns the TLS **key-exchange group**, not the certificate. A server may require the ML-KEM hybrid group while still presenting an RSA or ECDSA certificate. That protects session establishment from classical-key-exchange fallback but is not yet PQC certificate authentication.

## Linkerd workload enrollment

Linkerd evidence is configuration evidence, not a synthetic active mTLS test:

- A `linkerd-proxy` container is evidence that a workload is Linkerd-enrolled.
- A Linkerd sidecar alone does not prove that all workloads or every route use mTLS.

KubePQC labels these findings `Mesh-Observed` until it can correlate enrollment
and traffic-level evidence.

## cert-manager

When the optional `cert-manager.io/v1` API is installed, KubePQC records Certificate resources, Ready conditions, and their target Secret names. This lets the dashboard distinguish managed certificate inventory from unmanaged TLS Secrets.
