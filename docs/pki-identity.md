# Certificate and PKI inventory

Use the smallest scope that answers your question. These options work
independently with Kubernetes discovery. The Helm chart disables them by
default. All additional Kubernetes API permissions below are `list` only.

| CLI flag | Helm value under `scanner` | Read scope |
| --- | --- | --- |
| `--extended-inventory` | `extendedInventory` | PKI APIs below, plus the other extended collectors |
| `--include-configmaps` | `includeConfigMaps` | ConfigMaps in the discovery scope, including the selected policy collectors |
| `--include-opaque` | `includeOpaque` | Opaque Secrets in the same scope as TLS Secrets. Requires `includeSecrets` or `--include-secrets=true` |

Kubernetes delivers the complete objects. Anyone with a Secret list grant
can read **every Secret** in that namespace. Field selectors reduce the
data requested but cannot narrow this permission. In cluster-wide mode
limit Secret access with `scanner.secretNamespaces`. ConfigMap access follows
the wider resource scope and can also reveal sensitive information.

## Certificate APIs

| API | Namespaced resources | Additional resources during cluster-wide discovery |
| --- | --- | --- |
| Core v1 | ServiceAccounts | — |
| certificates.k8s.io/v1 | PodCertificateRequests | CertificateSigningRequests, ClusterTrustBundles |
| cert-manager.io/v1 | Issuers, CertificateRequests, enrichment of the existing Certificate list | ClusterIssuers |
| spire.spiffe.io/v1alpha1 | — | ClusterSPIFFEIDs, ClusterFederatedTrustDomains |

Some API versions may be absent from a cluster. Missing APIs, access denial
and zero matching objects represent different levels of coverage.

For [cert-manager resources](https://cert-manager.io/docs/reference/api-docs/),
compare the requested key algorithm and issuer type with the public
certificate returned by the issuer. A CSR identifies the requested key and
signature algorithms. Parsing it never grants certificate trust or verifies
the request signature. The adapter recognizes provider configurations such
as Vault, ACME and external issuer references. It does not contact issuers,
resolve Secret references or assert that an issuer will sign a request.

The [SPIRE identity](https://github.com/spiffe/spire-controller-manager/blob/main/config/crd/bases/spire.spiffe.io_clusterspiffeids.yaml)
and [federation](https://github.com/spiffe/spire-controller-manager/blob/main/config/crd/bases/spire.spiffe.io_clusterfederatedtrustdomains.yaml)
resources provide configuration evidence. A SPIFFE URI marker in a
certificate says nothing about SVID issuance or peer authentication.
ServiceAccount inventory shows the automount preference. For pod-bound
certificates, inspect the corresponding PodCertificateRequests. These
retain the requested pod and ServiceAccount names within the namespace.
Names may be reused and do not prove which pod received a certificate.
The collector skips account tokens, UIDs and identity lookups.

## Read the certificate details

The first entry of `certificateChain` is the first supplied certificate.
The following fields are available on every entry, including each CA in
a supplied chain.

| Field | Interpretation |
| --- | --- |
| `publicKey`, `signature` | Separate algorithm identifiers, recognition and parser support. Unknown algorithms stay unknown. |
| `publicKeyBits` | RSA modulus size, ECDSA curve size, or the public key payload size for Ed25519 and recognized PQC keys. Zero means unavailable. These sizes do not measure equivalent security strength. |
| `issuer` | Issuer distinguished name for live TLS and TLS Secret certificates. The additional PKI collectors retain a pseudonymous issuer ID instead. |
| `notAfter` | UTC expiration in RFC 3339 format, or null when unavailable. |
| `certificateType` | Valid CA basic constraints take precedence. Explicit TLS server and client EKUs give `server`, `client` or `server-and-client`. Missing or inconclusive EKUs give `unknown`. A CA is labeled `ca`. |
| `classification` | Composition of the public key and signature algorithms on this certificate. |
| `signatureVerification` | Outcome of a separate per-signature cryptographic check where supported. |

Two classical algorithms yield `classical`. A recognized ML-KEM, ML-DSA
or SLH-DSA public key paired with an ML-DSA or SLH-DSA signature yields
`pqc`. One recognized classical algorithm and one recognized PQC algorithm
yield `hybrid-mixed`. For example, an Ed25519 public key signed by ML-DSA
has this mixed classification. Unknown identifiers and malformed profiles
give `unknown`. The classifier can recognize registered PQC identifiers
when Go has no native path verifier for them.

A mixed label never implies a composite signature or a hybrid TLS exchange.
An invalid signature can still contain two recognizable algorithms.
Check the signature result, expiration and verified trust path separately.
The inventory cannot determine how a workload actually uses a certificate
or which clients can interoperate with it.

## Parsing and privacy

The collector looks for public PEM and DER certificates in ConfigMap
data, ConfigMap binary data and Opaque Secret data. Adjacent certificates are grouped in
presented order when issuer and subject match. Unrelated CAs stay separate.
Each set uses the existing [certificate checks](slh-dsa-interoperability.md).
An issuer match or self-issued CA alone cannot establish trust. The report
retains the resource name and namespace, algorithm metadata and signature
checks. For these additional collectors, the issuer ID is `sha256:` followed
by the lowercase SHA-256 digest of the DER-encoded issuer distinguished name.
Identical encoded names yield the same ID. This is a correlation hint only.
An issuer can rotate keys without changing its name. A predictable name can
be guessed from its digest. Reports omit original field names, key bytes,
certificate bodies, issuer and subject names and full SPIFFE identifiers.

Node snapshots use the same issuer IDs. A compact snapshot stores each
public certificate's role, key algorithm, bits, signature algorithm, issuer
ID and expiration. The reader checks the accepted names, key sizes,
digest format and timestamp range and computes the classification again.
Snapshots carry no certificate bodies or verified signature claims.

A private key PEM label creates a marker only. No private key decoding or
matching is performed. A missing marker cannot exclude encrypted, DER or
other key formats. Review and rotate any genuine key exposed in a ConfigMap.
One object has a limit of 256 candidate certificates, each up to 256 KiB,
with sets of up to 32. Malformed PEM or reaching the candidate limit creates
an incomplete finding.
