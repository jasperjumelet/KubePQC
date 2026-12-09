# NIST alignment and assessment boundaries

KubePQC is being built as a **NIST-aligned Enterprise Post-Quantum
Cryptography Discovery, Assessment and Readiness Platform**. NIST alignment
is an architectural input to discovery, evidence collection, assessment,
risk prioritization, and reporting; it is not a report badge applied after a
scan.

The community scanner is the initial Kubernetes discovery adapter. It is not
yet an enterprise-wide inventory, a compliance certification product, or a
FIPS validation service. This document defines the claims it may make as the
platform expands.

## Claim boundaries

KubePQC records these independently. A report must never collapse them into
one `compliant` or `FIPS` status.

| Layer | What KubePQC may report | What it must not infer |
| --- | --- | --- |
| Algorithm standardization | A recognized algorithm maps to a published NIST algorithm standard, such as ML-KEM to FIPS 203. | That the deployed implementation is correct, approved for a particular use, or FIPS validated. |
| Implementation support | An observable endpoint, certificate, library, or provider advertises, configures, or negotiates the algorithm. | That the capability was used by ordinary production traffic or that its certificate chain is trusted. |
| Cryptographic validation | A separately supplied, authoritative validation record identifies a FIPS 140-3 validated module and its scope. | That use of a NIST-standardized algorithm means the module is validated. |
| Assessment | Evidence and applicable policy indicate a migration, transition, or readiness condition. | A security certification, legal compliance determination, or proof of quantum safety. |

`FIPS 203`, `FIPS 204`, and `FIPS 205` are algorithm standards. They are not
FIPS 140-3 module certificates. A module-validation claim requires a
verifiable validation identifier, module version, operating environment,
provider, and source; absence of that evidence is `unknown`, never `validated`.

## Standards catalog

The code-owned catalog in `internal/standards` is the sole machine-readable
vocabulary for NIST identifiers in reports. It has a `catalogVersion`, stable
IDs, titles, and kinds. A discovery adapter adds only direct algorithm mappings
to raw evidence; the assessment engine applies broader guidance according to
the asset type and policy profile.

| Topic | Reference | Current platform use |
| --- | --- | --- |
| ML-KEM key establishment | FIPS 203 | Map observed ML-KEM capability; existing TLS evidence is specifically hybrid `X25519MLKEM768` capability. |
| ML-DSA signatures | FIPS 204 | Map recognized ML-DSA certificate public-key or signature OIDs. |
| SLH-DSA signatures | FIPS 205 | Map recognized SLH-DSA certificate public-key or signature OIDs. |
| Key management | SP 800-57 | Future policy and migration guidance, including asset lifetime and key-management context. |
| Algorithm/key-length transition | SP 800-131A | Future policy rules for deprecated algorithms and transition planning. |
| Stateful hash-based signatures | SP 800-208 | Future scoped guidance for stateful-hash signature discovery; it is distinct from FIPS 205 SLH-DSA. |
| PQC migration | SP 1800-38 | Future migration-plan evidence and remediation guidance. |

Standards evolve. Changes to the catalog require a reviewed source reference,
effective date, compatibility notes, tests, and a catalog-version update.
Existing evidence is retained with the catalog version that assessed it so
historical reports stay reproducible.

## Required evidence model

Every future asset record and finding must carry the following without storing
private keys, Secret values, raw traffic, full certificate material, bearer
tokens, or kubeconfig contents:

```text
asset identity + location + owner (if observed)
discovery source + timestamp + evidence type + confidence
configured / advertised / negotiated state
algorithm, parameter/key-size, protocol, and standard mappings
implementation-support state + module-validation state
assessment policy/catalog versions + risk inputs + migration state
```

Evidence states are intentionally distinct:

- **Configured**: a static configuration or stored artifact names a mechanism.
- **Advertised**: an endpoint or provider offers a mechanism.
- **Negotiated**: an active, safe probe observed a completed protocol use.
- **Inventory-only**: metadata was found but cannot demonstrate live use.
- **Unknown**: the scanner could not determine the state.

The existing forced-hybrid TLS probe is advertised/capability evidence. It
does not prove that normal client traffic negotiated hybrid KEX. Certificate
inventory is also independent of transport evidence and does not establish
PQC authentication merely because an ML-DSA or SLH-DSA OID is recognized.

## Assessment and reporting requirements

The shared assessment engine will classify asymmetric, symmetric, hybrid, and
PQC mechanisms separately. It will identify quantum-vulnerable RSA and
elliptic-curve use where observed, preserve evidence gaps, and produce a
prioritized migration recommendation only from explainable inputs: exposure,
data confidentiality lifetime, certificate/key lifetime, criticality supplied
by the organization, migration complexity, and evidence confidence.

Risk scores must publish their policy version, inputs, weights, and any
unknown inputs. KubePQC must not guess business criticality from a hostname,
namespace, port, or package name. Reports and CBOM exports will include raw
asset evidence, NIST mappings, assessment results, and catalog/policy versions
so a security team can reproduce each conclusion.

## Current implementation status

Today, KubePQC maps recognized ML-DSA and SLH-DSA certificate OIDs to FIPS 204
and FIPS 205 and observed `X25519MLKEM768` hybrid capability to FIPS 203. The
TLS result remains evidence of forced hybrid capability, not a claim about the
default connection or FIPS 140-3 validation. A shared asset schema, risk
rules, CBOM export, validation-evidence ingestion, and continuous history are
planned work; see [ROADMAP.md](../ROADMAP.md).
