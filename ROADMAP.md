# Roadmap

KubePQC is evolving from an in-cluster TLS scanner into a **NIST-aligned
Enterprise Post-Quantum Cryptography Discovery, Assessment and Readiness
Platform**. The path is incremental: each module must share an evidence model,
avoid exporting sensitive material, and state what was observed, inferred, and
unknown. A roadmap item is not a claim that a compliance program, FIPS module
validation, or a full enterprise platform already exists.

## Current baseline

- Kubernetes TLS Secrets, Ingresses, Services, EndpointSlices, cert-manager
  resources, and Linkerd enrollment are inventoried locally.
- Eligible TLS endpoints are actively probed for normal TLS details, forced
  `X25519MLKEM768` capability, classical TLS 1.3 fallback, and TLS 1.2
  fallback. Forced-hybrid success is capability evidence only.
- Certificate public-key and signature algorithms are recorded independently.
  Recognized ML-DSA and SLH-DSA OIDs carry FIPS 204 and FIPS 205 mappings.
- The report carries schema, evidence, and NIST catalog versions. It emits an
  initial normalized, non-secret evidence record with distinct configured,
  advertised, negotiated, inventory-only, and unknown states. It does not yet
  provide a complete shared enterprise asset model, a general risk score, CBOM
  export, history, or FIPS 140-3 module-validation evidence.

See [NIST alignment](docs/nist-alignment.md) for the assessment boundaries.

## Foundations before broader discovery

1. **Shared inventory contract** — complete the initial versioned asset,
   evidence, finding, ownership, lifecycle, and migration-state schemas.
   Preserve the existing distinction between configured, advertised,
   negotiated, inventory-only, and unknown evidence. Add JSON and
   CycloneDX/CBOM export contracts with fixtures.
2. **Assessment engine** — extend the extracted pure hybrid-KEX assessment
   into a policy-versioned engine that maps raw
   algorithm evidence to NIST references, distinguishes asymmetric/symmetric,
   classical/hybrid/PQC use, exposes explainable risk inputs, and never turns
   algorithm recognition into FIPS validation.
3. **Standards governance** — maintain the reviewed, versioned NIST catalog;
   document source, effective date, compatibility, and migration impact for
   every update. Add controlled validation-evidence ingestion that defaults to
   `unknown` absent an authoritative record.
4. **Module architecture** — split discovery adapters, normalizers, evidence
   storage, assessment, reporting, and integrations behind stable interfaces.
   No discovery module may need access to another module's raw credentials or
   sensitive source material.
5. **Platform reliability** — complete informer-driven reconciliation, bounded
   cancellable probes, rate limits, retry/error classification, durable report
   history, authentication/authorization, retention controls, and audited
   least-privilege access.

No new discovery protocol or enterprise adapter should be added before the
shared contract and report compatibility fixtures are complete. EndpointSlice
TCP inventory remains opt-in because it is not TLS assessment evidence and can
create substantial traffic in large clusters.

## Incremental delivery phases

### Phase 1 — Expand transport and PKI assessment

- Complete TLS chain assessment, multiple-address discovery, and explicit
  configured/advertised/negotiated evidence fields.
- Add safe, independently testable adapters for SSH, QUIC/HTTP/3, DTLS, and
  selected mail/directory TLS protocols.
- Add ML-KEM, ML-DSA, SLH-DSA, hybrid, classical, and downgrade/fallback
  assessment mappings without claiming PQC authentication from KEX alone.

### Phase 2 — Kubernetes-native cryptographic inventory

- Add Gateway API, ingress-controller, service-mesh, cert-manager, API-server,
  kubelet, etcd, and node PKI adapters, each with narrowly scoped RBAC and
  evidence semantics.
- Keep workload enrollment/configuration separate from observed mTLS
  negotiation. Do not add node or control-plane access without a documented
  threat model and explicit operator authorization.

### Phase 3 — Host, application, and dependency discovery

- Introduce opt-in host collectors for certificate stores, SSH keys, Java
  keystores, providers, and configuration metadata.
- Add source, package, and dependency analyzers that record only necessary
  cryptographic evidence and component identities; do not export source code
  or secrets by default.

### Phase 4 — Enterprise infrastructure and identity

- Add consented adapters for databases, storage, cloud KMS/HSM services, Vault,
  network appliances/VPNs, and identity protocols (JWT, OAuth/OIDC, SAML, and
  Kerberos).
- Use provider-scoped read-only identities and module-specific retention and
  redaction rules.

### Phase 5 — Software supply chain

- Add container/artifact signing, Sigstore/Cosign, SBOM, CI/CD, and Git-signing
  evidence adapters.
- Produce deterministic CBOM exports linked to component and evidence IDs,
  rather than treating an SBOM alone as proof of cryptographic use.

### Phase 6 — Continuous assessment and readiness management

- Add centralized, access-controlled inventory history, change detection,
  scheduled/on-demand scans, regression alerts, migration workflows, and
  NIST-aligned reports.
- Track adoption and migration progress from recorded evidence and explicitly
  supplied business criticality. Publish score policy versions and coverage.

## Before the first public stable release

1. Finish the shared inventory and assessment foundations above for the
   community TLS scope, with compatibility tests and sample reports.
2. Verify least-privilege rendered RBAC, resource limits, malformed-input
   handling, dashboard/report authorization, and no-telemetry-by-default.
3. Add unit coverage for discovery, policies, cancellation, trust, standards
   mappings, assessment rules, and export contracts. Keep cluster tests in the
   explicit Minikube-only integration suite.
4. Publish multi-architecture images, SBOMs, signatures, provenance,
   dependency/image-vulnerability scans, support policy, and clean Minikube
   install/upgrade evidence.

## Explicit non-goals for the community scanner

- Exporting private keys, Secret values, raw traffic, certificate DER/PEM,
  kubeconfigs, bearer tokens, source code, or endpoint inventory to an
  external service by default.
- Treating a NIST-standardized algorithm as an implementation validation or a
  FIPS 140-3 module-validation result.
- Treating forced-hybrid evidence as proof that ordinary traffic negotiated
  hybrid KEX, or treating a PQC OID as proof of trusted PQC authentication.
- Guessing business criticality, asset ownership, or compliance status from
  technical metadata alone.
- Presenting a scanner finding as a security certification.
