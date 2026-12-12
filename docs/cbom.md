# CycloneDX cryptography inventory

Open **CBOM** in the dashboard. Select a namespace before downloading the
document. Search narrows the displayed table. **Download CBOM** includes the
entire selected namespace, while **Export JSON** includes the full report
across all scanned namespaces. A namespace filter is not authorization.
Protect the dashboard, stored snapshots and downloads as internal data.

KubePQC generates [CycloneDX 1.6 JSON](https://cyclonedx.org/docs/1.6/json/)
from one scan. This is a partial inventory. It does not certify cryptographic
modules or establish that a component is safe to deploy.

## Using the evidence

1. Select **Workloads** and inspect the container records for a controller.
   A Pod can use a different digest from the current template during a rollout.
   Template and Pod records stay separate. Check the digest type before comparing
   an image configuration ID with a registry manifest.
2. Open **Images** or **Libraries** to review matched dependencies and versions.
   A missing BOM or unresolved identifier is a coverage gap. No library finding
   does not establish an absence of cryptography. Supply a [build inventory](bom-import.md)
   or generate a partial inventory from a [local image archive](image-scan.md).
3. In **CBOM**, select a component and follow **Referenced by** to find affected
   applications, or **References** to inspect dependencies. The inventory includes
   links from workload to container record, image digest and library. Secret
   references only connect to a certificate if the scan saw its public metadata.
4. A Service selector is a possible association with a Pod. KubePQC compares
   selectors against Pod labels in memory in the same namespace. It stores up
   to 64 Service names per Pod and flags truncation. No label values are exported.
   The Service's TLS sample cannot identify the serving replica, the container
   handling traffic or a mesh policy in force for a given request.
5. For a certificate, examine the public key and issuer signature independently.
   Use **Certificate worklist** to plan remediation, then **Changes** to check
   the next scan. For SSH check configured key exchange separately from host
   authentication. For mesh policy and SSH limits see [workloads and nodes](workloads.md).

## Export contract

- Select `--output cbom` instead of `--output json` on a CLI scan. The same scope
  and opt-in flags apply. Check the exit status and keep the JSON report for
  detailed coverage issues, inspection methods and remediation. The export can
  be produced for a partial scan.
- `GET /api/cbom` returns the latest snapshot. Use `?namespace=shop` for one
  namespace or `?namespace=_unscoped` for cluster and non-namespaced entries.
  Omitting the filter includes the full selected scan. Container images and
  libraries are included via in-scope containers. Node records stay unscoped.
  `id` selects an authorized history entry and `at` optionally pins the exact
  `generatedAt` timestamp. A changed timestamp returns HTTP 409. Unknown,
  duplicate or malformed query parameters are rejected.
- The `kubepqc:export` metadata property identifies `cbom/v1`. Other properties
  record the assessment version, standards catalog, collection settings and
  known coverage gaps. A false gap flag applies to enabled sources only.
  Missing or disabled sources and older reports may leave entire domains absent.
- Deterministic `bom-ref` identifiers connect components through `dependencies`.
  Algorithms, protocols, certificates and public key identifiers use the
  `cryptographic-asset` component model. Certificate hashes cover DER. Public
  key hashes cover SubjectPublicKeyInfo. Neither includes any key bytes.
  The graph omits subject and issuer names, raw certificates and original input
  documents. Resource names, addresses, fingerprints and versions remain sensitive.
- A graph edge may represent a declaration, an imported dependency or a
  scanner observation. The source and evidence properties on the referring
  component explain the relationship. A negotiated TLS group is specific to
  the scanner's connection. No eBPF capture, SSH connection, live container
  execution or vendor PKI integration is involved.
- The cluster export contains multiple subjects. It is not a single-image
  attestation and cannot serve as a per-image input to `--bom-dir`.
