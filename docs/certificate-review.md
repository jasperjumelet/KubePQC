# Certificate review

Open **Certificate worklist** to plan renewals and post-quantum migration. One row
groups every observation of the same certificate in a scan. For example, a
shared intermediate expiring in three weeks creates one renewal task. Check
its locations to identify the chains and applications to test together.

The review is read-only. It uses existing TLS observations and Kubernetes
list results. It adds no network probes or individual Secret reads and
never issues, renews or replaces certificates.

Use **All actions → PQC migration** to include classical keys or signatures even
when a higher priority applies. Search for a resource, issuer, hostname, certificate
fingerprint or public key hash. **Export filtered CSV** includes all matching pages
with one row per selected location. Priority, recommendations and key reuse counts
remain scan-wide. Treat exported infrastructure metadata as sensitive. **Export
JSON** always downloads the entire scan. **Certificate sources** lists the
underlying PKI findings. TLS samples remain under **TLS endpoints**.

## Work through a scan

Check coverage first. Review each item's reasons and suggested steps. The
highest priority applies across its locations. Within a priority, the earliest
known expiry comes first. All dates are evaluated at the scan time.

| Priority | Examples | Suggested response |
| --- | --- | --- |
| `fix` | Expired, not yet valid or signature verification failed | Check clocks, chain order and active consumers. Replace invalid certificates and check the rollout. |
| `renew` | Expires within 30 days | Confirm automatic renewal or schedule reissuance. Verify the served fingerprint after reload. |
| `review` | Failed TLS identity check, different Ingress leaf, shared key, uncertain algorithm or renewal due | Investigate the evidence. A scheduled renewal time alone cannot establish failure. |
| `plan` | Expires in more than 30 and at most 90 days, classical public key or classical issuer signature | Test issuer and client support. Distribute replacement CA trust before retiring the old chain. |
| `monitor` | No current action triggered | Recheck after changes and review coverage gaps. |

An issued CertificateSigningRequest (CSR) can outlive a deployment. If a
certificate appears only in issued CSRs, confirm deployment first. The review
skips date-based expiry and renewal alerts for these certificates.

The `classical`, `pqc`, `hybrid-mixed` and `unknown` labels describe the public
key and signature **of one certificate**. A mixed profile combines a classical
algorithm with a post-quantum one. ML-KEM is for key encapsulation. Assess
authentication signatures separately. Even a verified signature leaves client
trust, hostname checks, negotiated TLS key exchange and module validation as
separate questions. Certificate inventory has no effect on the hybrid key
exchange readiness score.

## Coverage and permissions

The [Helm chart](../charts/kubepqc/README.md#rbac) defaults to one namespace
with Secret inventory disabled. Enabling `scanner.includeSecrets` grants
`list` on **all Secret contents in scope**. The scanner selects TLS Secrets.
Prefer `scanner.secretNamespaces` during cluster-wide discovery to limit access.

KubePQC links listed TLS Secrets by namespace and name to Ingress TLS entries,
terminating Gateway TLS or HTTPS listeners, cert-manager Certificates and
mounted direct or projected Pod volumes. Cross-namespace Gateway references
are excluded. A mount describes configuration only. A Pod reference alone
cannot identify a TLS Secret and generates no missing-certificate alert.

For an explicit Ingress TLS host, the scanner compares the Secret leaf with
the default TLS observation for that same Ingress and host on port 443.
`different` warrants checking SNI, controller reload and upstream TLS
termination. A `match` applies only to that observation. Missing comparisons,
including wildcard hosts, remain `unknown`.

For cert-manager the worklist compares the reported expiry to the Secret
leaf and notes when the scheduled renewal time has passed. An explicitly
stale Ready condition suppresses old status dates. The API lists are read
at different times. Repeat the scan after a rollout before treating an
expiry mismatch as a configuration problem.

### Optional cluster certificates

Enable `scanner.clusterCertificates` with `rbac.clusterWide=true` and an empty
`scanner.namespace`. For CLI discovery without Secret access, omit the
namespace and use `--discover --cluster-certificates --include-secrets=false`.
This option works independently of Secret inventory. It grants cluster-wide
`list` on the following full API objects when the chart manages RBAC.

| API group and version | Resources | Fields inspected |
| --- | --- | --- |
| `certificates.k8s.io/v1` | `certificatesigningrequests` | Issued `status.certificate` |
| `certificates.k8s.io/v1` | `clustertrustbundles` | `spec.trustBundle` |
| `apiregistration.k8s.io/v1` | `apiservices` | `spec.caBundle` |
| `admissionregistration.k8s.io/v1` | `validatingwebhookconfigurations`, `mutatingwebhookconfigurations` | Each webhook's `clientConfig.caBundle` |

Each configured CA is inspected independently. Bundle order conveys no
signing relationship. Deployment and client trust remain unconfirmed.
Unavailable API versions appear in `scan.unavailable`, list errors in
`scan.issues`. Unissued CSRs and absent optional bundles supply no certificates.
The collector limits each object to 2 MiB of encoded certificate fields,
256 webhook entries and 256 certificate blocks. Issued chains are limited
to 32 certificates. Check for incomplete results when reviewing large bundles.

## Report and privacy

In `/api/report`, `certificateReview.version` is `certificates/v1`. Older
snapshots may lack this index. Each item's `fingerprint` is the lowercase
hex SHA-256 digest of the complete DER certificate. Resolve each zero-based
location as `findings[finding].certificateChain[position]` in the same report.
The positions include intermediates and any supplied roots.

`sameKeyCount` counts distinct certificates sharing the SHA-256 digest of
the DER SubjectPublicKeyInfo (`spkiSha256`), including the current certificate
when known. Reissuance or cross-signing can explain a count above one. If
key rotation was intended, verify that the replacement key digest changed.

`certificateReview.incomplete` lists finding indexes with missing or partial
certificate data. `scan.certificateGaps` lists declared TLS Secret references
outside scope, affected by a list failure or absent from the TLS inventory.
Confirm the scope, permissions and Secret type before concluding a Secret is
missing.

The review exports metadata only. Raw certificates, private keys and Secret
values stay out of reports. Cluster certificate findings omit subjects and
hash issuer names. TLS and Secret findings can retain names. Restrict
access to the dashboard, reports and [optional history](storage.md) because
resource names, hostnames and fingerprints can reveal internal relationships.
