# Compare scans

Select the report to inspect in **Scan history**. The comparison defaults to
the most recent earlier saved scan and lets you choose another baseline.
Without saved history, the latest report uses the immediately preceding
in-memory snapshot from `GET /api/previous`. A restart clears that baseline.
The view requires a second completed scan and a stable scanner instance.
The browser compares scanner snapshots locally. It uploads nothing.

Both reports must have matching scope, explicit endpoints, schema and evidence
versions. Give each cluster a distinct database scope. The comparison uses the
current scanner's history and cannot infer cluster identity from resource names.

- Compare TLS and certificate locations by resource kind, namespace, name,
  source and target. A matching name can represent a recreated resource.
  A changed certificate fingerprint with the same public key may indicate
  reissuance. Confirm whether a key rotation was intended. CA bundles are
  compared as unordered sets per configuration.
- Review changes in expiry and action codes on identical fingerprints across
  compatible certificate assessments. The namespace filter limits visible
  locations. The actions themselves have scan-wide scope.
- Compare default TLS negotiation, capability probes, fallbacks and identity
  checks independently. The results describe samples taken by the scanner.
- Compare image identifiers and projected configuration hints by workload,
  role and container. Templates and Pods are separate. A rollout can produce
  a set of digests. A runtime ID may describe the image configuration.
- With image inventories enabled, compare the combined set of recognized
  libraries, versions, protocols and algorithms across replicas for each
  container. Every observed ID must have a matching BOM in both scans to
  compare contents. Missing documents affect coverage. A changed BOM may
  reflect the inventory producer or a new build.
- In cluster scope, compare supplied node packages, SSH exchange settings
  and host key algorithms independently. A disappearing ML-KEM group
  warrants review when the new exchange list is known. Missing or partial
  settings leave coverage uncertain. Node names can be reused.
- Missing observations and incomplete scans limit conclusions. Confirm
  remediation on an accessible path. Changes do not modify readiness scores.

The dashboard retains its normal access controls. Restrict access to both
current and historical infrastructure metadata.
