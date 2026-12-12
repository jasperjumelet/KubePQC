# Node and workload inventory

Enable `scanner.extendedInventory` in the Helm chart or pass
`--extended-inventory` with Kubernetes discovery. The collector uses
read-only Kubernetes lists. It reuses the existing Pod list, including
unscheduled and completed Pods still retained by the API.

| Scope | API group | Resources | Verb |
| --- | --- | --- | --- |
| Selected namespace or all namespaces | core/v1 | pods, replicationcontrollers | list |
| Selected namespace or all namespaces | apps/v1 | deployments, replicasets, daemonsets, statefulsets | list |
| Selected namespace or all namespaces | batch/v1 | jobs, cronjobs | list |
| Cluster-wide installation only | core/v1 | nodes, namespaces | list |

A Node row reports the exposed OS image, kernel version, architecture,
kubelet version, container runtime and explicitly labeled roles. Unlabeled
nodes remain visible with unspecified roles. Hosted control planes absent
from the Node API need separate evidence. Namespace objects appear in their
own namespace filter, including empty namespaces in cluster-wide scans.

Each Pod or controller template reports individual containers under its
Kubernetes identity. Regular containers, init containers, restartable init
sidecars and ephemeral containers are separate entries. A controller
template records desired configuration. Runtime state and runtime image
digests only come from each actual Pod's matching container status. A
configured image digest and a runtime-reported digest may describe different
layers of an image index. Their mere difference does not establish tampering.

The collector extracts a small set of explicit TLS, signing, encryption and
identity flags, projected credential types, HTTPS health checks and selected
environment references. It reports names of recognized algorithms and
presence indicators. A reference to an encryption configuration cannot
establish which provider protects a particular stored object. A proxy,
CNI, CSI or database name is a component hint. Verify each communication
path separately. No shell is invoked, no Pod is entered and no image or
registry is fetched. Use [host file evidence](node-files.md) for additional
node indicators and approved image or SBOM evidence for library inventory.

Kubernetes list access can expose complete Pod specifications and literal
environment values to the scanner process. Restrict its service account.
Reports retain object and container identities, image basenames and eligible
digests, selected version and role information and normalized indicators.
They omit registry paths, arbitrary labels, raw command lines, free-form
environment values, file paths and credentials. History follows the general
[storage policy](storage.md).

## Application indicators

The collector reads fixed environment names and recognized command flags
only. A literal provider selector such as `oqsprovider` or `fips` records a
configuration hint. No module identity, approved operation or validation is
inferred. The scanner records the presence of KMS key, TLS key store,
client certificate and trust bundle references without storing identifiers
or paths. Explicit algorithm settings are matched against a restricted
grammar before they contribute configured evidence. Secret references in
environment variables are left unresolved.

Selected key wrapping and agreement, hashing and key derivation settings
also contribute algorithm names. For example, the
[JOSE identifier `ECDH-ES+A256KW`](https://www.rfc-editor.org/rfc/rfc7518#section-4.1)
identifies an ECDH configuration with AES-256 key wrapping. Envelope
encryption switches and data or key encryption key references are separate
observations. They cannot establish whether a workload encrypts any data.

The scanner asks for review when it sees an explicit
[Node.js TLS verification bypass](https://nodejs.org/api/cli.html#node_tls_reject_unauthorizedvalue),
[Vault skip-verification setting](https://developer.hashicorp.com/vault/docs/commands),
[Kafka plaintext transport](https://kafka.apache.org/44/security/security-model/)
or [PostgreSQL mode](https://www.postgresql.org/docs/current/libpq-ssl.html)
that permits unencrypted connections. A workload can override these settings
at runtime. Confirm the effective configuration and the actual destination
before acting on a finding.
