# Optional Linux node evidence

The Kubernetes Node API yields versions and role labels. To collect additional
evidence, either supply reviewed files to a local collector or explicitly
enable the Linux DaemonSet. The scanner joins one snapshot to each visible
Node by exact name. A missing, invalid or expired report is a coverage gap.
A managed control plane that exposes no Node object cannot be inspected here.

## Helm profile

Create a dedicated, access-controlled ReadWriteMany claim in the release
namespace. It must support atomic file replacement and writes from UID/GID
65532. The scanner consumes it read-only. Add these values to an authorized
cluster-wide installation, replacing `node-evidence` with that claim's name.

```yaml
rbac:
  clusterWide: true
scanner:
  extendedInventory: true
  includeSecrets: false
nodeReports:
  existingClaim: node-evidence
  collect: true
  files: [proc-crypto]
```

This opt-in DaemonSet selects Linux nodes. It tolerates the usual control-plane
and legacy master NoSchedule taints. Other taints and placement policies may
prevent coverage. Use `nodeReports.nodeSelector` to narrow the rollout.
The collector needs no API token, network access, host namespace, runtime
socket or privileged mode. It emits a new snapshot every five minutes.

Every selected path must already be a regular, readable file on every
selected node. A missing hostPath of type File can prevent the container
from starting. Confirm these paths, file ownership, mount semantics and Pod
Security restrictions before rollout. Use reviewed offline exports if
hostPath is disallowed. The collector cannot establish where an administrator
or kubelet resolved a bind mount before container startup.

| Input name | Read-only host source | Information retained |
| --- | --- | --- |
| `proc-crypto` | `/proc/crypto` | Algorithm names in kernel Crypto API entries |
| `dpkg-status` | `/var/lib/dpkg/status` | Installed package families and accepted library versions |
| `apk-installed` | `/lib/apk/db/installed` | Recognized package families and accepted library versions |
| `openssl.cnf` | `/etc/ssl/openssl.cnf` | Selected group, protocol, cipher, signature and provider directives |
| `sshd_config` | `/etc/ssh/sshd_config` | Explicit global key exchange, signature, MAC and cipher directives |
| `ssh_host_rsa_key.pub`, `ssh_host_ecdsa_key.pub`, `ssh_host_ed25519_key.pub` | Matching files in `/etc/ssh/` | Parsed public key family and bit count |
| `ca-certificates.crt` | `/etc/ssl/certs/ca-certificates.crt` | Certificate, CA and self-issued CA counts and algorithm names |

Presence of an algorithm or package is inventory evidence. Explicit directives
show configuration. Neither establishes effective runtime settings, a
negotiated connection, certificate trust or module validation. The parser
does not run shell commands, load provider modules, evaluate conditional
rules or follow includes. An explicit SSH removal list is excluded. SSH
Match blocks and included files are marked as omitted. Self-issued means
the subject and issuer names match. Trust and self-signatures are untested.
Static libraries, non-Debian/non-Alpine package databases and unrecognized
package aliases may escape detection.

## Library versions and migration review

The node and SBOM adapters apply the same `pqc-libraries/v1` review.
The collector reads Debian package paragraphs with an installed status
and Alpine installed database records. It retains up to 32 distinct
allowlisted name/version pairs per source. Only bounded release numbers
and common package revisions are accepted. A missing, pre-release or
unrecognized version cannot trigger an upstream version comparison.
For Debian, package revisions and epochs remain visible where accepted.
The rule compares only the upstream release portion, following the
[Debian version field structure](https://www.debian.org/doc/debian-policy/ch-controlfields.html#version).

OpenSSL added upstream ML-KEM, ML-DSA and SLH-DSA support in the
[3.5.0 release on April 8, 2025](https://openssl-library.org/post/2025-04-08-openssl-35-final-release/index.html).
Recognized OpenSSL 1.x and 3.0–3.4 package versions trigger a review
of vendor changes, backports, alternative providers and migration plans.
Versions from the 3.5+ and 4.x lines receive a separate indicator.
Mixed inventories retain both the migration action and newer versions.
This rule concerns the upstream introduction of those algorithms only.
It performs no vulnerability or maintenance assessment.

For all releases, the active provider stays unknown. Applications can
[load a different provider](https://docs.openssl.org/3.5/man7/OSSL_PROVIDER-default/)
and choose implementations through
[property queries](https://docs.openssl.org/3.5/man7/property/).
Check actual application linkage, effective configuration and observed
handshakes before drawing conclusions. A package version never contributes
an algorithm check or a readiness score on its own.

## Optional public control-plane evidence

Use PEM public files only. The basenames below identify the expected
source, following [Kubernetes PKI conventions](https://kubernetes.io/docs/setup/best-practices/certificates/).
Set `nodeReports.certificateLayout` to `kubeadm` (default) for a PKI root
of `/etc/kubernetes/pki` or `minikube` for `/var/lib/minikube/certs`.
This setting resolves individual paths for the requested `nodeReports.files`.
It never mounts the root directory. Offline exports use the input names
in the first column regardless of the original path.

| Input name | Helm source relative to the PKI root unless absolute | Expected public evidence |
| --- | --- | --- |
| `cluster-ca.crt` | `ca.crt` | Cluster CA |
| `apiserver.crt` | `apiserver.crt` | API server serving certificate |
| `apiserver-kubelet-client.crt` | `apiserver-kubelet-client.crt` | API server client certificate for kubelet |
| `apiserver-etcd-client.crt` | `apiserver-etcd-client.crt` | API server client certificate for etcd |
| `etcd-ca.crt` | `etcd/ca.crt` | etcd CA |
| `etcd-server.crt` | `etcd/server.crt` | etcd serving certificate |
| `etcd-peer.crt` | `etcd/peer.crt` | etcd peer certificate |
| `sa.pub` | `sa.pub` | Service account public verification keys |
| `kubelet.crt` | `/var/lib/kubelet/pki/kubelet.crt` | Kubelet serving certificate |
| `kubelet-client.crt` | `/var/lib/kubelet/pki/kubelet-client.crt` if present | Dedicated public kubelet client certificate |
| `service-account.crt` | `service-account.crt` if present | Public service account certificate if available |

The [Minikube values](../examples/minikube-node-files.yaml) and
[dedicated claim](../examples/minikube-node-claim.yaml) target a single
Debian Minikube node with local etcd. Review all paths first. Worker nodes
typically lack control-plane files. Restrict the DaemonSet using
`nodeReports.nodeSelector` when the selected files exist only on a subset
of nodes. For heterogeneous layouts, collect reviewed exports offline
to cover nodes without the selected files.

A service account token can be verified with a
[public verification key](https://kubernetes.io/docs/reference/access-authn-authz/authentication/#service-account-tokens).
The collector reports public key algorithms, without reading or validating
tokens. Supply only a separately exported public certificate if a kubelet
client credential normally combines the certificate and key. Never mount
a private key, a kubeconfig or a full host PKI directory.

The node file record contains an aggregate, with up to 384 individual
certificate details per node. The collector prioritizes dedicated identity
files over the system CA bundle. It marks truncated details as partial.
Each accepted detail carries a certificate type, public key and signature
algorithm, key bits when available, classification, SHA-256 digest of the
issuer name and expiration time. A name digest can correlate observations.
It does not uniquely identify a CA key. No issuer or subject names enter
the imported report. Treat repeated issuers as sensitive metadata.
The filename indicates the intended role. Actual deployment, key possession,
certificate trust and live protocol use require separate evidence.

## Offline collection

Prepare a directory containing only approved regular files with the input
names above, then an empty dedicated output directory. The offline mode
additionally accepts **sanitized copies** named `containerd-config.toml`,
`crio.conf`, `docker-daemon.json`, `kubelet-config.yaml` and
`kube-proxy-config.yaml`. Keep credentials and internal addresses out of
these exports. Only selected TLS flags, cipher names, credential reference
indicators and registry verification settings are recognized. These five
inputs are excluded from the chart's host mount allowlist.

```sh
kubepqc --node-snapshot=worker-01 --node-input=./selected --snapshot-dir=./reports
```

This local operation uses no Kubernetes API. Use the exact Kubernetes node
name. To read prepared snapshots, mount the reports directory as the
`nodeReports.existingClaim` with `collect: false`, or supply
`--node-reports=./reports` alongside cluster-wide extended discovery.
See [workload inventory](workloads.md) for the read permissions and [the
repository guidelines](../AGENTS.md) for Minikube-only integration tests.

## Storage and confidence

The collector accepts fixed basenames under confined directory handles.
It rejects symlink inputs, non-regular files and oversized inputs. Limits are
16 MiB for Debian, 8 MiB for Alpine, 4 MiB for the CA bundle, 1 MiB for
kernel algorithms, 32 KiB per SSH public key, 128 KiB for service account
public keys, 1 MiB per dedicated certificate file and 512 KiB per configuration.
One snapshot under 128 KiB replaces the previous file at
`<node-name>.json`. Its schema is `kubepqc.node/v2`. The reader also accepts
fresh v1 snapshots with their original 14-input coverage. No keys, certificate
bodies, configuration text, account names, raw paths or host commands enter
the snapshot. Missing, rejected and partial input categories are listed in
**Host file coverage**. Missing inputs include sources intentionally omitted
and package managers for other distributions.

The reader checks the node name, fixed source ordering, allowed indicators,
counts, schema and canonical encoding. It rejects snapshots older than 24
hours or dated over five minutes ahead. Protect the shared claim. These
checks do not authenticate the writer. With the Helm collector enabled,
the scanner rejects reports whose supplied files differ from the selected
mounts. During an upgrade the first scan may precede the new snapshot. Every writer with full claim access
could replace another node's file. Use a trusted, isolated import process
where this matters. Retire obsolete files when removing or reusing node names.
Report history follows the configured [retention policy](storage.md).
