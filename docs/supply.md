# Application files, images and reported usage

Use a dedicated read-only folder of **reviewed public inputs**. Keep Secrets,
password files, private keys, credentials, personal data and kubeconfigs out
of it. The scanner reads files locally. It never connects to a registry or
runtime socket, enters a Pod, executes supplied code or follows URLs.

```sh
bin/kubepqc --artifact-dir ./reviewed --output json
```

With Helm, set `scanner.artifactClaim` to a separate existing volume in the
release namespace. Imports require cluster scope or a standalone CLI run.
Keep RBAC and filesystem access to these volumes separate from node reports.
Treat imports as operator declarations. A writer can misattribute evidence.
Reports and PostgreSQL contain the same metadata, including supplied
resource identifiers, declared digests, algorithms and observed timestamps.

## Images and software bills of materials

1. Use the actual image digest from **Workloads**. Prefer the digest from the
   Pod status. If it is absent, a pinned image reference can match.
2. Place an SPDX 2.x, CycloneDX or Syft JSON package report in
   `sha256-<64 lowercase hex characters>.sbom.json`. Other supported JSON
   package reports still appear independently.
3. For selected files from a reviewed, flattened Linux image, use the directory
   `sha256-<64 lowercase hex characters>/`. Preserve the relative names
   `var/lib/dpkg/status` or `lib/apk/db/installed` for package databases.
   Include selected ELF files, dependency manifests, public certificate files
   and SSH or PEM public keys as needed. No archive extraction is performed.
4. Open **Images & SBOMs**. Search by digest to compare associated entries.
   The coverage numerator counts Pod containers with a linked SBOM or file
   observation. A container can occur once per Pod. Templates are separate.
   A tag, a mismatched runtime digest or conflicting SBOMs cannot establish
   a link. The scanner does not verify the declaration or document signature.

ELF and dependency results use limited byte markers for libraries, SDKs
and algorithms. Markers can be absent, misleading, or part of unused code.
Supported source extensions are checked for literal certificate and public
key PEM blocks. Escaped strings, packed executables and arbitrary source
expressions may be missed. Version findings follow the
[library review rule](node-files.md). An association does not establish
that an algorithm was active. Filenames are replaced by path digests.
Package metadata, source text, public keys and certificate bytes stay local.

### Small SBOMs in Helm

Instead of a claim, use one existing ConfigMap in the release namespace.
Create each key as `sha256-<64 lowercase hex characters>.sbom.json` with
a reviewed SBOM as its value. Set `scanner.sbomConfigMap` to its name and
`scanner.sbomDigests` to the corresponding list of hex strings without
prefixes. The chart accepts up to 32 entries. Use a claim for larger inputs.
Only selected files are mounted read-only. This works without permissions
to list ConfigMaps. Use a new versioned ConfigMap name for updates to
replace subPath mounts and partition scan history.

## Runtime samples

Each `*.usage.json` contains one reported Pod operation. Replace the example
timestamp with the actual time of the operation. Use short Kubernetes
identifiers and a canonical algorithm label. Sample metadata can match a
name reused by a newer Pod. Check the reporting period before attributing it.

```json
{"version":"kubepqc.usage/v1","namespace":"shop","pod":"cart-1","container":"web","operation":"sign","algorithm":"ML-DSA-65","observer":"application","observedAt":"2026-12-12T12:00:00Z"}
```

Supported operations are `encrypt`, `decrypt`, `sign`, `verify`,
`key-exchange`, `digest` and `derive`. Observers are `application`,
`opentelemetry` and `provider`. Each import is a separate observation,
independent of the workload template. Imported PQC names can establish
discovery only. They never increase handshake readiness.

## Traffic samples

Each `*.flow.json` describes a single observed connection hop. The source,
destination, namespace, optional destination namespace and observer appear
in the report. Use DNS-style resource names without addresses, URL paths,
credentials or user identifiers.

```json
{"version":"kubepqc.flow/v1","namespace":"shop","source":"cart","destination":"orders","destinationNamespace":"shop","hop":"service-to-service","observer":"envoy","tls":"TLS 1.3","group":"X25519MLKEM768","mutualTLS":true,"peerVerified":true,"observedAt":"2026-12-12T12:00:00Z"}
```

- Hops cover `pod-to-pod`, `pod-to-service`, `service-to-service`,
  `ingress-to-pod`, `external-to-ingress`, `apiserver-to-kubelet`,
  `apiserver-to-etcd`, `mesh` and `egress`.
- Supported observers are `envoy`, `istio`, `linkerd`, `cilium`,
  `opentelemetry`, `application`, `gateway` and `other`.
- Transport is `TLS 1.2`, `TLS 1.3`, `plaintext` or `unknown`.
  Omit unavailable group, mTLS and verification fields. Hybrid groups
  require TLS 1.3. See [network evidence](network.md) for policy semantics.

## Limits

Observation files accept only defined fields, up to 4096 bytes each.
Timestamps must be within 24 hours with at most one minute of future
clock skew. Rotate older files out of the input directory. A skipped or
invalid input appears in scan issues without a path or raw parser error.

Each traversal permits 20,000 entries, 16 MiB per file, 128 MiB of file
data and 5,000 output rows. Public material outside binaries has a 2 MiB
limit. SBOMs allow up to 20,000 packages and eight levels of nested
CycloneDX components. Hidden directories, symbolic links, package caches
and several known credential filenames are skipped. These exclusions are
a precaution. Only supply reviewed inputs.
