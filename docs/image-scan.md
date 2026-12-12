# Offline image inventory

Use a local, trusted, single-image Docker save archive. Run the scanner in
a restricted build environment with an appropriate memory limit. It needs
no registry access, Docker socket, Kubernetes credentials or network during
the scan. The tool reads the archive in place without extracting files or
running image code.

```sh
go run ./cmd/kubepqc-image --archive image.tar > image.cdx.json
```

Check the exit status before publishing the output. Use UTF-8 output redirection
and place the resulting JSON file in a dedicated [BOM import directory](bom-import.md).
Keep the archive itself out of that directory. Image layers and configuration
can contain sensitive information.

The output is a **partial library inventory** in [CycloneDX 1.6 JSON](https://cyclonedx.org/docs/1.6/json/).
Its container subject is named `local-image` and uses the SHA-256 digest of
the **image configuration**. Check this value against the exact identifier
reported by the runtime. An OCI index or manifest usually has a different
digest. KubePQC ignores unmatched subjects. Never substitute a digest based
only on a mutable image tag.

## What the scanner checks

- The outer archive must be an uncompressed Docker save tar with exactly one
  entry in `manifest.json`. Both legacy configuration filenames and
  `blobs/sha256/` references are supported. The scanner verifies the config
  digest and [ordered uncompressed layer DiffIDs](https://github.com/opencontainers/image-spec/blob/main/config.md#layer-diffid).
  It also checks the blob digest of content-addressed layers. These checks
  establish internal consistency only. Verify image provenance separately.
- Uncompressed and gzip-compressed tar layers are processed in manifest
  order. Replacements, [whiteouts and opaque directories](https://github.com/opencontainers/image-spec/blob/main/layer.md#whiteouts)
  remove superseded evidence. Links are never followed.
- Package sources include Alpine's installed database, Debian's dpkg status
  database and status fragments. Small executable ELF files are checked for
  embedded Go dependency metadata. The scanner reports only recognized
  package or module names with allowlisted version strings. Unknown release
  formats are omitted. No build settings, image URLs or paths appear in the
  report.
- Missing package databases, unsupported package managers, linked files,
  stripped binaries, Go standard library usage and unrecognized components
  can leave gaps. An empty inventory cannot establish the absence of
  cryptography. A listed dependency cannot establish runtime use or
  post-quantum support.

## Limits

Maximum sizes are 8 GiB for the archive, 4 MiB per manifest or config,
128 layers, 4 GiB total uncompressed layer data, 250,000 layer entries and
4,096 recognized release records before deduplication. Package metadata is
limited to 16 MiB per file and 64 MiB total. Executables above 64 MiB are
skipped. Eligible ELF inputs have a 512 MiB combined limit. Unsupported
archive structure, integrity errors or exhausted processing budgets stop
the scan without emitting an inventory.
