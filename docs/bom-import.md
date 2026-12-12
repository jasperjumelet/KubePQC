# Import image SBOMs and CBOMs

Use this optional, offline input when a build pipeline already produces an
inventory for the exact container image running in a cluster. One matching
image digest can supply metadata to many workloads. The importer reads
local files and makes no registry calls or additional Kubernetes API requests.

## Prepare the input

Store one [CycloneDX JSON](https://cyclonedx.org/docs/1.6/json/) document
per `.json` file in a dedicated, read-only directory. Use version 1.5 for
software components or version 1.6 or [1.7](https://cyclonedx.org/docs/1.7/json/)
for both software and cryptographic assets. Keep credentials, keys and
other confidential material out of these files and any ConfigMap.

The document subject must have `metadata.component.type` set to `container`
and contain a `SHA-256` hash in `metadata.component.hashes`. Supply 64 hex
digits without a `sha256:` prefix. The following digest is illustrative.
Replace it with the image digest attested by the build pipeline. The image
name, tag, file name, package URL and hashes of nested components are never
used for matching.

```json
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "version": 1,
  "metadata": {
    "component": {
      "type": "container",
      "name": "payments",
      "hashes": [
        {
          "alg": "SHA-256",
          "content": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        }
      ]
    }
  },
  "components": [
    { "type": "library", "name": "openssl", "version": "3.5.1" },
    {
      "type": "cryptographic-asset",
      "name": "ML-KEM-768",
      "cryptoProperties": {
        "assetType": "algorithm",
        "algorithmProperties": { "primitive": "kem", "parameterSetIdentifier": "768" }
      }
    },
    {
      "type": "cryptographic-asset",
      "name": "TLS",
      "cryptoProperties": {
        "assetType": "protocol",
        "protocolProperties": { "type": "tls", "version": "1.3" }
      }
    }
  ]
}
```

Run discovery with `--workloads --bom-dir=/path/to/boms`. With Helm, place
the JSON files in an existing ConfigMap in the release namespace. Use a
dedicated ConfigMap managed only by trusted publishers. Set these values
in the chart.

```yaml
scanner:
  workloads: true
  bomConfigMap: reviewed-image-inventories
```

## Interpret the results

The importer compares the hash with in-scope image digests on each scan.
For multi-platform images, index, platform manifest and image configuration
digests can differ. A mismatch remains unmatched. Verify how the build
tool and the runtime identify the image before investigating missing data.

Only recognized library names, conservative release strings, algorithm and
protocol identifiers, and explicit certificate SHA-256 digests are retained.
Examples include OpenSSL, Go x/crypto, Bouncy Castle, Python cryptography,
liboqs, OpenSSH, RSA, ML-KEM, ML-DSA and SLH-DSA. An unrecognized release
string leaves the version blank. The importer reads nested `components`
and excludes `scope: excluded`, other container subtrees and related crypto
material. It ignores descriptions, external references, key material, raw
certificate fields, source paths and free-form properties. Repeated entries
for the same digest are combined and deduplicated.

Treat these as producer-declared inventory with limited confidence. Verify
the BOM's provenance in the build pipeline. KubePQC does not authenticate
the publisher or validate the complete CycloneDX schema. Library presence
alone cannot establish configuration, negotiated transport, implementation
support, trusted certificates or module validation. An empty inventory may
simply mean there were no recognized entries. Saved reports can retain the
projected metadata under the same [history policy](storage.md) as the scan.

## Limits and partial input

Only regular top-level `*.json` files and Kubernetes projected links to
`..data/<same filename>` within the configured directory are supported.
There are limits of 4,096 directory entries, 128 JSON files in filename
order, 4 MiB per file and 32 MiB read per scan. Each document is bounded
to 48 nesting levels below the root, 16,384 members per collection and
500,000 values. A directory over the entry limit is rejected entirely.
Unreadable files, malformed documents, duplicate fields, conflicting
subject hashes and limit violations produce a generic partial-input error.
Other valid files are still usable. Reports never include filenames or
decoder diagnostics. Valid documents for digests outside the current scope
are ignored.
