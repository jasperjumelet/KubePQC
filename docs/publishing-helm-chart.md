# Publishing the public Helm chart

KubePQC publishes its Helm chart as an OCI artifact in GitHub Container
Registry (GHCR). OCI charts are versioned, immutable packages stored beside the
container image; they are installed with `oci://...` and do not use `helm repo
add` or an `index.yaml` file.

## One-time repository setup

1. Create a public GitHub repository at `jasperjumelet/kubepqc` and push
   the default branch. GitHub detects the Apache-2.0 license from `LICENSE`.
2. In repository **Settings → Actions → General**, allow workflows to read and
   write packages.
3. After the first release has pushed the image and chart, set each GHCR
   package to public in its package settings. You can also use the GitHub CLI:

```sh
gh auth login
gh api --method PATCH /user/packages/container/kubepqc -f visibility=public
gh api --method PATCH /user/packages/container/charts%2Fkubepqc -f visibility=public
```

If the second command reports that the package cannot be found, open the
Packages page for the repository and copy the package name shown there; GHCR
package names can differ for an organization-owned repository.

## Release a chart manually

Set the release version only in [`version.txt`](../version.txt). The `make
check-version` command ensures the required literal `version` and `appVersion`
fields in `Chart.yaml` match it. Chart versions must be valid SemVer and must
never be overwritten in an OCI registry.

```sh
export KL_VERSION="$(tr -d '\r\n' < version.txt)"
make helm-lint
make package
helm push "dist/kubepqc-${KL_VERSION}.tgz" oci://ghcr.io/jasperjumelet/charts
```

The current image must exist before users install the chart. Build and publish
it as a multi-platform image, then sign it if Cosign is configured:

```sh
docker login ghcr.io
docker buildx build --platform linux/amd64,linux/arm64 \
  --tag "ghcr.io/jasperjumelet/kubepqc:${KL_VERSION}" --push .
cosign sign --yes "ghcr.io/jasperjumelet/kubepqc:${KL_VERSION}"
```

Consumers install a public OCI chart without authentication:

```sh
helm upgrade --install kubepqc oci://ghcr.io/jasperjumelet/charts/kubepqc \
  --version 0.1.1 --namespace kubepqc-system --create-namespace
```

## Automated releases

The repository workflow at `.github/workflows/release.yml` publishes the image
and chart whenever a Git tag such as `v0.1.1` is pushed. Before tagging, update
`version.txt`, run the CI checks, and create a GitHub release:

```sh
git tag -a v0.1.1 -m "KubePQC 0.1.1"
git push origin v0.1.1
gh release create v0.1.1 --generate-notes
```

For public discovery, submit the released chart to [Artifact Hub](https://artifacthub.io/).
Artifact Hub indexes OCI Helm repositories and provides searchable metadata;
it does not host the chart or grant registry access. Its listing should link to
the GitHub repository, the GHCR OCI URL, `LICENSE`, and `SECURITY.md`.
