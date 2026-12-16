"""Synchronize release metadata without changing historical upgrade notes."""
import argparse
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OCI = "oci://ghcr.io/jasperjumelet/charts/kubepqc"
NUMBER = r"(?:0|[1-9][0-9]*)"
IDENTIFIER = rf"(?:{NUMBER}|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
VERSION = rf"{NUMBER}\.{NUMBER}\.{NUMBER}(?:-{IDENTIFIER}(?:\.{IDENTIFIER})*)?"


def replace(text, pattern, replacement, expected=1):
    result, count = re.subn(pattern, replacement, text, flags=re.MULTILINE)
    if count != expected:
        raise ValueError(f"Expected {expected} matches for {pattern}, found {count}")
    return result


def sync(version, web):
    chart = ROOT / "charts/kubepqc/Chart.yaml"
    data = replace(chart.read_text(), r"^version: .*", f"version: {version}")
    yield chart, replace(data, r"^appVersion: .*", f'appVersion: "{version}"')

    # The published 0.2.0 chart predates the new dashboard Service name.
    service = "kubepqc-kubepqc" if version == "0.2.0" else "kubepqc-dashboard"
    scope = " --set rbac.clusterWide=true" if version in ("0.2.0", "0.3.0") else ""
    for name in ("README.md", "docs/operator-guide.md", "docs/storage.md", "docs/get-started.md"):
        path = ROOT / name
        prefix = re.escape(OCI) + r" --version "
        data = replace(path.read_text(), prefix + r"[^\s`]+", f"{OCI} --version {version}",
                       expected=2 if name == "docs/operator-guide.md" else 1)
        install = f"helm install kubepqc {OCI} --version {version}"
        data = replace(data, re.escape(install) + r"(?: --set rbac\.clusterWide=true)?",
                       install + scope)
        if name in ("README.md", "docs/operator-guide.md"):
            data = replace(data, r"^(helm install kubepqc " + re.escape(OCI)
                           + r" .*\nkubectl port-forward service/)\S+",
                           rf"\g<1>{service}")
        yield path, data

    example = ROOT / "examples/cluster-history.yaml"
    yield example, replace(example.read_text(), r"^  tag: local-\S+-dev$", f"  tag: local-{version}-dev")

    if web:
        path = web / "src/lib/kubepqc-version.ts"
        yield path, replace(path.read_text(), r'^export const kubepqcVersion = "[^"]+";',
                            f'export const kubepqcVersion = "{version}";')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--web", type=Path, help="Optional local website checkout")
    args = parser.parse_args()
    version = (ROOT / "version.txt").read_text().rstrip("\n")
    if len(version) > 128 or not re.fullmatch(VERSION, version):
        parser.error("Use a SemVer image tag in version.txt, e.g. 1.2.3 or 1.2.3-rc.1")
    changes = {p: text for p, text in sync(version, args.web) if p.read_text() != text}
    for path, text in changes.items():
        print(path)
        if args.write:
            path.write_text(text)
    if changes and not args.write:
        raise SystemExit("Version mismatch. Run make sync-version.")


if __name__ == "__main__":
    main()
