# Security policy

## Supported versions

Security fixes are made on the latest released version of KubePQC.

## Reporting a vulnerability

Please use the repository's GitHub Security Advisory "Report a vulnerability"
flow. Do not open a public issue for suspected vulnerabilities.

Include a clear description, affected version or commit, reproduction steps,
impact, and any proposed mitigation. Never include private keys, kubeconfigs,
tokens, Secret values, or sensitive endpoint details. We will acknowledge a
report within seven days and coordinate disclosure after a fix is available.

## Security boundaries

KubePQC performs local inventory and probes. It must not export private
keys, raw network traffic, Secret values, or kubeconfig contents. A finding is
evidence for the specific observation described in the report; it is not a
security certification or a guarantee of all network paths.
