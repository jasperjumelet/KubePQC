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

## Maintainer notifications

The security workflow checks pull requests to main with CodeQL, govulncheck
and Trivy. Pushes to main and daily runs at 05:23 UTC also scan the locally
built image with Trivy and check repository practices with OpenSSF Scorecard.
Review pull request findings in the checks and main findings in
[code scanning](https://github.com/jasperjumelet/kubepqc/security/code-scanning).

On main, the workflow assigns open, unassigned code scanning alerts to
@jasperjumelet for GitHub notifications. This includes the existing backlog
on the first run. Manually clearing an assignment makes the alert eligible
again. No public issues are created.

Before enabling the workflow, check the following settings.

1. In [repository security settings](https://github.com/jasperjumelet/kubepqc/settings/security_analysis),
   use advanced CodeQL setup for this workflow. Disable default setup if active.
   Enable the dependency graph, Dependabot alerts and Dependabot security
   updates. The weekly version checks in dependabot.yml are separate.
2. On the repository, select Watch → Custom → Security alerts.
3. In [notification settings](https://github.com/settings/notifications),
   enable email for participating activity and Dependabot alerts. Include
   the Dependabot digest for lower severity findings.
