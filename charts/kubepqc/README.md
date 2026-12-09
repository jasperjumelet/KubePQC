# KubePQC

[![Artifact Hub](https://img.shields.io/endpoint?url=https://artifacthub.io/badge/repository/kubepqc&style=flat-square)](https://artifacthub.io/packages/helm/kubepqc/kubepqc)
[![Helm chart version](https://img.shields.io/badge/Helm%20Chart-0.1.1-0F1689?style=flat-square&logo=helm&logoColor=white)](https://artifacthub.io/packages/helm/kubepqc/kubepqc)
[![License](https://img.shields.io/badge/License-Apache--2.0-D97706?style=flat-square&logo=apache&logoColor=white)](https://github.com/jasperjumelet/kubepqc/blob/main/LICENSE)
[![Security policy](https://img.shields.io/badge/Security-Policy-16A34A?style=flat-square&logo=github&logoColor=white)](https://github.com/jasperjumelet/kubepqc/security/policy)

<!-- release-version: 0.1.1 -->

KubePQC is an in-cluster TLS and post-quantum readiness scanner. It discovers
TLS-relevant Kubernetes resources, performs local TLS capability probes, and
provides a dashboard, JSON report API, and Prometheus metrics. It does not
export private keys, raw traffic, Secret values, or kubeconfig contents.

`Hybrid-Ready` is evidence that an endpoint accepts the TLS 1.3
`X25519MLKEM768` hybrid key-exchange group. It is not evidence that ordinary
client traffic negotiated hybrid KEX, nor that the certificate uses
post-quantum authentication.

## Prerequisites

- Helm 3.8 or newer with OCI registry support.
- A Kubernetes cluster where you are authorized to create the release namespace
  and its chart-defined cluster-wide, read-only RBAC resources.
- A container runtime that can pull the public KubePQC image from GHCR.

This repository's supported test environment is Minikube. Confirm the active
context before running the installation command:

```sh
kubectl config current-context
```

Continue only when the output is exactly `minikube`.

## Installation

```sh
helm --kube-context minikube upgrade --install kubepqc \
  oci://ghcr.io/jasperjumelet/charts/kubepqc \
  --version 0.1.1 \
  --namespace kubepqc-system \
  --create-namespace
```

The default installation is a `ClusterIP` service and uses cluster-wide,
read-only inventory permissions. Review the rendered RBAC before installing:

```sh
helm template kubepqc oci://ghcr.io/jasperjumelet/charts/kubepqc \
  --version 0.1.1 > kubepqc-rendered.yaml
```

## Configuration

| Value | Default | Description |
| --- | --- | --- |
| `image.repository` | `ghcr.io/jasperjumelet/kubepqc` | KubePQC container image repository. |
| `image.tag` | chart app version | Image tag to deploy. |
| `scanner.scanInterval` | `5m` | Interval between active scans. |
| `scanner.timeout` | `8s` | Timeout for each TLS handshake. |
| `scanner.includePodEndpoints` | `false` | Opt in to inventory-only TCP checks of ready EndpointSlice addresses; this can create substantial traffic in large clusters. |
| `scanner.trustedCABundle` | empty | Additional PEM CA roots for private PKI. |
| `rbac.clusterWide` | `true` | Create cluster-wide read-only inventory RBAC. |
| `service.type` | `ClusterIP` | Kubernetes service type for the dashboard. |

For a namespace-restricted deployment, set `rbac.clusterWide=false`, set
`scanner.namespace`, and supply equivalent namespace-scoped RBAC for the
selected ServiceAccount.

## Dashboard and metrics

Keep the dashboard private by using a local port-forward:

```sh
kubectl config current-context
kubectl --context=minikube -n kubepqc-system port-forward \
  service/kubepqc-kubepqc 8080:8080
```

Open `http://localhost:8080`. The application also serves `/api/report`,
`/metrics`, and `/healthz`.

## Links and support

- Website: [kubepqc.com](https://www.kubepqc.com)
- Source and issues: [github.com/jasperjumelet/kubepqc](https://github.com/jasperjumelet/kubepqc)
- Support and bug reports: [GitHub Issues](https://github.com/jasperjumelet/kubepqc/issues)
- Security reports: [GitHub Security Policy](https://github.com/jasperjumelet/kubepqc/security/policy)
