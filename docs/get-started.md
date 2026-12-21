# Get started

Install KubePQC with Helm, open the dashboard and read your first scan. This takes about five minutes.

For alternative installation methods and details about namespaces and RBAC, see [Install with Helm](operator-guide.md#install-with-helm).

## Before you begin

You need a running Kubernetes cluster, [kubectl](https://kubernetes.io/docs/tasks/tools/#kubectl) and [Helm 3.8 or later](https://helm.sh/docs/intro/install/). By default, KubePQC reads Services and Ingresses across all namespaces. For a fresh install, Helm needs permission to create a read-only ClusterRole and a ClusterRoleBinding and to register the [PQCTransportPolicy CRD](namespace-enforcement.md#2-audit-live-paths). See [Tool setup](operator-guide.md#tool-setup) to check your tools.

1. Optional: create a local cluster. For testing, use [kind](https://kind.sigs.k8s.io/). kind runs each cluster as a Docker container, so start Docker first.

   ```sh
   kind create cluster --name kubepqc
   ```

2. Confirm that kubectl points at the cluster you intend to scan.

   ```sh
   kubectl config current-context
   ```

## Install

1. Install the published chart. The `--wait` flag holds the command until the dashboard Pod is ready.

   ```sh
   helm install kubepqc oci://ghcr.io/jasperjumelet/charts/kubepqc --version 0.4.1 --namespace kubepqc-system --create-namespace --wait
   ```

   This installs the dashboard in a dedicated namespace. If you cannot create namespaces, omit `--create-namespace` and replace `kubepqc-system` with an existing namespace throughout this guide.

2. Check that the dashboard Pod is running.

   ```sh
   kubectl get pods -n kubepqc-system
   ```

   Example output:

   ```text
   NAME                                 READY   STATUS    RESTARTS   AGE
   kubepqc-dashboard-57f65f95bd-4mbpc   1/1     Running   0          3m31s
   ```

## Open the dashboard

1. Forward the dashboard to your machine. Keep this terminal open.

   ```sh
   kubectl port-forward service/kubepqc-dashboard 8080:8080 -n kubepqc-system
   ```

2. Visit [http://127.0.0.1:8080/](http://127.0.0.1:8080/). The dashboard has no login, so keep access private.

> **Tip:** If port 8080 is already in use, kubectl reports `unable to listen on port 8080`. Change the first number, for example `8081:8080`, and visit port 8081 instead.

## What your first scan looks like

The first scan finishes about two minutes after the Pod starts. A new cluster has very little TLS to assess, so the results look sparse. On a new kind cluster, the dashboard shows three Services and no Ingresses.

![Cluster overview on a new cluster, with a readiness score of 0 out of 100](assets/get-started/first-scan-overview.png)

- **Hybrid KEX readiness** shows **0/100** with **1 of 1 paths assessed**. Only assessed TLS paths count toward the score, so one path decides it. A path scores 100 for required hybrid exchange, 75 for hybrid exchange with classical fallback and 0 when hybrid exchange is absent. A score of 0 here is expected and does not mean the install is broken.
- **kubernetes** is the Kubernetes API Service. It is the one TLS path KubePQC can assess. It negotiated a classical group (CurveP384), did not accept hybrid key exchange, allows classical TLS 1.3 and TLS 1.2 fallback, and presents an RSA certificate. The certificate path check also fails, because the certificate comes from the cluster's own CA rather than a system root.
- **kubepqc-dashboard** and **kube-dns** appear as **Inventory only** with **No TLS probe**. KubePQC lists them but has no TLS to assess.

![Findings table listing the kubernetes, kubepqc-dashboard and kube-dns Services](assets/get-started/first-scan-findings.png)

Open **Scan details** to check what was covered. It shows the discovery scope, how many objects were listed (listing an object does not mean its cryptography was assessed) and whether any network tasks failed.

Some views stay empty until you have more to scan:

- **Edge & ingress** is empty until the cluster has Ingresses.
- **Certificates** is empty on a new install, because TLS Secret inventory is off by default.
- **Needs action** shows the Kubernetes API Service.

To find a Service, type its name in the search box above the findings table, for example `kubernetes.default.svc`.

Optional: read the same results as JSON.

```bash
curl http://127.0.0.1:8080/api/report
```

```powershell
curl.exe http://127.0.0.1:8080/api/report
```

## Next steps

- [Read a scan](operator-guide.md#read-a-scan) explains the fields in each finding.
- [Compare TLS findings](operator-guide.md#compare-tls-findings) shows how two servers can differ.
- [Disable classical fallback](operator-guide.md#remediate-and-enforce-hybrid-tls) walks through restricting groups on Traefik, HAProxy and NGINX.
- [Helm values](operator-guide.md#helm-values) lists the install settings.
- [Troubleshoot or uninstall](operator-guide.md#operate-and-troubleshoot) covers common problems.

## Clean up

Press Ctrl+C in the port-forward terminal to stop forwarding. The scanner keeps running until you uninstall it.

1. Remove KubePQC from the cluster.

   ```sh
   helm uninstall kubepqc -n kubepqc-system
   ```

2. Optional: if you created the kind cluster only for this guide, delete it.

   ```sh
   kind delete cluster --name kubepqc
   ```
