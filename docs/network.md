# Network and service mesh inventory

Enable `scanner.extendedInventory` in Helm or pass `--extended-inventory`
with Kubernetes discovery. The network policy collectors require only
`list`. Cluster-wide resources are skipped during a namespaced scan.
Optional API versions unavailable in the cluster remain coverage gaps.
A permissions error should be reviewed separately.

| Scope | API group and version | Resources |
| --- | --- | --- |
| Namespaced | core/v1 | services |
| Namespaced, opt-in | core/v1 | configmaps |
| Cluster | networking.k8s.io/v1 | ingressclasses |
| Cluster | gateway.networking.k8s.io/v1 | gatewayclasses |
| Namespaced | gateway.networking.k8s.io/v1 | httproutes, backendtlspolicies |
| Namespaced | security.istio.io/v1 | peerauthentications |
| Namespaced | networking.istio.io/v1 | destinationrules, gateways |
| Namespaced | networking.istio.io/v1alpha3 | envoyfilters |
| Namespaced | gateway.envoyproxy.io/v1alpha1 | clienttrafficpolicies |
| Namespaced | policy.linkerd.io/v1beta3 | servers |
| Namespaced | policy.linkerd.io/v1alpha1 | meshtlsauthentications |
| Cluster | kuma.io/v1alpha1 | meshes |
| Namespaced | consul.hashicorp.com/v1alpha1 | servicedefaults |
| Namespaced | cilium.io/v2 | ciliumnetworkpolicies |

## Follow the connection

1. **Client to ingress or gateway.** Start with the controller class and
   listener policy. Review TLS versions, cipher and curve hints, client
   authentication and passthrough. For passthrough, inspect the terminating
   backend. Compare the configured settings with separate handshake results.
2. **Gateway to backend.** HTTPRoute records count parent and backend
   references and identify HTTPS redirects. Look for an accepted
   BackendTLSPolicy on each backend and check its CA and hostname settings.
   A redirect leaves backend TLS unknown.
3. **Workload to workload.** Compare [Istio inbound
   settings](https://istio.io/latest/docs/reference/config/security/peer_authentication/)
   and port overrides with outbound DestinationRule modes, subsets and
   port-specific settings. Verify selected workloads, inherited defaults
   and effective proxy rules. [Linkerd authorization
   policies](https://linkerd.io/docs/reference/authorization-policy/),
   Kuma CA selections and Consul defaults also need attachment and runtime
   evidence. The collector does not resolve every selector or infer that
   all traffic uses mTLS.
4. **Node and CNI.** [Cilium authentication
   policy](https://docs.cilium.io/en/stable/network/servicemesh/mutual-authentication/mutual-authentication/)
   and proxy termination settings are separate from transport encryption.
   Check node and peer coverage before relying on IPsec or WireGuard.
5. **Services and egress.** Named ports and application protocol labels
   identify potential TLS, messaging and VPN paths. LoadBalancer and
   ExternalName Services also produce inventory records. Confirm peer
   verification and negotiated key exchange independently. These records
   cannot reveal unobserved application traffic.

For Cilium, NGINX and Envoy configuration hints, separately enable
`scanner.includeConfigMaps` or `--include-configmaps`. This grants the
scanner process read access to all ConfigMap values in scope. The adapter
recognizes `cilium-config`, selected NGINX TLS settings and Envoy bootstrap
files named `envoy.yaml`, `envoy.yml` or `envoy.json`. Envoy and
[control plane documents](control-plane.md) share a cap of eight candidate
files per ConfigMap and 128 KiB per file.

The configuration collectors never dial endpoint references or resolve
Secrets. They retain Kubernetes resource identities, allowlisted policy
values, counts, canonical algorithm labels and review actions. Exports and
persisted scan history contain these findings without arbitrary policy
contents, URLs, credentials or identity lists. A configured hybrid group
records a setting. It cannot establish negotiation, certificate trust,
effective enforcement or FIPS module validation.

For reported per-hop observations, see the [flow format](supply.md#traffic-samples).
Service references on API aggregation and webhook registrations are matched
to existing scanner handshakes by exact Service namespace, name and port.
This can show whether the scanner reached that Service. Authentication of
the actual API server connection remains unknown.
