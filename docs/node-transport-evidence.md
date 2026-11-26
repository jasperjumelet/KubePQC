# Node-to-node transport evidence

KubeLattice treats node transport as its own security hop. It is separate from
public HTTPS, workload TLS, and service-mesh policy: a secure result on one hop
does not prove another hop is protected.

## What the dashboard means

| Finding | Meaning |
| --- | --- |
| `Node-Transport-Classical` | Node-to-node encryption is configured, but the discovered transport uses conventional classical key exchange rather than ML-KEM. It is useful encryption today, but not post-quantum transport. |
| `Node-Transport-Not-Detected` | The discovered transport configuration does not enable its node-encryption mode. This does not prove the cloud or physical network is plaintext; it is simply outside the evidence KubeLattice can observe. |

KubeLattice does not emit `PQC-Ready` for node transport without direct,
algorithm-specific evidence of an ML-KEM-based transport handshake. Current
mainstream WireGuard and conventional IPsec configurations do not provide that
evidence.

## Evidence shown with each result

Each node-transport finding includes the object and setting used to reach its
conclusion. For the currently supported adapter this is:

```text
Configuration object: kube-system/cilium-config
Settings inspected: enable-wireguard, enable-ipsec, tunnel
```

This keeps the product-facing finding vendor-neutral while allowing an operator
to trace the result back to its source. The implementation is deliberately
adapter-based so future transport integrations can use their own configuration
or handshake evidence.

## Workload mutual authentication

KubeLattice also reports `Workload-Mutual-Auth-Observed` when a discovered
network policy requires workload authentication. It is policy evidence only:
it does not prove every workload is enrolled, every request matched the policy,
or that the transport used post-quantum cryptography.

## Privacy and permissions

The chart requests `get` only for the named transport configuration object and
read-only access to the relevant network-policy resources. It does not read
flow logs, packet payloads, private keys, workload identities, or arbitrary
ConfigMaps. If an optional adapter is absent or unavailable through RBAC,
KubeLattice omits that evidence rather than guessing.
