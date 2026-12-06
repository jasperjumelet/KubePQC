# Scanner scheduling

KubePQC discovers inventory before it sends active probes, then puts each
network operation on a bounded worker queue. `--max-concurrency` defaults to
8 and applies equally to explicit endpoints, Ingress and Service TLS probes,
and EndpointSlice port checks. Duplicate discovery records for the same target
and source are suppressed before a connection is opened.

Every probe receives the scan context. `SIGINT` and `SIGTERM` stop queueing
new work, interrupt context-aware TLS dials, and preserve only evidence that
completed before cancellation. The JSON report's `scan` object reports how
many operations were scheduled, completed, deduplicated, or left canceled;
it never fabricates endpoint evidence for work that did not run.

`--retry-attempts` defaults to one additional attempt. Retries are limited to
timeouts and temporary network failures, use a short cancellation-aware
backoff, and never retry malformed targets, certificate parsing failures, or
TLS capability results. A failed forced-hybrid handshake remains a capability
result, not a retryable success claim.

Probe failures retain their diagnostic reason and include a stable
`errorCategory` (`timeout`, `dns`, `connection-refused`, `tls-handshake`, or
`network`). Categories make large reports sortable without adding raw traffic
or secret material.

Scheduling changes only when connections are made. Findings retain the same
certificate, TLS version, cipher, trust, hybrid-KEX, classical-fallback, and
TLS 1.2 evidence. Private keys, Secret values, certificate PEM, raw traffic,
and credentials remain neither reported nor logged.
