# SLH-DSA certificate and TLS interoperability

KubePQC recognizes the twelve FIPS 205 algorithm identifiers assigned under
`2.16.840.1.101.3.4.3.20` through `.31`: SHA2 and SHAKE, each at 128s, 128f,
192s, 192f, 256s, and 256f. Recognition maps to FIPS 205 only; it does not
claim implementation correctness, approved use, certificate trust, or FIPS
140-3 module validation.

For an observed certificate chain, KubePQC can decode the certificate wire
format without retaining it and verify a *pure* SLH-DSA certificate signature
against the next issuer's subject public key using CIRCL v1.6.2. The check uses
the certificate's exact DER `TBSCertificate` as the message and an empty
SLH-DSA context. It proves only that the supplied signature matches that
supplied issuer key. It does not validate a path, issuer/subject linkage,
validity periods, constraints, revocation, name binding, or trust anchors.

Go's `crypto/x509` parser and verifier currently do not support SLH-DSA public
keys or certificate signatures. Consequently, a certificate carrying one of
these OIDs may be inventoried and its signature may be cryptographically
verified by KubePQC, but it cannot be parsed into `x509.Certificate`, used in
`x509.Verify`, or presented successfully through the standard Go TLS stack.
KubePQC reports this as `recognized` plus `x509ValidationSupport: unsupported`,
not as a trusted or TLS-negotiated certificate.

TLS does not negotiate certificate-signature algorithms independently in a way
the current Go TLS implementation can use for SLH-DSA. TLS scans therefore
cannot establish SLH-DSA authentication capability merely from a normal Go
handshake. SLH-DSA findings from Kubernetes Secrets are inventory-only; a
successful local signature check remains certificate evidence, separate from
the transport's configured, advertised, or negotiated key-exchange evidence.

The verifier accepts pure SLH-DSA signatures only. It does not interpret
HashSLH-DSA pre-hash encodings or non-empty contexts as X.509 certificate
signatures. AlgorithmIdentifier parameter-profile requirements are also left
to the certificate profile that produced the artifact; the OID alone is not a
profile-conformance assertion.
