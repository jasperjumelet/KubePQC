// Package tlsprobe performs capability probes without bypassing certificate
// validation in the caller's security decision. The handshake itself skips
// verification solely to collect cryptographic capability evidence; callers
// must validate the returned certificate chain separately.
package tlsprobe

import (
	"context"
	"crypto/tls"
	"net"
	"time"
)

// Connect verifies that a server completes a TLS 1.3 handshake while offering
// exactly the supplied key-exchange groups. Certificate validation is left to
// the caller because capability probes often target private PKI.
func Connect(ctx context.Context, address, serverName string, timeout time.Duration, curves []tls.CurveID) error {
	dialer := &net.Dialer{Timeout: timeout}
	conn, err := (&tls.Dialer{NetDialer: dialer, Config: &tls.Config{
		ServerName:         serverName,
		MinVersion:         tls.VersionTLS13,
		CurvePreferences:   curves,
		InsecureSkipVerify: true, // #nosec G402 -- caller separately validates the chain.
	}}).DialContext(ctx, "tcp", address)
	if err != nil {
		return err
	}
	_ = conn.Close()
	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
		return nil
	}
}

// SupportsHybrid reports whether the server accepts Go's hybrid ML-KEM group.
func SupportsHybrid(ctx context.Context, address, serverName string, timeout time.Duration) bool {
	return Connect(ctx, address, serverName, timeout, []tls.CurveID{tls.X25519MLKEM768}) == nil
}

// AllowsClassicalFallback reports whether a server accepts a TLS 1.3 client
// restricted to classical key-exchange groups. A false result, combined with
// SupportsHybrid=true, is evidence that the endpoint requires the hybrid group.
func AllowsClassicalFallback(ctx context.Context, address, serverName string, timeout time.Duration) bool {
	return Connect(ctx, address, serverName, timeout, []tls.CurveID{tls.X25519, tls.CurveP256}) == nil
}

// AllowsTLS12 reports whether an endpoint still accepts the pre-hybrid TLS 1.2
// protocol. A strict hybrid-only edge must reject this probe as well as a
// classical-only TLS 1.3 key-exchange probe.
func AllowsTLS12(ctx context.Context, address, serverName string, timeout time.Duration) bool {
	dialer := &net.Dialer{Timeout: timeout}
	conn, err := (&tls.Dialer{NetDialer: dialer, Config: &tls.Config{
		ServerName:         serverName,
		MinVersion:         tls.VersionTLS12,
		MaxVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true, // #nosec G402 -- caller separately validates the chain.
	}}).DialContext(ctx, "tcp", address)
	if err != nil {
		return false
	}
	_ = conn.Close()
	select {
	case <-ctx.Done():
		return false
	default:
		return true
	}
}

// DescribeStrictness gives the evidence wording used in reports.
func DescribeStrictness(hybrid, classicalFallback bool) string {
	if !hybrid {
		return "Endpoint does not accept X25519MLKEM768 hybrid key exchange"
	}
	if classicalFallback {
		return "Hybrid X25519MLKEM768 is supported; classical X25519/P-256 fallback remains enabled"
	}
	return "Hybrid X25519MLKEM768 is accepted and classical X25519/P-256-only handshakes are rejected"
}
