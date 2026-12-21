// Package tlsprobe measures capabilities independently of certificate trust.
package tlsprobe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"time"
)

// The returned CurveID, never the offered set, is the evidence of which
// group was actually selected. MLKEM1024 is optional in newer Go builds.
const MLKEM1024 tls.CurveID = 514

func HybridName(c tls.CurveID) string {
	switch c {
	case tls.X25519MLKEM768:
		return "X25519MLKEM768"
	case tls.SecP256r1MLKEM768:
		return "SecP256r1MLKEM768"
	case tls.SecP384r1MLKEM1024:
		return "SecP384r1MLKEM1024"
	}
	return ""
}

// Inspector checks each peer against Roots, or the system roots when nil.
type Inspector struct {
	Roots *x509.CertPool
}

// Observation separates a completed handshake from peer authentication.
// Only VerifiedChain can supply a trust anchor.
type Observation struct {
	tls.ConnectionState
	VerifiedChain     []*x509.Certificate
	VerificationError error
}

// Inspect never exposes the connection or sends application data. A peer with
// a bad certificate is still inventory, so collect the verification result
// during the handshake without treating a trust failure as a rejected KEX.
func (i Inspector) Inspect(ctx context.Context, address, name string, timeout time.Duration, minVersion, maxVersion uint16, groups []tls.CurveID) (Observation, error) {
	if name == "" {
		return Observation{}, errors.New("TLS verification requires a server name")
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var result Observation
	verificationConfig := &tls.Config{
		ServerName: name, MinVersion: minVersion, MaxVersion: maxVersion, CurvePreferences: groups,
		// Replace Go's fail-fast check with the same chain and hostname checks
		// below. Returning a connection from this probe would be unsafe.
		InsecureSkipVerify: true,
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 {
				return errors.New("TLS missing certificate")
			}
			intermediates := x509.NewCertPool()
			for _, cert := range state.PeerCertificates[1:] {
				intermediates.AddCert(cert)
			}
			chains, err := state.PeerCertificates[0].Verify(x509.VerifyOptions{
				DNSName: name, Roots: i.Roots, Intermediates: intermediates,
			})
			if err != nil {
				result.VerificationError = err
			} else {
				result.VerifiedChain = chains[0]
			}
			return nil
		},
	}
	dialer := tls.Dialer{Config: verificationConfig}
	c, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return Observation{}, err
	}
	defer c.Close()
	if len(result.VerifiedChain) == 0 && result.VerificationError == nil {
		return Observation{}, errors.New("missing TLS verification result")
	}
	result.ConnectionState = c.(*tls.Conn).ConnectionState()
	return result, nil
}

// Result is true for acceptance, false only for an explicit TLS rejection
// of this particular offer, and nil for a lost or inconclusive probe.
// Go's TCP TLS layer wraps a private alert type in net.OpError.
func Result(err error) *bool {
	ok := err == nil
	if !ok {
		var op *net.OpError
		if !errors.As(err, &op) || op.Op != "remote error" || op.Err == nil {
			return nil
		}
		switch op.Err.Error() {
		case "tls: handshake failure", "tls: protocol version not supported", "tls: insufficient security level":
		default:
			return nil
		}
	}
	return &ok
}

type Capabilities struct {
	Hybrid, Classical, TLS12 *bool
	HybridGroup              string
}

func (i Inspector) Measure(ctx context.Context, address, name string, timeout time.Duration) Capabilities {
	probe := func(version uint16, groups ...tls.CurveID) (Observation, *bool) {
		state, err := i.Inspect(ctx, address, name, timeout, version, version, groups)
		return state, Result(err)
	}
	state, hybrid := probe(tls.VersionTLS13, tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024)
	group := HybridName(state.CurveID)
	if hybrid != nil && *hybrid && group == "" {
		hybrid = nil
	}
	_, classical := probe(tls.VersionTLS13, tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521)
	_, tls12 := probe(tls.VersionTLS12)
	return Capabilities{Hybrid: hybrid, Classical: classical, TLS12: tls12, HybridGroup: group}
}
