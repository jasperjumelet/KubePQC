// Package tlsprobe measures capabilities independently of certificate trust.
package tlsprobe

import (
	"context"
	"crypto/tls"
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

// Inspect closes the connection before starting any further handshake.
// Verification is performed independently on the returned peer chain.
func Inspect(ctx context.Context, address, name string, timeout time.Duration, minVersion, maxVersion uint16, groups []tls.CurveID) (tls.ConnectionState, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	dialer := tls.Dialer{Config: &tls.Config{
		ServerName: name, MinVersion: minVersion, MaxVersion: maxVersion, CurvePreferences: groups,
		InsecureSkipVerify: true, // #nosec G402 -- inspection only. No application data is exchanged.
	}}
	c, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer c.Close()
	return c.(*tls.Conn).ConnectionState(), nil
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

// Sample records one successful TLS selection, never an exhaustive suite list.
type Sample struct {
	Offer       string `json:"offer"`
	Version     string `json:"version"`
	CipherSuite string `json:"cipherSuite"`
	Group       string `json:"group,omitempty"`
}

func Selection(offer string, state tls.ConnectionState) Sample {
	s := Sample{Offer: offer, Version: tls.VersionName(state.Version), CipherSuite: tls.CipherSuiteName(state.CipherSuite)}
	if state.CurveID != 0 {
		s.Group = state.CurveID.String()
	}
	return s
}

type Capabilities struct {
	Samples                  []Sample
	Hybrid, Classical, TLS12 *bool
	HybridGroup              string
}

func Measure(ctx context.Context, address, name string, timeout time.Duration) Capabilities {
	var samples []Sample
	probe := func(offer string, version uint16, groups ...tls.CurveID) (tls.ConnectionState, *bool) {
		state, err := Inspect(ctx, address, name, timeout, version, version, groups)
		if err == nil {
			samples = append(samples, Selection(offer, state))
		}
		return state, Result(err)
	}
	state, hybrid := probe("Hybrid", tls.VersionTLS13, tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024)
	group := HybridName(state.CurveID)
	if hybrid != nil && *hybrid && group == "" {
		hybrid = nil
	}
	_, classical := probe("Classical", tls.VersionTLS13, tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521)
	_, tls12 := probe("TLS 1.2", tls.VersionTLS12)
	return Capabilities{Samples: samples, Hybrid: hybrid, Classical: classical, TLS12: tls12, HybridGroup: group}
}
