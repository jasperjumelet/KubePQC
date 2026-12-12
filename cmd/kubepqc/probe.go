package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/jasperjumelet/kubepqc/internal/assessment"
	"github.com/jasperjumelet/kubepqc/internal/certinventory"
	"github.com/jasperjumelet/kubepqc/internal/tlsprobe"
	"k8s.io/apimachinery/pkg/util/validation"
)

func probe(ctx context.Context, target, source string, timeout time.Duration, insecure bool, reportFailure bool, allowRawIP bool) (finding, bool) {
	return probeWithRetry(ctx, target, source, timeout, insecure, reportFailure, allowRawIP, 0)
}

func probeWithRetry(ctx context.Context, target, source string, timeout time.Duration, insecure bool, reportFailure bool, allowRawIP bool, retries int) (finding, bool) {
	for attempt := 0; ; attempt++ {
		f, ok, transient := probeOnce(ctx, target, source, timeout, insecure, reportFailure, allowRawIP)
		if ctx.Err() != nil {
			return finding{}, false
		}
		if !transient || attempt >= retries || ctx.Err() != nil {
			return f, ok
		}
		backoff := time.Duration(attempt+1) * 100 * time.Millisecond
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return failedProbeFinding(target, source, ctx.Err()), reportFailure
		case <-timer.C:
		}
	}
}

func probeOnce(ctx context.Context, target, source string, timeout time.Duration, insecure bool, reportFailure bool, allowRawIP bool) (finding, bool, bool) {
	address, serverName, err := normalizeEndpoint(target, allowRawIP)
	if err != nil {
		if strings.Contains(err.Error(), "raw IP") {
			return finding{}, false, false
		}
		if !reportFailure {
			return finding{}, false, false
		}
		return failedProbeFinding(target, source, err), true, false
	}
	state, err := tlsprobe.Inspect(ctx, address, serverName, timeout, tls.VersionTLS12, 0, nil)
	// Some endpoints accept only standalone ML-KEM-1024, which is not
	// in the default offer. Preserve a failed default handshake as unknown.
	if accepted := tlsprobe.Result(err); accepted != nil && !*accepted && pureKEMAvailable {
		restricted, probeErr := tlsprobe.Inspect(ctx, address, serverName, timeout, tls.VersionTLS13, tls.VersionTLS13, []tls.CurveID{tlsprobe.MLKEM1024})
		if probeErr == nil && restricted.CurveID == tlsprobe.MLKEM1024 {
			f := failedProbeFinding(target, source, err)
			f.PureKEMProbeGroup = "MLKEM1024"
			f.TLSSamples = []tlsprobe.Sample{tlsprobe.Selection("ML-KEM only", restricted)}
			f.Reasons = append(f.Reasons, "Only a restricted standalone ML-KEM-1024 handshake was observed. Default TLS and trust remain unassessed")
			return f, true, false
		}
	}
	if err != nil || len(state.PeerCertificates) == 0 {
		if err == nil {
			err = errors.New("TLS missing certificate")
		}
		return failedProbeFinding(target, source, err), reportFailure, isTransientProbeError(err)
	}
	cert := state.PeerCertificates[0]
	raw := make([][]byte, len(state.PeerCertificates))
	for i, peer := range state.PeerCertificates {
		raw[i] = peer.Raw
	}
	inventory, inventoryErr := certinventory.InspectChainDER(raw)
	caps := tlsprobe.Measure(ctx, address, serverName, timeout)
	chain, chainErr := verifyPeerChain(state.PeerCertificates, serverName)
	trusted := chainErr == nil
	f := finding{Target: target, Source: source, TLSVersion: tlsVersion(state.Version), CipherSuite: tls.CipherSuiteName(state.CipherSuite),
		TLSSamples:  append([]tlsprobe.Sample{tlsprobe.Selection("Default", state)}, caps.Samples...),
		CertTrusted: &trusted, HybridKEXSupported: caps.Hybrid, HybridProbeGroup: caps.HybridGroup,
		ClassicalKEXFallback: caps.Classical, TLS12Fallback: caps.TLS12}
	if state.CurveID != 0 {
		f.NegotiatedGroup = state.CurveID.String()
	}
	// Contradictory samples can occur across distinct Service backends.
	// Do not infer enforcement when any observation conflicts.
	if state.Version == tls.VersionTLS13 {
		if g := tlsprobe.HybridName(state.CurveID); g != "" {
			f.NegotiatedGroup = g
			if caps.Hybrid != nil && !*caps.Hybrid {
				f.HybridKEXSupported = nil
			}
		} else if state.CurveID != tlsprobe.MLKEM1024 && caps.Classical != nil && !*caps.Classical {
			f.ClassicalKEXFallback = nil
		}
	} else if caps.TLS12 != nil && !*caps.TLS12 {
		f.TLS12Fallback = nil
	}
	if hasConclusiveKEXEvidence(f) {
		strict := *caps.Hybrid && !*caps.Classical && !*caps.TLS12
		f.HybridKEXRequired = &strict
		f.Classification, f.Severity, f.Reasons = evaluateLive(cert, inventory.PublicKeyBits, state.Version, *caps.Hybrid, *caps.Classical, *caps.TLS12, chainErr, insecure)
	} else {
		_, severity, reasons := evaluateCertificate(cert, inventory.PublicKeyBits)
		if severity != "critical" {
			severity = "high"
		}
		f.Classification, f.Severity = unknown, severity
		f.Reasons = append(reasons, "A capability probe was inconclusive or conflicted with the inspection handshake")
	}
	f.setCertificateInventory(inventory)
	f.markCertificateIssues(inventoryErr != nil)
	a := assessLiveCertificateChain(inventory.Chain, chain, chainErr)
	f.CertificateChainAssessment = &a
	return f, true, false
}

func isTransientProbeError(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && (netErr.Timeout() || netErr.Temporary())
}

func failedProbeFinding(target, source string, err error) finding {
	category := probeErrorCategory(err)
	f := finding{Target: target, Source: source, ErrorCategory: category, Classification: unknown, Severity: "high", Reasons: []string{"TLS inspection failed (" + category + ")"}}
	return f
}

func probeErrorCategory(err error) string {
	if errors.Is(err, context.Canceled) {
		return "canceled"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return "dns"
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "timeout"
	}
	if strings.Contains(strings.ToLower(err.Error()), "connection refused") {
		return "connection-refused"
	}
	if strings.Contains(strings.ToLower(err.Error()), "tls") || strings.Contains(strings.ToLower(err.Error()), "handshake") {
		return "tls-handshake"
	}
	return "network"
}

func normalizeEndpoint(raw string, allowRawIP bool) (string, string, error) {
	invalid := errors.New("invalid endpoint")
	value := raw
	if strings.Contains(value, "://") {
		u, err := url.Parse(value)
		if err != nil || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
			return "", "", invalid
		}
		value = u.Host
	}
	host, port, err := net.SplitHostPort(value)
	if err != nil {
		host = value
		port = "443"
	}
	if isRawIP(host) {
		if !allowRawIP {
			return "", "", errors.New("raw IP endpoints are ignored")
		}
	} else if len(validation.IsDNS1123Subdomain(strings.ToLower(strings.TrimSuffix(host, ".")))) != 0 {
		return "", "", invalid
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return "", "", invalid
	}
	return net.JoinHostPort(host, port), host, nil
}

func evaluateLive(cert *x509.Certificate, bits int, version uint16, hybrid, classical, tls12 bool, chainErr error, insecure bool) (classification, string, []string) {
	_, severity, reasons := evaluateCertificate(cert, bits)
	if chainErr != nil {
		if !insecure {
			reasons = append(reasons, "Certificate path or hostname verification failed")
		}
		if severity != "critical" {
			severity = "high"
		}
	}
	if severity == "info" {
		severity = "medium"
	}
	posture := assessment.ClassifyKEX(assessment.KEXInput{TLS13Available: version >= tls.VersionTLS13 || hybrid, HybridSupported: hybrid, ClassicalFallback: classical, TLS12Fallback: tls12})
	switch posture {
	case assessment.KEXHybridRequired:
		return hybridRequired, severity, append(reasons, "Hybrid accepted. Classical TLS 1.3 and TLS 1.2 offers rejected in this sample")
	case assessment.KEXHybridAvailable:
		return hybridReady, severity, append(reasons, "Hybrid and classical fallback both accepted")
	default:
		if severity != "critical" {
			severity = "high"
		}
		return quantumVulnerable, severity, append(reasons, "Hybrid ML-KEM not observed for the tested groups")
	}
}

func tlsVersion(version uint16) string {
	if version == tls.VersionTLS13 {
		return "TLS 1.3"
	}
	if version == tls.VersionTLS12 {
		return "TLS 1.2"
	}
	return fmt.Sprintf("0x%x", version)
}
