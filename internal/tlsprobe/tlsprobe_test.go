package tlsprobe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestInspectionVerifiesEveryPeerWithoutSendingApplicationData(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("TLS inspection sent an HTTP request")
	}))
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	for _, tt := range []struct {
		name    string
		host    string
		roots   *x509.CertPool
		trusted bool
	}{
		{"configured root", "127.0.0.1", roots, true},
		{"wrong hostname", "other.invalid", roots, false},
		{"unknown issuer", "127.0.0.1", x509.NewCertPool(), false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			inspector := Inspector{Roots: tt.roots}
			state, err := inspector.Inspect(t.Context(), server.Listener.Addr().String(), tt.host, time.Second, tls.VersionTLS12, 0, nil)
			if err != nil || !state.HandshakeComplete || len(state.PeerCertificates) == 0 {
				t.Fatalf("missing handshake evidence: %v", err)
			}
			if (state.VerificationError == nil) != tt.trusted || (len(state.VerifiedChain) > 0) != tt.trusted {
				t.Fatal("unexpected trust result")
			}
		})
	}
}

func TestOnlyExplicitOfferRejectionYieldsFalse(t *testing.T) {
	for _, e := range []error{context.DeadlineExceeded, context.Canceled, io.EOF, errors.New("timeout"), &net.OpError{Op: "remote error", Err: errors.New("tls: internal error")}} {
		if Result(e) != nil {
			t.Errorf("%v was treated as conclusive", e)
		}
	}
	if v := Result(nil); v == nil || !*v {
		t.Fatal("acceptance not recorded")
	}
	for _, msg := range []string{"tls: protocol version not supported", "tls: handshake failure"} {
		if v := Result(&net.OpError{Op: "remote error", Err: errors.New(msg)}); v == nil || *v {
			t.Fatal(msg)
		}
	}
}
