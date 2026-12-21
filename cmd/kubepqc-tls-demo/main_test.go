package main

import (
	"context"
	"crypto/tls"
	"io"
	"log"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jasperjumelet/kubepqc/internal/tlsprobe"
)

func TestDemoHandshakes(t *testing.T) {
	for _, tt := range []struct {
		name                          string
		classicalOnly, hybridRequired bool
		wantGroup                     tls.CurveID
		hybrid, classical, tls12      bool
	}{
		{"legacy", true, false, tls.X25519, false, true, true},
		{"transition", false, false, tls.X25519MLKEM768, true, true, false},
		{"strict", false, true, tls.X25519MLKEM768, true, false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewUnstartedServer(nil)
			server.Config.ErrorLog = log.New(io.Discard, "", 0)
			server.TLS = demoTLSConfig(tt.classicalOnly, tt.hybridRequired)
			server.StartTLS()
			defer server.Close()
			addr := server.Listener.Addr().String()
			ctx := context.Background()
			inspector := tlsprobe.Inspector{}
			state, err := inspector.Inspect(ctx, addr, "localhost", time.Second, tls.VersionTLS12, 0, nil)
			if err != nil || state.Version != tls.VersionTLS13 || state.CurveID != tt.wantGroup {
				t.Fatalf("inspection got version %x group %v error %v", state.Version, state.CurveID, err)
			}
			caps := inspector.Measure(ctx, addr, "localhost", time.Second)
			for _, check := range []struct {
				name string
				got  *bool
				want bool
			}{{"hybrid", caps.Hybrid, tt.hybrid}, {"classical", caps.Classical, tt.classical}, {"TLS 1.2", caps.TLS12, tt.tls12}} {
				if check.got == nil || *check.got != check.want {
					t.Errorf("%s offer: expected conclusive acceptance=%t", check.name, check.want)
				}
			}
		})
	}
}
