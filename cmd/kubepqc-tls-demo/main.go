// pqc-tls-demo is a test-only TLS 1.3 server that supports the Go hybrid
// X25519MLKEM768 key-exchange group. It intentionally does not claim PQC
// certificate authentication: its certificate is supplied externally.
package main

import (
	"crypto/tls"
	"flag"
	"fmt"
	"log"
	"net/http"
)

// buildVersion is set from version.txt by the release build.
var buildVersion = "dev"

func main() {
	var listen, certFile, keyFile string
	var hybridRequired bool
	flag.StringVar(&listen, "listen", ":8443", "listen address")
	flag.StringVar(&certFile, "tls-cert", "/etc/tls/tls.crt", "PEM certificate path")
	flag.StringVar(&keyFile, "tls-key", "/etc/tls/tls.key", "PEM private key path")
	flag.BoolVar(&hybridRequired, "hybrid-required", false, "reject classical-only TLS 1.3 key exchange")
	flag.Parse()

	certificate, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		log.Fatalf("load certificate: %v", err)
	}
	curves := []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256}
	if hybridRequired {
		curves = []tls.CurveID{tls.X25519MLKEM768}
	}
	server := &http.Server{
		Addr: listen,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			_, _ = fmt.Fprintln(w, "KubePQC hybrid TLS demo")
		}),
		TLSConfig: &tls.Config{
			MinVersion:       tls.VersionTLS13,
			Certificates:     []tls.Certificate{certificate},
			CurvePreferences: curves,
		},
	}
	log.Printf("hybrid TLS demo listening on %s", listen)
	log.Fatal(server.ListenAndServeTLS("", ""))
}
