package assessment

import (
	"testing"

	"github.com/jasperjumelet/kubepqc/internal/certinventory"
)

func TestAssessCertificateChainPostures(t *testing.T) {
	pqc := certinventory.Algorithm{Family: "ml-dsa", Recognition: certinventory.Recognized, Status: certinventory.Unsupported}
	classical := certinventory.Algorithm{Family: "rsa", Recognition: certinventory.Recognized, Status: certinventory.Classical}
	tests := []struct {
		name    string
		input   CertificateChainInput
		posture CertificateChainPosture
	}{
		{"classical leaf and intermediate", CertificateChainInput{Certificates: []certinventory.ChainEntry{{Signature: classical}, {Signature: classical}}, Complete: true, TrustAnchor: TrustAnchor{Configured: true}}, CertificateChainClassical},
		{"complete PQC chain", CertificateChainInput{Certificates: []certinventory.ChainEntry{{Signature: pqc}, {Signature: pqc}}, Complete: true, TrustAnchor: TrustAnchor{Configured: true}}, CertificateChainFullyPQC},
		{"mixed PQC and classical chain", CertificateChainInput{Certificates: []certinventory.ChainEntry{{Signature: pqc}, {Signature: classical}}, Complete: true, TrustAnchor: TrustAnchor{Configured: true}}, CertificateChainMixed},
		{"incomplete PQC chain", CertificateChainInput{Certificates: []certinventory.ChainEntry{{Signature: pqc}}, Complete: false}, CertificateChainUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := AssessCertificateChain(test.input)
			if got.Posture != test.posture {
				t.Fatalf("posture = %q, want %q", got.Posture, test.posture)
			}
			if got.TrustValidation != TrustNotAssessed {
				t.Fatalf("trust validation = %q, want not assessed", got.TrustValidation)
			}
		})
	}
}
