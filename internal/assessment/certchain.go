package assessment

import "github.com/jasperjumelet/kubepqc/internal/certinventory"

// CertificateChainPosture describes the observed signature composition of a
// complete authentication path. It is not a trust decision and does not claim
// implementation or module validation.
type CertificateChainPosture string

const (
	CertificateChainFullyPQC  CertificateChainPosture = "fully-pqc-signed"
	CertificateChainMixed     CertificateChainPosture = "hybrid-or-mixed"
	CertificateChainClassical CertificateChainPosture = "classical"
	CertificateChainUnknown   CertificateChainPosture = "unknown-or-not-assessed"
)

// TrustValidation records path-validation independently of its algorithms.
type TrustValidation string

const (
	TrustValidated   TrustValidation = "validated"
	TrustFailed      TrustValidation = "failed"
	TrustNotAssessed TrustValidation = "not-assessed"
)

// TrustAnchor records the configured or observed trust anchor without using a
// self-signature as proof that the anchor itself is independently trusted.
type TrustAnchor struct {
	Configured          bool                    `json:"configured"`
	Source              string                  `json:"source,omitempty"`
	CertificateObserved bool                    `json:"certificateObserved"`
	PublicKey           certinventory.Algorithm `json:"publicKey,omitempty"`
}

// CertificateChainAssessment is deliberately separate from transport KEX and
// from X.509 path validation. RelevantSignatures exclude the trust anchor's
// self-signature; trust in that anchor comes from its configuration.
type CertificateChainAssessment struct {
	Posture              CertificateChainPosture `json:"posture"`
	Complete             bool                    `json:"complete"`
	RelevantCertificates int                     `json:"relevantCertificates"`
	TrustValidation      TrustValidation         `json:"trustValidation"`
	TrustAnchor          TrustAnchor             `json:"trustAnchor"`
}

// CertificateChainInput contains normalized certificate metadata in
// leaf-to-root order. Certificates must exclude the trust anchor itself.
// Complete means the issuer path reached the recorded configured trust anchor,
// not merely that the endpoint sent one or more certificates.
type CertificateChainInput struct {
	Certificates    []certinventory.ChainEntry
	Complete        bool
	TrustValidation TrustValidation
	TrustAnchor     TrustAnchor
}

// AssessCertificateChain classifies only recognized ML-DSA and SLH-DSA
// signatures as PQC. Any unknown/unsupported-by-inventory signature prevents
// a full-PQC result. An incomplete chain is never fully PQC-signed.
func AssessCertificateChain(input CertificateChainInput) CertificateChainAssessment {
	result := CertificateChainAssessment{
		Complete:             input.Complete,
		RelevantCertificates: len(input.Certificates),
		TrustValidation:      input.TrustValidation,
		TrustAnchor:          input.TrustAnchor,
	}
	if result.TrustValidation == "" {
		result.TrustValidation = TrustNotAssessed
	}
	if len(input.Certificates) == 0 {
		result.Posture = CertificateChainUnknown
		return result
	}

	pqc, classical := 0, 0
	for _, certificate := range input.Certificates {
		switch certificate.Signature.Status {
		case certinventory.PostQuantum:
			pqc++
		case certinventory.Unsupported:
			if certificate.Signature.Recognition == certinventory.Recognized &&
				(certificate.Signature.Family == "ml-dsa" || certificate.Signature.Family == "slh-dsa") {
				pqc++
			} else {
				result.Posture = CertificateChainUnknown
				return result
			}
		case certinventory.Classical:
			classical++
		default:
			result.Posture = CertificateChainUnknown
			return result
		}
	}

	switch {
	case pqc > 0 && classical > 0:
		result.Posture = CertificateChainMixed
	case classical > 0:
		result.Posture = CertificateChainClassical
	case !input.Complete || !input.TrustAnchor.Configured:
		result.Posture = CertificateChainUnknown
	default:
		result.Posture = CertificateChainFullyPQC
	}
	return result
}
