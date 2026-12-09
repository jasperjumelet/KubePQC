// Package assessment contains pure, policy-independent interpretations of
// normalized cryptographic evidence.
package assessment

// KEXPosture is an assessment conclusion for transport key establishment. It
// is deliberately separate from certificate authentication and trust.
type KEXPosture string

const (
	KEXUnknown         KEXPosture = "unknown"
	KEXNotObserved     KEXPosture = "not-observed"
	KEXHybridAvailable KEXPosture = "hybrid-available"
	KEXHybridRequired  KEXPosture = "hybrid-required"
)

// KEXInput contains only the observations needed to classify hybrid transport
// capability. It does not contain asset identity or policy preferences.
type KEXInput struct {
	TLS13Available    bool
	HybridSupported   bool
	ClassicalFallback bool
	TLS12Fallback     bool
}

// ClassifyKEX converts conclusive probe results into a transport posture.
func ClassifyKEX(input KEXInput) KEXPosture {
	if !input.TLS13Available || !input.HybridSupported {
		return KEXNotObserved
	}
	if !input.ClassicalFallback && !input.TLS12Fallback {
		return KEXHybridRequired
	}
	return KEXHybridAvailable
}
