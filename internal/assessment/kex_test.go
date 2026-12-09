package assessment

import "testing"

func TestClassifyKEX(t *testing.T) {
	for _, test := range []struct {
		name  string
		input KEXInput
		want  KEXPosture
	}{
		{"no TLS 1.3", KEXInput{}, KEXNotObserved},
		{"no hybrid", KEXInput{TLS13Available: true}, KEXNotObserved},
		{"fallback enabled", KEXInput{TLS13Available: true, HybridSupported: true, ClassicalFallback: true}, KEXHybridAvailable},
		{"hybrid required", KEXInput{TLS13Available: true, HybridSupported: true}, KEXHybridRequired},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := ClassifyKEX(test.input); got != test.want {
				t.Fatalf("ClassifyKEX(%+v) = %q, want %q", test.input, got, test.want)
			}
		})
	}
}
