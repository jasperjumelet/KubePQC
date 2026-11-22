package tlsprobe

import "testing"

func TestDescribeStrictness(t *testing.T) {
	tests := []struct {
		hybrid, fallback bool
		want             string
	}{
		{false, false, "Endpoint does not accept X25519MLKEM768 hybrid key exchange"},
		{true, true, "Hybrid X25519MLKEM768 is supported; classical X25519/P-256 fallback remains enabled"},
		{true, false, "Hybrid X25519MLKEM768 is accepted and classical X25519/P-256-only handshakes are rejected"},
	}
	for _, test := range tests {
		if got := DescribeStrictness(test.hybrid, test.fallback); got != test.want {
			t.Fatalf("DescribeStrictness(%t, %t) = %q", test.hybrid, test.fallback, got)
		}
	}
}
