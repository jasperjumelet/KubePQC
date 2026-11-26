package networkposture

import "testing"

func TestAssessCiliumTransport(t *testing.T) {
	tests := []struct {
		name      string
		data      map[string]string
		encrypted bool
		mode      string
	}{
		{"absent", nil, false, ""},
		{"wireguard", map[string]string{"enable-wireguard": "true", "tunnel": "vxlan"}, true, "WireGuard"},
		{"ipsec", map[string]string{"enable-ipsec": "1"}, true, "IPsec"},
		{"disabled", map[string]string{"enable-wireguard": "false"}, false, "not configured"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := AssessCiliumTransport(tt.data)
			if got.Encrypted != tt.encrypted || got.Mode != tt.mode {
				t.Fatalf("got %#v", got)
			}
		})
	}
}
