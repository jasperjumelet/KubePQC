package standards

import "testing"

func TestForAlgorithmReturnsOnlyDirectStandardMappings(t *testing.T) {
	tests := []struct {
		family string
		want   string
	}{
		{"ml-kem", "FIPS-203"},
		{"ml-dsa", "FIPS-204"},
		{"slh-dsa", "FIPS-205"},
	}
	for _, test := range tests {
		t.Run(test.family, func(t *testing.T) {
			got := ForAlgorithm(test.family)
			if len(got) != 1 || got[0].ID != test.want {
				t.Fatalf("ForAlgorithm(%q) = %#v, want %s", test.family, got, test.want)
			}
		})
	}
	if got := ForAlgorithm("rsa"); got != nil {
		t.Fatalf("ForAlgorithm(rsa) = %#v, want nil", got)
	}
}
