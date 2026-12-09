package evidence

import "testing"

func TestContractStatesRemainDistinct(t *testing.T) {
	states := []State{Configured, Advertised, Negotiated, InventoryOnly, Unknown}
	seen := map[State]bool{}
	for _, state := range states {
		if state == "" || seen[state] {
			t.Fatalf("invalid evidence state %q", state)
		}
		seen[state] = true
	}
}
