// Package standards provides the versioned, non-secret NIST reference
// vocabulary used by discovery adapters and reports.
//
// A reference records standardization or guidance only. It never claims that
// a provider, implementation, or cryptographic module is validated.
package standards

// Reference identifies a NIST standard or recommendation that applies to a
// discovered algorithm or an assessment rule. ID is intentionally stable for
// machine-readable reports and future CBOM exports.
type Reference struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	Kind  string `json:"kind"`
}

const CatalogVersion = "2026-12-09"

var (
	FIPS203   = Reference{ID: "FIPS-203", Title: "Module-Lattice-Based Key-Encapsulation Mechanism Standard", Kind: "algorithm-standard"}
	FIPS204   = Reference{ID: "FIPS-204", Title: "Module-Lattice-Based Digital Signature Standard", Kind: "algorithm-standard"}
	FIPS205   = Reference{ID: "FIPS-205", Title: "Stateless Hash-Based Digital Signature Standard", Kind: "algorithm-standard"}
	SP80057   = Reference{ID: "SP-800-57", Title: "Recommendation for Key Management", Kind: "guidance"}
	SP800131A = Reference{ID: "SP-800-131A", Title: "Transitioning the Use of Cryptographic Algorithms and Key Lengths", Kind: "guidance"}
	SP800208  = Reference{ID: "SP-800-208", Title: "Recommendation for Stateful Hash-Based Signature Schemes", Kind: "guidance"}
	SP180038  = Reference{ID: "SP-1800-38", Title: "Migration to Post-Quantum Cryptography", Kind: "guidance"}
)

// ForAlgorithm returns standards directly associated with an algorithm family.
// It deliberately returns no references for unknown names: callers must not
// infer NIST alignment from an unrecognized algorithm identifier.
func ForAlgorithm(family string) []Reference {
	switch family {
	case "ml-kem":
		return []Reference{FIPS203}
	case "ml-dsa":
		return []Reference{FIPS204}
	case "slh-dsa":
		return []Reference{FIPS205}
	default:
		return nil
	}
}
