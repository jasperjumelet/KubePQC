// Package evidence defines the versioned, non-secret observations shared by
// discovery adapters, assessment, and report renderers.
package evidence

import "time"

// ContractVersion identifies the normalized evidence contract carried in a
// report. New fields are additive within a version; breaking changes require a
// new version and compatibility fixtures.
const ContractVersion = "v1alpha1"

// State describes what an observation establishes. States are intentionally
// not security conclusions.
type State string

const (
	Configured    State = "configured"
	Advertised    State = "advertised"
	Negotiated    State = "negotiated"
	InventoryOnly State = "inventory-only"
	Unknown       State = "unknown"
)

// Asset identifies the scoped object to which evidence applies. It contains
// only operator-visible identifiers, never credentials or source material.
type Asset struct {
	Kind      string `json:"kind"`
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name"`
}

// Observation is raw, normalized evidence emitted by one discovery adapter.
// Assessment conclusions must be represented separately from this record.
type Observation struct {
	Asset       Asset     `json:"asset"`
	Source      string    `json:"source"`
	State       State     `json:"state"`
	ObservedAt  time.Time `json:"observedAt"`
	Confidence  string    `json:"confidence"`
	Description string    `json:"description,omitempty"`
}
