// Package cbom builds a deterministic CycloneDX 1.6 inventory. Components
// and dependency edges are interned by identity, not display name.
package cbom

import (
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"slices"
	"strings"
	"time"
)

type Property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}
type Hash struct {
	Alg     string `json:"alg"`
	Content string `json:"content"`
}
type Component struct {
	Ref        string         `json:"bom-ref"`
	Type       string         `json:"type"`
	Name       string         `json:"name"`
	Version    string         `json:"version,omitempty"`
	Hashes     []Hash         `json:"hashes,omitempty"`
	Crypto     map[string]any `json:"cryptoProperties,omitempty"`
	Properties []Property     `json:"properties,omitempty"`
}
type Dependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn"`
}
type Metadata struct {
	Timestamp  time.Time  `json:"timestamp"`
	Properties []Property `json:"properties,omitempty"`
}
type Document struct {
	Format       string       `json:"bomFormat"`
	Spec         string       `json:"specVersion"`
	Version      int          `json:"version"`
	Metadata     Metadata     `json:"metadata"`
	Components   []Component  `json:"components"`
	Dependencies []Dependency `json:"dependencies"`
}

func Properties(kv ...string) []Property {
	var props []Property
	for i := 0; i+1 < len(kv); i += 2 {
		if kv[i+1] != "" {
			props = append(props, Property{"kubepqc:" + kv[i], kv[i+1]})
		}
	}
	return props
}

func Hashes(id string) []Hash {
	id = strings.TrimPrefix(id, "sha256:")
	if len(id) != 64 {
		return nil
	}
	if _, err := hex.DecodeString(id); err != nil {
		return nil
	}
	return []Hash{{"SHA-256", id}}
}

type Graph struct {
	entries map[string]Component
	edges   map[string]map[string]bool
}

func New() *Graph { return &Graph{map[string]Component{}, map[string]map[string]bool{}} }

func (g *Graph) Add(identity string, c Component) string {
	h := sha256.Sum256([]byte(c.Type + "\x00" + identity))
	ref := "kp-" + hex.EncodeToString(h[:])
	// A certificate listed by digest alone may also have an inspected chain.
	if prev, ok := g.entries[ref]; !ok || (prev.Crypto != nil && prev.Crypto["certificateProperties"] == nil && c.Crypto["certificateProperties"] != nil) {
		c.Ref = ref
		g.entries[ref] = c
	}
	return ref
}

func (g *Graph) Link(from string, targets ...string) {
	if from == "" {
		return
	}
	for _, to := range targets {
		if to == "" || to == from {
			continue
		}
		if g.edges[from] == nil {
			g.edges[from] = map[string]bool{}
		}
		g.edges[from][to] = true
	}
}

func (g *Graph) Algorithm(name, primitive string) string {
	if name == "" || strings.EqualFold(name, "unknown") {
		return ""
	}
	cp := map[string]any{"assetType": "algorithm"}
	if primitive != "" {
		cp["algorithmProperties"] = map[string]string{"primitive": primitive}
	}
	return g.Add("algorithm/"+primitive+"/"+name, Component{Type: "cryptographic-asset", Name: name, Crypto: cp})
}

func (g *Graph) Protocol(name string) string {
	family, version, _ := strings.Cut(strings.ToLower(name), " ")
	switch family {
	case "tls", "ssh", "ipsec", "ike":
	default:
		family = "other"
	}
	p := map[string]string{"type": family}
	if version != "" {
		p["version"] = version
	}
	return g.Add("protocol/"+name, Component{Type: "cryptographic-asset", Name: name, Crypto: map[string]any{"assetType": "protocol", "protocolProperties": p}})
}

func (g *Graph) Library(name, version string) string {
	return g.Add(name+"\x00"+version, Component{Type: "library", Name: name, Version: version})
}

func (g *Graph) Document(at time.Time, props []Property) Document {
	d := Document{Format: "CycloneDX", Spec: "1.6", Version: 1, Metadata: Metadata{at, props}, Components: []Component{}, Dependencies: []Dependency{}}
	for _, ref := range slices.Sorted(maps.Keys(g.entries)) {
		d.Components = append(d.Components, g.entries[ref])
		// Omitting unknown dependencies avoids claiming a complete empty list.
		if edges := g.edges[ref]; len(edges) > 0 {
			d.Dependencies = append(d.Dependencies, Dependency{ref, slices.Sorted(maps.Keys(edges))})
		}
	}
	return d
}
