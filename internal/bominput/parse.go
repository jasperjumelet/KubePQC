package bominput

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"
	"unicode/utf8"
)

// Keep the input model separate from the report. In particular, never
// deserialize key material, external links, package URLs, or annotations
// into an exported struct.
type document struct {
	Format   string `json:"bomFormat"`
	Spec     string `json:"specVersion"`
	Metadata struct {
		Component component `json:"component"`
	} `json:"metadata"`
	Components []component `json:"components"`
}

type component struct {
	Type     string      `json:"type"`
	Name     string      `json:"name"`
	Version  string      `json:"version"`
	Scope    string      `json:"scope"`
	Hashes   []hash      `json:"hashes"`
	Children []component `json:"components"`
	Crypto   *struct {
		Kind      string `json:"assetType"`
		Algorithm struct {
			Family    string `json:"algorithmFamily"`
			Parameter string `json:"parameterSetIdentifier"`
		} `json:"algorithmProperties"`
		Protocol struct {
			Type    string `json:"type"`
			Version string `json:"version"`
		} `json:"protocolProperties"`
	} `json:"cryptoProperties"`
}

type hash struct {
	Alg     string `json:"alg"`
	Content string `json:"content"`
}

var hexDigest = regexp.MustCompile(`^[a-fA-F0-9]{64}$`)

// Accept repeated identical digests but reject ambiguous claims.
func digest(hashes []hash) (string, error) {
	var value string
	for _, h := range hashes {
		if h.Alg != "SHA-256" {
			continue
		}
		if !hexDigest.MatchString(h.Content) {
			return "", errPartial
		}
		id := "sha256:" + strings.ToLower(h.Content)
		if value != "" && value != id {
			return "", errPartial
		}
		value = id
	}
	return value, nil
}

func parse(raw []byte, allowed map[string]bool) (Inventory, error) {
	var doc document
	if !boundedJSON(raw) || json.Unmarshal(raw, &doc) != nil || doc.Format != "CycloneDX" ||
		(doc.Spec != "1.5" && doc.Spec != "1.6" && doc.Spec != "1.7") || doc.Metadata.Component.Type != "container" {
		return Inventory{}, errPartial
	}
	subject, err := digest(doc.Metadata.Component.Hashes)
	if err != nil || subject == "" {
		return Inventory{}, errPartial
	}
	if !allowed[subject] {
		return Inventory{}, nil
	}
	inv := Inventory{Digest: subject, Libraries: []Library{}, Algorithms: []string{}, Protocols: []string{}}
	if inv.collect(doc.Components, doc.Spec) != nil || inv.collect(doc.Metadata.Component.Children, doc.Spec) != nil {
		return Inventory{}, errPartial
	}
	return inv, nil
}

func (inv *Inventory) collect(components []component, spec string) error {
	for _, c := range components {
		if c.Type == "" {
			return errPartial
		}
		// A nested container can identify another image. Do not copy its
		// dependencies onto the digest of the surrounding document.
		if c.Type == "container" || c.Scope == "excluded" {
			continue
		}
		switch c.Type {
		case "library", "application", "framework", "file", "platform":
			if lib, ok := NormalizeLibrary(c.Name, c.Version); ok {
				inv.Libraries = append(inv.Libraries, lib)
			}
		case "cryptographic-asset":
			if spec == "1.5" || c.Crypto == nil {
				return errPartial
			}
			props := c.Crypto
			switch props.Kind {
			case "algorithm":
				if alg := algorithm(c.Name, props.Algorithm.Family, props.Algorithm.Parameter); alg != "" {
					inv.Algorithms = append(inv.Algorithms, alg)
				}
			case "protocol":
				if protocol := protocolName(c.Name, props.Protocol.Type, props.Protocol.Version); protocol != "" {
					inv.Protocols = append(inv.Protocols, protocol)
				}
			case "certificate":
				id, err := digest(c.Hashes)
				if err != nil {
					return errPartial
				}
				if id != "" {
					inv.CertificateDigests = append(inv.CertificateDigests, id)
				}
			case "related-crypto-material":
				// No crypto material is retained, including private-key identifiers.
				continue
			default:
				return errPartial
			}
		}
		if err := inv.collect(c.Children, spec); err != nil {
			return err
		}
	}
	return nil
}

// The default decoder accepts duplicate keys (including case variants)
// and can combine two different subjects. Bound structure before decoding
// slices and reject duplicates, even when escaped in the JSON document.
func boundedJSON(raw []byte) bool {
	if !utf8.Valid(raw) {
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	remaining := 500000
	var visit func(int) bool
	visit = func(depth int) bool {
		remaining--
		if depth > 48 || remaining < 0 {
			return false
		}
		token, err := decoder.Token()
		if err != nil {
			return false
		}
		opening, ok := token.(json.Delim)
		if !ok {
			return true
		}
		seen := map[string]bool{}
		for count := 0; decoder.More(); count++ {
			if count >= 16384 {
				return false
			}
			if opening == '{' {
				name, err := decoder.Token()
				key, ok := name.(string)
				if err != nil || !ok {
					return false
				}
				key = strings.ToLower(key)
				if seen[key] {
					return false
				}
				seen[key] = true
			}
			if !visit(depth + 1) {
				return false
			}
		}
		_, err = decoder.Token()
		return err == nil
	}
	return visit(0)
}
