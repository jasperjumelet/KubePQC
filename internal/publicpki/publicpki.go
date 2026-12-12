// Package publicpki inspects public certificate fields already returned by
// Kubernetes. It never follows references or establishes live trust.
package publicpki

import (
	"bytes"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"strings"

	"github.com/jasperjumelet/kubepqc/internal/certinventory"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// Result describes one issued chain or one independently configured CA.
// Incomplete also marks an unreadable or truncated input with no metadata.
type Result struct {
	Kind, Name, Component string
	Metadata              certinventory.Metadata
	Incomplete            bool
}

const (
	maxFieldBytes   = 2 << 20 // combined wire-format certificate fields per object
	maxWebhooks     = 256
	maxCertificates = 256 // across all trust bundles on the same object
)

type collector struct {
	kind, name                      string
	rows                            []Result
	remainingBytes, remainingBlocks int
}

// Inspect accepts the plural resource name used by the dynamic client.
// Omitted optional CA bundles and unissued CSRs supply no certificates.
func Inspect(resource string, obj *unstructured.Unstructured) []Result {
	if obj == nil {
		return nil
	}
	c := collector{kind: strings.TrimSuffix(resource, "s"), name: obj.GetName(), remainingBytes: maxFieldBytes, remainingBlocks: maxCertificates}
	switch resource {
	case "certificatesigningrequests":
		c.inspectField("Issued chain", obj.Object, "status", "certificate")
	case "clustertrustbundles":
		c.inspectField("Trust bundle", obj.Object, "spec", "trustBundle")
	case "apiservices":
		c.inspectField("API service", obj.Object, "spec", "caBundle")
	case "validatingwebhookconfigurations", "mutatingwebhookconfigurations":
		hooks, ok := obj.Object["webhooks"].([]any)
		if !ok && obj.Object["webhooks"] != nil {
			c.add("Webhook list", nil)
		}
		for i, h := range hooks {
			if i >= maxWebhooks || len(c.rows) >= maxCertificates {
				c.add("Webhook limit", nil)
				break
			}
			label := fmt.Sprintf("Webhook %d", i+1)
			hook, ok := h.(map[string]any)
			if !ok {
				c.add(label, nil)
				continue
			}
			c.inspectField(label, hook, "clientConfig", "caBundle")
		}
	}
	return c.rows
}

func (c *collector) add(label string, chain [][]byte) {
	row := Result{Kind: c.kind, Name: c.name, Component: label, Incomplete: true}
	if len(chain) > 0 {
		md, err := certinventory.InspectChainDER(chain)
		md.RedactNames()
		row.Metadata = md
		row.Incomplete = err != nil
	}
	c.rows = append(c.rows, row)
}

func (c *collector) inspectField(label string, obj map[string]any, path ...string) {
	value, found, err := unstructured.NestedFieldNoCopy(obj, path...)
	required := c.kind == "clustertrustbundle"
	if err == nil && !required && (!found || value == nil || value == "") {
		return
	}
	text, ok := value.(string)
	if err != nil || !ok || len(text) > c.remainingBytes || c.remainingBlocks <= 0 {
		c.add(label, nil)
		return
	}
	c.remainingBytes -= len(text)
	// ClusterTrustBundle stores a PEM string. Other APIs expose JSON-encoded
	// byte slices, so the dynamic client provides base64 strings.
	var raw []byte
	if required {
		raw = []byte(text)
	} else {
		raw, err = base64.StdEncoding.DecodeString(text)
		if err != nil {
			c.add(label, nil)
			return
		}
	}
	issued := c.kind == "certificatesigningrequest"
	limit := min(maxCertificates-len(c.rows), c.remainingBlocks)
	if issued {
		limit = certinventory.MaxChainCertificates
	}
	blocks, attempts, incomplete := certificates(raw, limit)
	c.remainingBlocks -= attempts
	if issued {
		// A malformed or truncated chain must not promote an intermediate to
		// the issued leaf or create adjacency across a missing certificate.
		if incomplete {
			blocks = nil
		}
		c.add(label, blocks)
		return
	}
	// Trust anchors may be unrelated and reordered. Never treat a following
	// entry as the signer of the preceding one.
	for i, der := range blocks {
		c.add(fmt.Sprintf("%s / CA %d", label, i+1), [][]byte{der})
	}
	if incomplete {
		c.add(label+" / Incomplete bundle", nil)
	}
}

// Decode isolated CERTIFICATE blocks only. Count malformed markers against
// the same budget as successful parses. Preserve other valid CA entries.
func certificates(raw []byte, limit int) (out [][]byte, attempts int, incomplete bool) {
	const begin = "-----BEGIN "
	for {
		start := bytes.Index(raw, []byte(begin))
		if start < 0 {
			break
		}
		if attempts == limit {
			return out, attempts, true
		}
		attempts++
		raw = raw[start:]
		segment := raw
		if next := bytes.Index(raw[len(begin):], []byte(begin)); next >= 0 {
			segment = raw[:len(begin)+next]
		}
		raw = raw[len(segment):]
		if !bytes.HasPrefix(segment, []byte("-----BEGIN CERTIFICATE-----")) {
			incomplete = true
			continue
		}
		block, _ := pem.Decode(segment)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Bytes) == 0 || len(block.Bytes) > certinventory.MaxCertificateBytes {
			incomplete = true
			continue
		}
		out = append(out, block.Bytes)
	}
	return out, attempts, incomplete || len(out) == 0
}
