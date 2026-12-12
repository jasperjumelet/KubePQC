package main

import (
	"cmp"
	"slices"
	"strings"
	"time"

	"github.com/jasperjumelet/kubepqc/internal/certinventory"
)

// The review is an index over this snapshot's stable, sorted findings.
// Index pairs avoid copying large chains or consumer lists for every CA.
type certificateReview struct {
	Version    string            `json:"version"`
	Items      []certificateItem `json:"items"`
	Incomplete []int             `json:"incomplete,omitempty"`
}

type certificateItem struct {
	Fingerprint  string                `json:"fingerprint"`
	Locations    []certificateLocation `json:"locations"`
	Priority     string                `json:"priority"`
	Actions      []certificateAction   `json:"actions"`
	SameKeyCount int                   `json:"sameKeyCount,omitempty"`
}

type certificateLocation struct {
	Finding  int `json:"finding"`
	Position int `json:"position"`
}

type certificateAction struct {
	Code     string `json:"code"`
	Priority string `json:"priority"`
	Reason   string `json:"reason"`
	Step     string `json:"step"`
}

var priorities = map[string]int{"fix": 0, "renew": 1, "review": 2, "plan": 3, "monitor": 4}

func (item *certificateItem) add(code, priority, reason, step string) {
	for _, existing := range item.Actions {
		if existing.Code == code {
			return
		}
	}
	item.Actions = append(item.Actions, certificateAction{code, priority, reason, step})
}

func reviewCertificates(found []finding, now time.Time) *certificateReview {
	review := &certificateReview{Version: "certificates/v1", Items: []certificateItem{}}
	index := map[string]int{}
	keys := map[string]int{}
	for i, f := range found {
		incomplete := f.CertificateIncomplete || f.Source == "tls-secret" && len(f.CertificateChain) == 0
		for pos, c := range f.CertificateChain {
			if c.Fingerprint == "" {
				incomplete = true
				continue
			}
			idx, ok := index[c.Fingerprint]
			if !ok {
				idx = len(review.Items)
				index[c.Fingerprint] = idx
				review.Items = append(review.Items, certificateItem{Fingerprint: c.Fingerprint, Actions: []certificateAction{}})
				if c.SPKISHA256 != "" {
					keys[c.SPKISHA256]++
				}
			}
			item := &review.Items[idx]
			item.Locations = append(item.Locations, certificateLocation{i, pos})
		}
		if incomplete {
			review.Incomplete = append(review.Incomplete, i)
		}
	}
	entry := func(item certificateItem) certinventory.ChainEntry {
		loc := item.Locations[0]
		return found[loc.Finding].CertificateChain[loc.Position]
	}
	for i := range review.Items {
		item := &review.Items[i]
		c := entry(*item)
		item.SameKeyCount = keys[c.SPKISHA256]
		item.evaluate(c, found, now)
		slices.SortStableFunc(item.Actions, func(a, b certificateAction) int { return cmp.Compare(priorities[a.Priority], priorities[b.Priority]) })
		item.Priority = "monitor"
		if len(item.Actions) > 0 {
			item.Priority = item.Actions[0].Priority
		}
	}
	slices.SortFunc(review.Items, func(a, b certificateItem) int {
		if d := cmp.Compare(priorities[a.Priority], priorities[b.Priority]); d != 0 {
			return d
		}
		ae, be := entry(a).NotAfter, entry(b).NotAfter
		if ae != nil && be != nil && !ae.Equal(*be) {
			return ae.Compare(*be)
		}
		if ae == nil && be != nil {
			return 1
		}
		if ae != nil && be == nil {
			return -1
		}
		return cmp.Compare(a.Fingerprint, b.Fingerprint)
	})
	return review
}

func (item *certificateItem) evaluate(c certinventory.ChainEntry, found []finding, now time.Time) {
	issuedOnly := true
	for _, loc := range item.Locations {
		f := found[loc.Finding]
		if f.Resource.Kind != "certificatesigningrequest" {
			issuedOnly = false
		}
		if f.CertificateChain[loc.Position].SignatureVerification.Status == certinventory.VerificationInvalid {
			item.add("invalid-signature", "fix", "Signature verification failed", "Confirm the issuer and chain order. Reissue an invalid certificate and check the replacement signature.")
		}
		if loc.Position != 0 {
			continue
		}
		if f.CertTrusted != nil && !*f.CertTrusted && isEligibleTLSPath(f) {
			item.add("trust", "review", "TLS identity check failed", "Check the requested hostname, presented chain and scanner roots. Repeat with the intended client trust store.")
		}
		for _, u := range f.CertificateUses {
			if u.Served == "different" {
				item.add("different-leaf", "review", "Ingress served a different certificate", "Check SNI, controller reload and any upstream TLS termination. Repeat the handshake and compare fingerprints after rollout.")
			}
			if u.Kind == "certificate" {
				if u.expiryDiffers(c.NotAfter) {
					item.add("manager-expiry", "review", "cert-manager and Secret expiries differ", "Repeat the scan after issuance settles. Check which Certificate writes to this Secret and compare the latest leaf.")
				}
				if u.Ready == "False" {
					item.add("not-ready", "review", "cert-manager reports not ready", "Inspect Certificate conditions and issuance events. Confirm the target Secret receives the new certificate.")
				}
				if u.RenewalTime != nil && !u.RenewalTime.After(now) {
					item.add("renewal-due", "review", "Scheduled renewal time reached", "Check the latest issuance attempt and confirm renewal completed. A scheduled time alone cannot establish failure.")
				}
			}
		}
	}
	if issuedOnly {
		item.add("issued-only", "review", "Only seen in an issued CSR", "Confirm whether this certificate is deployed. Historical requests may remain after a rotation.")
	}
	if c.NotAfter == nil || c.NotBefore == nil {
		item.add("validity", "review", "Validity unknown", "Inspect the public certificate and obtain a complete chain.")
	} else if !issuedOnly {
		if now.Before(*c.NotBefore) {
			item.add("future", "fix", "Certificate not yet valid", "Check the rollout time and clock synchronization before serving this certificate.")
		}
		remaining := c.NotAfter.Sub(now)
		switch {
		case remaining <= 0:
			item.add("expired", "fix", "Certificate expired", "Check active consumers, replace the expired certificate and confirm the new expiry on each path.")
		case remaining <= 30*24*time.Hour:
			item.add("renew-30", "renew", "Expires within 30 days", "Confirm automatic renewal or schedule reissuance now. Check the fingerprint after reload.")
		case remaining <= 90*24*time.Hour:
			item.add("renew-90", "plan", "Expires within 90 days", "Review the renewal schedule and test replacement with a representative client.")
		}
	}
	if c.PublicKey.Name == "RSA" && c.PublicKeyBits > 0 && c.PublicKeyBits < 2048 {
		item.add("short-rsa", "review", "RSA key below 2048 bits", "Check the issuer policy and plan reissuance using a fresh approved key.")
	}
	signature := strings.ToUpper(strings.ReplaceAll(c.Signature.Name, "-", ""))
	if strings.Contains(signature, "SHA1") || strings.Contains(signature, "MD5") {
		item.add("legacy-digest", "review", "Legacy signature digest", "Check the affected chain and issuer profile. Test replacement with supported signature algorithms.")
	}
	if item.SameKeyCount > 1 {
		item.add("shared-key", "review", "Same public key on different certificates", "Confirm intentional reissuance or cross-signing. If rotation was intended, verify that the replacement has a new public key.")
	}
	if c.Classification == "unknown" || c.Classification == "" {
		item.add("unknown", "review", "Algorithm profile uncertain", "Confirm key and signature identifiers and verify the certificate encoding with the issuer.")
	}
	if c.PublicKey.Status == certinventory.Classical || c.Signature.Status == certinventory.Classical {
		reason := "Classical key and issuer signature"
		if c.Signature.Status != certinventory.Classical {
			reason = "Classical public key"
		} else if c.PublicKey.Status != certinventory.Classical {
			reason = "Classical issuer signature"
		}
		step := "Check issuer and client support for post-quantum signatures. Pilot a compatible replacement, then verify the served chain before retiring the previous certificate."
		if c.CertificateType == "ca" {
			step = "Inventory dependent chains. Distribute replacement trust and test clients before changing issuance or retiring the old CA."
		}
		if c.PublicKey.Status != certinventory.Classical {
			step = "The issuer still uses a classical signature. Test a new issuer chain and client trust before switching issuance."
		}
		item.add("migration", "plan", reason, step)
	}
	if c.PublicKey.Family == "ml-kem" {
		item.add("kem-key", "review", "Key encapsulation key", "Confirm the intended key usage. Check authentication signatures and TLS key exchange independently.")
	}
	if c.Classification == "pqc" {
		verified := false
		for _, loc := range item.Locations {
			if found[loc.Finding].CertificateChain[loc.Position].SignatureVerification.Status == certinventory.VerificationVerified {
				verified = true
			}
		}
		if !verified && !slices.ContainsFunc(item.Actions, func(a certificateAction) bool { return a.Code == "invalid-signature" }) {
			item.add("issuer-proof", "review", "PQC signature unverified", "Supply a matching issuer chain for signature verification and test trust separately.")
		}
	}
}
