package main

import (
	"slices"
	"strconv"
	"strings"
)

// Correlate only an exact digest. Never match a mutable tag or reuse a
// template digest when a pod reports a different runtime digest. All links
// are unverified, and stay outside the transport readiness calculation.
func correlateImageEvidence(found []finding) {
	type fileSummary struct {
		count   int
		signals []string
		actions []string
	}
	files := map[string]*fileSummary{}
	byDigest := map[string][]int{}
	for i, f := range found {
		if f.Inventory == nil || f.Inventory.Domain != "images" {
			continue
		}
		id := f.Inventory.Properties["Declared image digest"]
		if id == "" {
			continue
		}
		if f.Resource.Kind == "sbom" {
			byDigest[id] = append(byDigest[id], i)
			continue
		}
		summary := files[id]
		if summary == nil {
			summary = &fileSummary{}
			files[id] = summary
		}
		summary.count++
		for _, a := range f.Inventory.Algorithms {
			if !slices.Contains(summary.signals, a) {
				summary.signals = append(summary.signals, a)
			}
		}
		for _, a := range f.Inventory.actions {
			if !slices.Contains(summary.actions, a) {
				summary.actions = append(summary.actions, a)
			}
		}

	}
	hits := map[int]int{}
	for _, f := range found {
		item := f.Inventory
		if item == nil || item.Domain != "workloads" || item.Properties["Container type"] == "" {
			continue
		}
		props := item.Properties
		id, source := props["Runtime image digest"], "runtime"
		if id == "" {
			id, source = props["Pinned image digest"], "pinned"
		}
		if summary := files[id]; summary != nil {
			props["Image file findings"] = strconv.Itoa(summary.count)
			props["File association"] = "Declared digest matches " + source + " image digest. Contents unverified"
			props["Image file algorithms"] = strings.Join(summary.signals, ", ")
			item.actions = append(item.actions, summary.actions...)
		}
		switch ids := byDigest[id]; len(ids) {
		case 0:
			if id == "" {
				props["SBOM"] = "No image digest"
			} else {
				props["SBOM"] = "No matching document"
			}
		case 1:
			ref := found[ids[0]]
			props["SBOM"] = ref.Resource.Name
			props["Document association"] = "Declared digest matches " + source + " image digest. Signature unverified"
			for _, k := range []string{"Library markers", "Library versions", "OpenSSL upstream", "OpenSSL provider"} {
				if value := ref.Inventory.Properties[k]; value != "" {
					props["SBOM "+k] = value
				}
			}
			item.actions = append(item.actions, ref.Inventory.actions...)
			hits[ids[0]]++
		default:
			props["SBOM"] = "Conflicting documents"
			item.actions = append(item.actions, "Review duplicate SBOMs for this image digest")
		}
	}
	for _, ids := range byDigest {
		for _, i := range ids {
			found[i].Inventory.Properties["Linked containers and templates"] = strconv.Itoa(hits[i])
		}
	}
}
