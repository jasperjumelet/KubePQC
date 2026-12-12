// Package bominput imports a bounded, local projection of CycloneDX reports.
// An inventory records statements made by the BOM producer. The reader does
// not establish provenance, runtime usage or the absence of other algorithms.
package bominput

import (
	"cmp"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

type Inventory struct {
	Digest             string    `json:"digest"`
	Libraries          []Library `json:"libraries"`
	Algorithms         []string  `json:"algorithms"`
	Protocols          []string  `json:"protocols"`
	CertificateDigests []string  `json:"certificateDigests,omitempty"`
}

type Library struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
}

const (
	maxEntries   = 4096
	maxFiles     = 128
	maxFileBytes = 4 << 20
	maxBytes     = 32 << 20
)

var errPartial = errors.New("incomplete CycloneDX input")

// Load matches only the SHA-256 digest of a declared container against the
// caller's exact list of in-scope image digests. Errors never contain input
// data or paths. Other usable documents survive a rejected file.
func Load(dir string, allowed map[string]bool) ([]Inventory, error) {
	if dir == "" {
		return nil, nil
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() {
		return nil, errPartial
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, errPartial
	}
	defer root.Close()
	d, err := root.Open(".")
	if err != nil {
		return nil, errPartial
	}
	entries, err := d.ReadDir(maxEntries + 1)
	d.Close()
	if err != nil && err != io.EOF || len(entries) > maxEntries {
		return nil, errPartial
	}
	var files []string
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".json") {
			files = append(files, e.Name())
		}
	}
	slices.Sort(files)
	var partial error
	if len(files) > maxFiles {
		files = files[:maxFiles]
		partial = errPartial
	}
	remaining := maxBytes
	byDigest := map[string]*Inventory{}
	for _, name := range files {
		raw, ok := readFile(root, name, min(maxFileBytes, remaining))
		remaining -= len(raw)
		if !ok {
			partial = errPartial
			continue
		}
		inv, err := parse(raw, allowed)
		if err != nil {
			partial = errPartial
			continue
		}
		if inv.Digest == "" {
			continue
		}
		prior := byDigest[inv.Digest]
		if prior == nil {
			byDigest[inv.Digest] = &inv
			continue
		}
		prior.Algorithms = append(prior.Algorithms, inv.Algorithms...)
		prior.Protocols = append(prior.Protocols, inv.Protocols...)
		prior.Libraries = append(prior.Libraries, inv.Libraries...)
		prior.CertificateDigests = append(prior.CertificateDigests, inv.CertificateDigests...)
	}
	result := make([]Inventory, 0, len(byDigest))
	for _, inv := range byDigest {
		slices.Sort(inv.Algorithms)
		slices.Sort(inv.Protocols)
		slices.Sort(inv.CertificateDigests)
		slices.SortFunc(inv.Libraries, func(a, b Library) int { return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.Version, b.Version)) })
		inv.Algorithms = slices.Compact(inv.Algorithms)
		inv.Protocols = slices.Compact(inv.Protocols)
		inv.Libraries = slices.Compact(inv.Libraries)
		inv.CertificateDigests = slices.Compact(inv.CertificateDigests)
		result = append(result, *inv)
	}
	slices.SortFunc(result, func(a, b Inventory) int { return cmp.Compare(a.Digest, b.Digest) })
	return result, partial
}

// Kubernetes projected files have the form filename -> ..data/filename.
// Open that directory inside the configured root, then require a regular
// file. Reject every other user-facing symlink, including aliases in root.
func readFile(root *os.Root, name string, limit int) ([]byte, bool) {
	info, err := root.Lstat(name)
	if err != nil {
		return nil, false
	}
	if info.Mode()&os.ModeSymlink != 0 {
		target, err := root.Readlink(name)
		if err != nil || target != filepath.Join("..data", name) {
			return nil, false
		}
		data, err := root.OpenRoot("..data")
		if err != nil {
			return nil, false
		}
		defer data.Close()
		root = data
		info, err = root.Lstat(name)
		if err != nil {
			return nil, false
		}
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > int64(limit) {
		return nil, false
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) || opened.Size() != info.Size() {
		return nil, false
	}
	raw, err := io.ReadAll(io.LimitReader(f, info.Size()+1))
	return raw, err == nil && int64(len(raw)) == info.Size()
}
