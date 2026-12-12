// Command kubepqc-image reads one local Docker save archive. It never
// executes image contents or extracts archive members onto the host.
package main

import (
	"cmp"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
)

type component struct {
	Type    string   `json:"type"`
	Name    string   `json:"name"`
	Version string   `json:"version,omitempty"`
	Hashes  []digest `json:"hashes,omitempty"`
}

type digest struct {
	Algorithm string `json:"alg"`
	Content   string `json:"content"`
}

type document struct {
	Format   string `json:"bomFormat"`
	Spec     string `json:"specVersion"`
	Version  int    `json:"version"`
	Metadata struct {
		Component component `json:"component"`
	} `json:"metadata"`
	Components []component `json:"components"`
}

func (s *scan) document(config string) document {
	d := document{Format: "CycloneDX", Spec: "1.6", Version: 1, Components: []component{}}
	d.Metadata.Component = component{Type: "container", Name: "local-image", Hashes: []digest{{"SHA-256", config}}}
	unique := map[release]bool{}
	for _, found := range s.files {
		for _, r := range found {
			if !unique[r] {
				unique[r] = true
				d.Components = append(d.Components, component{Type: "library", Name: r.name, Version: r.version})
			}
		}
	}
	slices.SortFunc(d.Components, func(a, b component) int {
		return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.Version, b.Version))
	})
	return d
}

func run(args []string, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("kubepqc-image", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	archive := fs.String("archive", "", "Docker save archive")
	if fs.Parse(args) != nil || *archive == "" || fs.NArg() != 0 {
		fmt.Fprintln(errOut, "Usage: kubepqc-image --archive image.tar")
		return 2
	}
	f, err := os.Open(*archive)
	if err != nil {
		fmt.Fprintln(errOut, "Could not open the local image archive.")
		return 1
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		fmt.Fprintln(errOut, "Expected a regular local archive.")
		return 1
	}
	d, err := inspect(f, info.Size())
	if err != nil {
		fmt.Fprintln(errOut, "Image scan rejected. Check archive format, layer integrity and scan limits.")
		return 1
	}
	if json.NewEncoder(out).Encode(d) != nil {
		fmt.Fprintln(errOut, "Could not write the CycloneDX report.")
		return 1
	}
	return 0
}

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }
