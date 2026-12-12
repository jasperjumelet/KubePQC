package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jasperjumelet/kubepqc/internal/bominput"
)

type entry struct {
	name string
	body []byte
}

func file(name, body string) entry { return entry{name, []byte(body)} }

func tarball(t *testing.T, files ...entry) []byte {
	t.Helper()
	var output bytes.Buffer
	tw := tar.NewWriter(&output)
	for _, f := range files {
		if err := tw.WriteHeader(&tar.Header{Name: f.name, Typeflag: tar.TypeReg, Size: int64(len(f.body)), Mode: 0755}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(f.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return output.Bytes()
}

func hash(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func image(t *testing.T, modern bool, layers ...[]byte) ([]entry, string) {
	t.Helper()
	var files []entry
	var config imageConfig
	config.RootFS.Type = "layers"
	var m manifest
	for _, layer := range layers {
		config.RootFS.DiffIDs = append(config.RootFS.DiffIDs, "sha256:"+hash(layer))
		name := hash(layer) + "/layer.tar"
		if modern {
			var data bytes.Buffer
			gz := gzip.NewWriter(&data)
			if _, err := gz.Write(layer); err != nil {
				t.Fatal(err)
			}
			if err := gz.Close(); err != nil {
				t.Fatal(err)
			}
			layer = data.Bytes()
			name = "blobs/sha256/" + hash(layer)
		}
		m.Layers = append(m.Layers, name)
		files = append([]entry{{name, layer}}, files...)
	}
	raw, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	id := hash(raw)
	m.Config = id + ".json"
	if modern {
		m.Config = "blobs/sha256/" + id
	}
	metadata, err := json.Marshal([]manifest{m})
	if err != nil {
		t.Fatal(err)
	}
	return append(files, entry{m.Config, raw}, entry{"manifest.json", metadata}), id
}

const apk = "lib/apk/db/installed"
const dpkg = "var/lib/dpkg/status"

func TestDockerSaveToImport(t *testing.T) {
	for _, modern := range []bool{false, true} {
		lower := tarball(t,
			file(apk, "P:libssl3\nV:3.4.2-r1\n\nP:unknown\nV:secret-marker\n\nP:libcrypto3\nV:3.4.2-r1"),
			file(dpkg, "Package: openssh-client\nVersion: 1:9.2p1-2\nStatus: install ok installed\n\nPackage: openssh-server\nStatus: deinstall ok config-files\nVersion: 1.2.3\n"),
			file("var/lib/dpkg/status.d/old", "Package: liboqs\nVersion: 1.2.0\n"),
			file("path-secret-marker", "unrelated-marker"))
		upper := tarball(t,
			file("var/lib/dpkg/status.d/current", "Package: libgcrypt20\nVersion: unsafe-marker\n"),
			file("var/lib/dpkg/status.d/.wh..wh..opq", ""))
		entries, id := image(t, modern, lower, upper)
		data := tarball(t, entries...)
		work := t.TempDir()
		src := filepath.Join(work, "image.tar")
		if err := os.WriteFile(src, data, 0600); err != nil {
			t.Fatal(err)
		}
		var out, errOut bytes.Buffer
		if code := run([]string{"--archive", src}, &out, &errOut); code != 0 || errOut.Len() != 0 {
			t.Fatal("scan failed")
		}
		if strings.Contains(out.String(), "marker") || strings.Contains(out.String(), "openssh-server") || strings.Contains(out.String(), "liboqs") {
			t.Fatal("reported removed or sensitive material")
		}
		if err := os.WriteFile(filepath.Join(work, "sbom.json"), out.Bytes(), 0600); err != nil {
			t.Fatal(err)
		}
		inventories, err := bominput.Load(work, map[string]bool{"sha256:" + id: true})
		if err != nil || len(inventories) != 1 {
			t.Fatal("unexpected report subject")
		}
		libs := inventories[0].Libraries
		if len(libs) != 4 {
			t.Fatalf("expected 4 matched packages, got %d", len(libs))
		}
		found := map[string]string{}
		for _, lib := range libs {
			found[lib.Name] = lib.Version
		}
		if found["libssl"] != "3.4.2-r1" || found["libcrypto"] != "3.4.2-r1" || found["OpenSSH client"] != "1:9.2p1-2" || found["libgcrypt"] != "" {
			t.Fatal("incorrect package projection")
		}
	}
}

func TestLayerOrderAndWhiteouts(t *testing.T) {
	lower := tarball(t, file(apk, "P:libssl3\nV:3.2.0\n"), file(dpkg, "Package: openssl\nStatus: install ok installed\nVersion: 1.1.1\n"))
	for _, test := range []struct {
		name  string
		upper []entry
		want  int
	}{
		{"hide ancestor", []entry{file(".wh.lib", ""), file("var/lib/dpkg/.wh.status", "")}, 0},
		{"root opacity", []entry{file(".wh..wh..opq", "")}, 0},
		{"override package database", []entry{file(apk, "P:unrelated\nV:9.1\n")}, 1},
		{"keep additions before opacity", []entry{file(apk, "P:libcrypto3\nV:3.7.0-r0"), file("lib/apk/db/.wh..wh..opq", "")}, 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			entries, _ := image(t, true, lower, tarball(t, test.upper...))
			data := tarball(t, entries...)
			d, err := inspect(bytes.NewReader(data), int64(len(data)))
			if err != nil || len(d.Components) != test.want {
				t.Fatal("unexpected final filesystem inventory")
			}
			for _, c := range d.Components {
				if c.Name == "libssl3" {
					t.Fatal("stale lower-layer record")
				}
			}
		})
	}
}

func TestRejectMismatchedOrUnsafeArchives(t *testing.T) {
	layer := tarball(t, file(apk, "P:libssl3\nV:3.2.0\n"))
	for _, caseName := range []string{"config", "diff-id", "blob", "duplicate", "traversal", "multiple images", "truncated", "missing layer", "tail"} {
		t.Run(caseName, func(t *testing.T) {
			parts, _ := image(t, caseName == "blob", layer)
			switch caseName {
			case "config":
				parts[1].body = append(parts[1].body, ' ')
			case "diff-id":
				parts[0].body = tarball(t, file(apk, "P:libssl3\nV:3.3.0\n"))
			case "blob":
				alt := "blobs/sha256/" + strings.Repeat("a", 64)
				parts[2].body = bytes.ReplaceAll(parts[2].body, []byte(parts[0].name), []byte(alt))
				parts[0].name = alt
			case "duplicate":
				parts = append(parts, parts[0])
			case "traversal":
				parts, _ = image(t, false, tarball(t, file("../"+apk, "")))
			case "multiple images":
				parts[2].body = []byte("[{},{}]")
			case "missing layer":
				parts = parts[1:]
			}
			raw := tarball(t, parts...)
			if caseName == "truncated" {
				raw = raw[:len(raw)/4]
			}
			if caseName == "tail" {
				raw = append(raw, 1)
			}
			if _, err := inspect(bytes.NewReader(raw), int64(len(raw))); err == nil {
				t.Fatal("invalid image accepted")
			}
		})
	}
}

func TestNoDiagnosticDisclosure(t *testing.T) {
	for _, args := range [][]string{{"--archive", filepath.Join(t.TempDir(), "private-marker")}, {"--private-marker"}} {
		var out, diag bytes.Buffer
		if run(args, &out, &diag) == 0 || out.Len() > 0 || strings.Contains(diag.String(), "private-marker") {
			t.Fatal("misleading or unsafe diagnostic")
		}
	}
}
