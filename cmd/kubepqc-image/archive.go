package main

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"path"
	"strings"
)

const (
	maxArchive  int64 = 8 << 30
	maxExpanded int64 = 4 << 30
	maxEntries        = 250000
	maxLayers         = 128
	maxMetadata       = 4 << 20
)

var rejected = errors.New("invalid or unsupported archive")

type manifest struct {
	Config string
	Layers []string
}

type imageConfig struct {
	RootFS struct {
		Type    string   `json:"type"`
		DiffIDs []string `json:"diff_ids"`
	} `json:"rootfs"`
}

// Archive paths are identifiers used only for in-memory lookups.
func cleanName(name string) (string, error) {
	if name == "" || len(name) > 4096 || path.IsAbs(name) || strings.Contains(name, "\\") {
		return "", rejected
	}
	for _, part := range strings.Split(name, "/") {
		if part == ".." {
			return "", rejected
		}
	}
	return path.Clean(name), nil
}

type member struct{ offset, size int64 }

// The manifest may be written after all blobs. Only keep offsets, then
// process layers in manifest order regardless of their storage order.
func index(r io.ReaderAt, size int64) (map[string]member, error) {
	if size <= 0 || size > maxArchive {
		return nil, rejected
	}
	section := io.NewSectionReader(r, 0, size)
	tr := tar.NewReader(section)
	files := map[string]member{}
	for n := 0; n < 4096; n++ {
		h, err := tr.Next()
		if err == io.EOF {
			if !zeroTail(section) {
				return nil, rejected
			}
			return files, nil
		}
		if err != nil {
			return nil, rejected
		}
		name, err := cleanName(h.Name)
		if err != nil {
			return nil, rejected
		}
		if h.Typeflag == tar.TypeDir {
			continue
		}
		off, err := section.Seek(0, io.SeekCurrent)
		if _, ok := files[name]; ok || h.Typeflag != tar.TypeReg || err != nil || h.Size < 0 || h.Size > size-off {
			return nil, rejected
		}
		files[name] = member{off, h.Size}
	}
	return nil, rejected
}

func readMeta(r io.ReaderAt, m member) ([]byte, error) {
	if m.size <= 0 || m.size > maxMetadata {
		return nil, rejected
	}
	return io.ReadAll(io.NewSectionReader(r, m.offset, m.size))
}

func inspect(r io.ReaderAt, size int64) (document, error) {
	files, err := index(r, size)
	if err != nil {
		return document{}, rejected
	}
	data, err := readMeta(r, files["manifest.json"])
	var images []manifest
	if err != nil || json.Unmarshal(data, &images) != nil || len(images) != 1 {
		return document{}, rejected
	}
	image := images[0]
	if len(image.Layers) > maxLayers {
		return document{}, rejected
	}
	raw, err := readMeta(r, files[image.Config])
	if err != nil {
		return document{}, rejected
	}
	sum := sha256.Sum256(raw)
	id := hex.EncodeToString(sum[:])
	if image.Config != "blobs/sha256/"+id && image.Config != id+".json" {
		return document{}, rejected
	}
	var config imageConfig
	if json.Unmarshal(raw, &config) != nil || config.RootFS.Type != "layers" || len(config.RootFS.DiffIDs) != len(image.Layers) {
		return document{}, rejected
	}
	s := scan{files: map[string][]release{}, remaining: maxExpanded}
	for i, name := range image.Layers {
		m, ok := files[name]
		if !ok || m.size <= 0 {
			return document{}, rejected
		}
		src := io.NewSectionReader(r, m.offset, m.size)
		if err := s.layer(src, name, config.RootFS.DiffIDs[i]); err != nil {
			return document{}, rejected
		}
	}
	return s.document(id), nil
}

// Check the blob digest when content-addressed. The configuration's
// DiffID always covers the uncompressed tar stream, including its padding.
func (s *scan) layer(r io.Reader, name, expected string) error {
	blob := sha256.New()
	buffered := bufio.NewReader(io.TeeReader(r, blob))
	var plain io.Reader = buffered
	magic, err := buffered.Peek(2)
	if err != nil {
		return rejected
	}
	if bytes.Equal(magic, []byte{0x1f, 0x8b}) {
		gz, err := gzip.NewReader(buffered)
		if err != nil {
			return rejected
		}
		defer gz.Close()
		plain = gz
	}
	hash := sha256.New()
	limit := &io.LimitedReader{R: io.TeeReader(plain, hash), N: s.remaining + 1}
	if s.apply(tar.NewReader(limit)) != nil || !zeroTail(limit) || limit.N == 0 {
		return rejected
	}
	s.remaining = limit.N - 1
	if expected != "sha256:"+hex.EncodeToString(hash.Sum(nil)) {
		return rejected
	}
	if strings.HasPrefix(name, "blobs/") && name != "blobs/sha256/"+hex.EncodeToString(blob.Sum(nil)) {
		return rejected
	}
	return nil
}

func zeroTail(r io.Reader) bool {
	var buf [32768]byte
	for {
		n, err := r.Read(buf[:])
		for _, b := range buf[:n] {
			if b != 0 {
				return false
			}
		}
		if err != nil {
			return err == io.EOF
		}
	}
}
