package main

import (
	"archive/tar"
	"bufio"
	"bytes"
	"debug/buildinfo"
	"io"
	"path"
	"strings"

	"github.com/jasperjumelet/kubepqc/internal/bominput"
)

const (
	maxPackageFile  = 16 << 20
	maxPackageBytes = 64 << 20
	maxExecutable   = 64 << 20
	maxBinaryBytes  = 512 << 20
	maxReleases     = 4096
)

type release struct{ name, version string }

type scan struct {
	files                     map[string][]release
	remaining                 int64
	packageBytes, binaryBytes int64
	entries, releases         int
}

func (s *scan) add(found []release, name, version string) ([]release, error) {
	// Reuse the importer's strict release and library catalog. Output the
	// accepted package spelling so a second import recognizes the same name.
	lib, ok := bominput.NormalizeLibrary(name, version)
	if !ok {
		return found, nil
	}
	s.releases++
	if s.releases > maxReleases {
		return nil, rejected
	}
	return append(found, release{strings.ToLower(name), lib.Version}), nil
}

func (s *scan) apply(tr *tar.Reader) error {
	// Whiteouts affect lower layers only, regardless of record order.
	// Keep metadata for earlier layers separate from newly discovered entries.
	parents := map[string]bool{}
	for name := range s.files {
		for p := name; p != "."; p = path.Dir(p) {
			parents[p] = true
		}
	}
	removed := map[string]bool{}
	changes := map[string][]release{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		s.entries++
		if err != nil || s.entries > maxEntries || h.Size < 0 || h.Size > maxExpanded || h.Typeflag == tar.TypeGNUSparse {
			return rejected
		}
		name, err := cleanName(h.Name)
		if err != nil {
			return rejected
		}
		base, dir := path.Base(name), path.Dir(name)
		if strings.HasPrefix(base, ".wh.") {
			if h.Size != 0 {
				return rejected
			}
			if base == ".wh..wh..opq" {
				if dir == "." || parents[dir] {
					removed[dir] = true
				}
			} else {
				victim := strings.TrimPrefix(base, ".wh.")
				if victim == "" || victim == "." || victim == ".." {
					return rejected
				}
				if p := path.Join(dir, victim); parents[p] {
					removed[p] = true
				}
			}
			continue
		}
		if h.Typeflag == tar.TypeDir {
			delete(s.files, name)
			continue
		}
		if parents[name] {
			removed[name] = true
		}
		if _, duplicate := changes[name]; duplicate {
			return rejected
		}
		// Never follow a link to read a package database or executable.
		if h.Typeflag != tar.TypeReg {
			continue
		}
		var found []release
		switch {
		case name == "lib/apk/db/installed" || name == "var/lib/dpkg/status" || (dir == "var/lib/dpkg/status.d" && !strings.HasSuffix(base, ".md5sums")):
			s.packageBytes += h.Size
			if h.Size > maxPackageFile || s.packageBytes > maxPackageBytes {
				return rejected
			}
			found, err = s.packages(tr, name == "lib/apk/db/installed", dir == "var/lib/dpkg/status.d")
		case h.Mode&0111 != 0 && h.Size >= 32 && h.Size <= maxExecutable:
			found, err = s.binary(tr, h.Size)
		}
		if err != nil {
			return rejected
		}
		if len(found) > 0 {
			changes[name] = found
		}
	}
	for name := range s.files {
		for p := name; ; p = path.Dir(p) {
			if removed[p] {
				delete(s.files, name)
				break
			}
			if p == "." {
				break
			}
		}
	}
	for name, found := range changes {
		s.files[name] = found
	}
	return nil
}

func (s *scan) packages(r io.Reader, apk, fragment bool) ([]release, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 4096), 1<<20)
	var found []release
	var name, version, status string
	flush := func() error {
		installed := apk || (fragment && status == "") || status == "install ok installed" || status == "hold ok installed"
		if name != "" && installed {
			var err error
			found, err = s.add(found, name, version)
			if err != nil {
				return err
			}
		}
		name, version, status = "", "", ""
		return nil
	}
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			if err := flush(); err != nil {
				return nil, err
			}
			continue
		}
		field, value, ok := bytes.Cut(line, []byte(":"))
		if !ok || len(field) > 8 {
			continue
		}
		switch {
		case apk && string(field) == "P", !apk && string(field) == "Package":
			if name != "" {
				return nil, rejected
			}
			name = string(bytes.TrimSpace(value))
		case apk && string(field) == "V", !apk && string(field) == "Version":
			version = string(bytes.TrimSpace(value))
		case !apk && string(field) == "Status":
			status = string(bytes.TrimSpace(value))
		}
	}
	if sc.Err() != nil || flush() != nil {
		return nil, rejected
	}
	return found, nil
}

// Look only for linked Go dependencies. Do not retain source paths,
// build settings, entry points or unrecognized module names.
func (s *scan) binary(r io.Reader, size int64) (found []release, err error) {
	var magic [4]byte
	if _, err := io.ReadFull(r, magic[:]); err != nil {
		return nil, rejected
	}
	if string(magic[:]) != "\x7fELF" {
		return nil, nil
	}
	s.binaryBytes += size
	if s.binaryBytes > maxBinaryBytes {
		return nil, rejected
	}
	data := make([]byte, size)
	copy(data, magic[:])
	if _, err := io.ReadFull(r, data[4:]); err != nil {
		return nil, rejected
	}
	if !bytes.Contains(data, []byte("\xff Go buildinf:")) {
		return nil, nil
	}
	defer func() {
		if recover() != nil {
			found = nil
			err = rejected
		}
	}()
	info, err := buildinfo.Read(bytes.NewReader(data))
	if err != nil {
		return nil, nil
	}
	for _, dep := range info.Deps {
		if dep.Replace != nil {
			dep = dep.Replace
		}
		found, err = s.add(found, dep.Path, dep.Version)
		if err != nil {
			return nil, rejected
		}
	}
	return found, nil
}
