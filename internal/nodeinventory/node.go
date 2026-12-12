// Package nodeinventory combines the limited Kubernetes Node status view with
// optional operator-supplied public metadata. No SSH or host access is needed.
package nodeinventory

import (
	"errors"
	"io"
	"maps"
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/jasperjumelet/kubepqc/internal/bominput"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/util/validation"
)

type Node struct {
	Name     string             `json:"name"`
	OS       string             `json:"os,omitempty"`
	Kernel   string             `json:"kernel,omitempty"`
	Runtime  string             `json:"runtime,omitempty"`
	Packages []bominput.Library `json:"packages,omitempty"`
	SSH      *SSH               `json:"ssh,omitempty"`
}

type SSH struct {
	KEX               []string `json:"kex,omitempty"`
	HostKeyAlgorithms []string `json:"hostKeyAlgorithms,omitempty"`
	UnknownAlgorithms bool     `json:"unknownAlgorithms,omitempty"`
}

var systemValue = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9+_. ()/-]{0,95}$`)
var runtimeValue = regexp.MustCompile(`^(docker|containerd|cri-o|crio|cri-dockerd)://[a-zA-Z0-9+_.-]{1,60}$`)

func Project(n *corev1.Node) Node {
	result := Node{Name: n.Name}
	info := n.Status.NodeInfo
	if systemValue.MatchString(info.OSImage) {
		result.OS = info.OSImage
	} else if info.OperatingSystem == "linux" || info.OperatingSystem == "windows" {
		result.OS = info.OperatingSystem
	}
	if systemValue.MatchString(info.KernelVersion) {
		result.Kernel = info.KernelVersion
	}
	if runtimeValue.MatchString(info.ContainerRuntimeVersion) {
		result.Runtime = info.ContainerRuntimeVersion
	}
	return result
}

var errInput = errors.New("node inventory unavailable or incomplete")

// Read just two known file names for each in-scope node. os.Root permits
// Kubernetes' projected volume symlinks but refuses escapes outside the root.
func Enrich(dir string, nodes []Node, ssh bool) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return errInput
	}
	defer root.Close()
	remaining := int64(16 << 20)
	partial := false
	read := func(name string) string {
		const limit = 128 << 10
		info, err := root.Stat(name)
		if os.IsNotExist(err) {
			return ""
		}
		if err != nil || !info.Mode().IsRegular() || info.Size() > limit || info.Size() > remaining {
			partial = true
			return ""
		}
		file, err := root.Open(name)
		if err != nil {
			partial = true
			return ""
		}
		defer file.Close()
		data, err := io.ReadAll(io.LimitReader(file, limit+1))
		remaining -= int64(len(data))
		if err != nil || len(data) > limit || remaining < 0 {
			partial = true
			return ""
		}
		return string(data)
	}
	for i := range nodes {
		n := &nodes[i]
		if len(validation.IsDNS1123Subdomain(n.Name)) > 0 {
			partial = true
			continue
		}
		seen := map[bominput.Library]bool{}
		for row := range strings.SplitSeq(read(n.Name+".packages"), "\n") {
			fields := strings.Fields(row)
			if len(fields) != 2 {
				continue
			}
			lib, ok := bominput.NormalizeLibrary(fields[0], fields[1])
			if !ok || seen[lib] {
				continue
			}
			if len(seen) >= 128 {
				partial = true
				break
			}
			seen[lib] = true
			n.Packages = append(n.Packages, lib)
		}
		if ssh {
			if raw := read(n.Name + ".sshd"); raw != "" {
				n.SSH = effectiveSSH(raw)
				if n.SSH == nil {
					partial = true
				}
			}
		}
	}
	if partial {
		return errInput
	}
	return nil
}

// Process specific effective settings only, never expand Include or Match.
// Unknown identifiers cannot turn an incomplete list into a classical verdict.
func effectiveSSH(raw string) *SSH {
	out := &SSH{}
	kex, host := map[string]bool{}, map[string]bool{}
	seen := map[string]bool{}
	for line := range strings.SplitSeq(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		field := strings.ToLower(fields[0])
		if field == "include" || field == "match" || seen[field] {
			return nil
		}
		if field != "kexalgorithms" && field != "hostkeyalgorithms" {
			continue
		}
		if len(fields) != 2 {
			return nil
		}
		seen[field] = true
		for alg := range strings.SplitSeq(fields[1], ",") {
			switch field {
			case "kexalgorithms":
				switch alg {
				case "mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com", "curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521", "diffie-hellman-group-exchange-sha256", "diffie-hellman-group14-sha1", "diffie-hellman-group14-sha256", "diffie-hellman-group16-sha512", "diffie-hellman-group18-sha512":
					kex[alg] = true
				default:
					out.UnknownAlgorithms = true
				}
			case "hostkeyalgorithms":
				switch strings.TrimSuffix(alg, "-cert-v01@openssh.com") {
				case "ssh-ed25519", "rsa-sha2-256", "rsa-sha2-512", "ssh-rsa", "ssh-dss", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com":
					host[alg] = true
				default:
					out.UnknownAlgorithms = true
				}
			}
		}
	}
	if len(kex)+len(host) == 0 && !out.UnknownAlgorithms {
		return nil
	}
	out.KEX = slices.Sorted(maps.Keys(kex))
	out.HostKeyAlgorithms = slices.Sorted(maps.Keys(host))
	return out
}
