package nodeinventory

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/jasperjumelet/kubepqc/internal/bominput"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestRejectConditionalSSH(t *testing.T) {
	for _, line := range []string{"Match User test", "Include some_file", "kexalgorithms curve25519-sha256"} {
		if effectiveSSH("KexAlgorithms mlkem768x25519-sha256\n"+line+"\n") != nil {
			t.Fatal("ambiguous SSH policy")
		}
	}
}

func writeInventory(t *testing.T, dir, name, data string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0600); err != nil {
		t.Fatal("cannot create node inventory fixture")
	}
}

func noMarker(t *testing.T, value any) {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil || strings.Contains(string(data), "redact-me") {
		t.Fatal("unreviewed data surfaced in node projection")
	}
}

func TestNodeProjection(t *testing.T) {
	n := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "worker-1", Labels: map[string]string{"team": "redact-me"}, Annotations: map[string]string{"note": "redact-me"}},
		Status: corev1.NodeStatus{NodeInfo: corev1.NodeSystemInfo{
			OSImage: "Debian GNU/Linux 12 (bookworm)", OperatingSystem: "linux", KernelVersion: "6.1.0-27-amd64", ContainerRuntimeVersion: "containerd://2.0.0",
			SystemUUID: "redact-me", MachineID: "redact-me", BootID: "redact-me", KubeletVersion: "redact-me",
		}},
	}
	got := Project(n)
	if got.Name != "worker-1" || got.OS != n.Status.NodeInfo.OSImage || got.Kernel != n.Status.NodeInfo.KernelVersion || got.Runtime != n.Status.NodeInfo.ContainerRuntimeVersion {
		t.Fatal("missing public OS or runtime metadata")
	}
	noMarker(t, got)
	n.Status.NodeInfo.OSImage = "redact-me\nsecond line"
	n.Status.NodeInfo.KernelVersion = "redact-me?unexpected"
	n.Status.NodeInfo.ContainerRuntimeVersion = "other://redact-me"
	got = Project(n)
	if got.OS != "linux" || got.Kernel != "" || got.Runtime != "" {
		t.Fatal("invalid values accepted")
	}
	noMarker(t, got)
}

func TestNodePackageScopeAndOptionalSSH(t *testing.T) {
	dir := t.TempDir()
	writeInventory(t, dir, "worker-a.packages", "libssl3 3.0.16\nlibssl 3.0.16\nliboqs 1.0+redact-me\nredact-me 2.0\nopenssl 3.1 redact-me\n")
	writeInventory(t, dir, "worker-b.packages", "libcrypto3 3.0.1\n")
	writeInventory(t, dir, "worker-a.sshd", "KexAlgorithms curve25519-sha256,mlkem768x25519-sha256,curve25519-sha256\nHostKeyAlgorithms rsa-sha2-512,ssh-ed25519-cert-v01@openssh.com\nHostKey /redact-me\n")
	writeInventory(t, dir, "worker-b.sshd", strings.Repeat("x", 130<<10))
	for _, on := range []bool{false, true} {
		nodes := []Node{{Name: "worker-a"}, {Name: "no-data"}}
		if err := Enrich(dir, nodes, on); err != nil {
			t.Fatal("missing optional input or another node affected snapshot")
		}
		noMarker(t, nodes)
		want := []bominput.Library{{Name: "libssl", Version: "3.0.16"}, {Name: "liboqs"}}
		if !slices.Equal(nodes[0].Packages, want) || len(nodes[1].Packages) != 0 || nodes[1].SSH != nil {
			t.Fatal("duplicate, invalid or out-of-scope packages retained")
		}
		ssh := nodes[0].SSH
		if !on {
			if ssh != nil {
				t.Fatal("SSH imported without opt-in")
			}
			continue
		}
		if ssh == nil || ssh.UnknownAlgorithms || !slices.Equal(ssh.KEX, []string{"curve25519-sha256", "mlkem768x25519-sha256"}) ||
			!slices.Equal(ssh.HostKeyAlgorithms, []string{"rsa-sha2-512", "ssh-ed25519-cert-v01@openssh.com"}) {
			t.Fatal("effective SSH fields or sorting incorrect")
		}
	}
}

func TestNodeSSHUnknownInput(t *testing.T) {
	dir := t.TempDir()
	writeInventory(t, dir, "worker.sshd", "kexalgorithms redact-me,curve25519-sha256\nhostkeyalgorithms redact-me\n")
	nodes := []Node{{Name: "worker"}}
	if Enrich(dir, nodes, true) != nil {
		t.Fatal("expected partially recognized SSH input")
	}
	got := nodes[0].SSH
	if got == nil || !got.UnknownAlgorithms || !slices.Equal(got.KEX, []string{"curve25519-sha256"}) || len(got.HostKeyAlgorithms) != 0 {
		t.Fatal("unknown algorithms lost or retained verbatim")
	}
	noMarker(t, nodes)
	writeInventory(t, dir, "worker.sshd", "unrecognized redact-me\n")
	nodes = []Node{{Name: "worker"}}
	if Enrich(dir, nodes, true) != errInput || nodes[0].SSH != nil {
		t.Fatal("unrecognized SSH document silently accepted")
	}
}

func TestNodeInputBoundaries(t *testing.T) {
	dir := t.TempDir()
	writeInventory(t, dir, "worker.sshd", strings.Repeat("x", (128<<10)+1))
	writeInventory(t, dir, "big.packages", strings.Repeat("x", (128<<10)+1))
	var packages strings.Builder
	for i := range 129 {
		fmt.Fprintf(&packages, "openssl 3.0.%d\n", i)
	}
	writeInventory(t, dir, "many.packages", packages.String())
	writeInventory(t, dir, "ok.packages", "liboqs 0.12.0\n")
	if err := Enrich(dir, []Node{{Name: "worker"}}, false); err != nil {
		t.Fatal("SSH inputs read while disabled")
	}
	nodes := []Node{{Name: "worker"}, {Name: "big"}, {Name: "many"}, {Name: "../escape"}, {Name: "ok"}}
	if err := Enrich(dir, nodes, true); err != errInput {
		t.Fatal("missing generic error for partial input")
	}
	if nodes[0].SSH != nil || len(nodes[1].Packages) != 0 || len(nodes[2].Packages) != 128 || len(nodes[3].Packages) != 0 || len(nodes[4].Packages) != 1 {
		t.Fatal("limits not enforced or unaffected node dropped")
	}
	if err := Enrich(dir, []Node{{Name: "../escape"}}, false); err != errInput {
		t.Fatal("invalid node name accepted")
	}
	if err := Enrich(filepath.Join(dir, "redact-me"), nodes, true); err != errInput {
		t.Fatal("unexpected error on inaccessible directory")
	}
}

func TestSSHRejectsConditionalAndRepeatedSettings(t *testing.T) {
	const base = "KexAlgorithms curve25519-sha256\n"
	for _, extra := range []string{"Match User ignored", "Include elsewhere", "KexAlgorithms mlkem768x25519-sha256", "HostKeyAlgorithms rsa-sha2-512 ssh-rsa"} {
		if effectiveSSH(base+extra) != nil {
			t.Fatal("ambiguous policy presented as effective settings")
		}
	}
}
