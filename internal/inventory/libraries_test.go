package inventory

import (
	"strconv"
	"strings"
	"testing"
)

func TestLibraryVersionMigration(t *testing.T) {
	for _, tc := range []struct {
		name, version, review string
		action                bool
	}{
		{"OpenSSL", "1.1.1w-0+deb11u2", "Before 3.5.0", true},
		{"libssl3t64", "1:3.0.13-0ubuntu3.5", "Before 3.5.0", true},
		{"libcrypto3", "3.4.10-r1", "Before 3.5.0", true},
		{"openssl", "3.5.0", "3.5.0 or later", false},
		{"libssl3", "3.10.1-1~deb13u1", "3.5.0 or later", false},
		{"libssl3", "3.4.0-1~bpo12+1", "Before 3.5.0", true},
		{"libssl4", "4.1.0", "3.5.0 or later", false},
		{"openssl", "0.10.75", "", false},
		{"pyopenssl", "25.1.2", "", false},
		{"LibreSSL", "3.0.2", "", false},
		{"boringssl", "1.2.3", "", false},
		{"golang.org/x/crypto", "v0.61.0", "", false},
		{"openssh-server", "1:9.2p1-2+deb12u7", "", false},
	} {
		r := Record{State: "inventory"}
		LibraryVersion(&r, tc.name, tc.version)
		LibraryVersion(&r, tc.name, tc.version)
		if r.Properties["Library versions"] != strings.ToLower(tc.name)+" "+tc.version || r.Properties["OpenSSL upstream"] != tc.review || (len(r.Actions) > 0) != tc.action || len(r.Actions) > 1 {
			t.Errorf("wrong review %s %s: %v", tc.name, tc.version, r.Properties)
		}
		if tc.review != "" && r.Properties["OpenSSL provider"] != "Unknown" {
			t.Error("provider inferred from package version")
		}
		if r.State != "inventory" || len(r.Algorithms) > 0 || r.Certificate != nil {
			t.Error("invented algorithm evidence")
		}
	}
}

func TestLibraryBoundedAndRedacted(t *testing.T) {
	var r Record
	for _, unsafe := range []string{"", "3.5.0-rc1", "3.5.1+REDACT", "3.5.0\n", "REDACT3.5.0", "3.5.0/REDACT", "RED.ACT", strings.Repeat("3", 100000)} {
		LibraryVersion(&r, "openssl", unsafe)
	}
	LibraryVersion(&r, "REDACT/openssl", "1.1.1")
	LibraryVersion(&r, "not-openssl", "1.1.1")
	if r.Properties != nil || len(r.Actions) > 0 {
		t.Fatal("unreviewed name or unsafe version copied")
	}
	for i := range 100 {
		LibraryVersion(&r, "openssl", "3."+strconv.Itoa(i)+".1")
	}
	if r.Properties["Library coverage"] == "" || len(strings.Split(r.Properties["Library versions"], ", ")) != maxLibraryVersions || len(r.Actions) != 1 || r.Properties["OpenSSL upstream"] != "Versions on both sides of 3.5.0" {
		t.Error("bounded review or mixed version aggregation failed")
	}
}
