package main

import (
	"strings"
	"testing"
	"time"
)

func TestValidateConfigAcceptsValidValues(t *testing.T) {
	cases := []struct {
		name     string
		timeout  time.Duration
		interval time.Duration
		listen   string
		ns       string
		serve    bool
	}{
		{name: "defaults", timeout: 8 * time.Second, interval: 5 * time.Minute, listen: ":8080"},
		{name: "dashboard with namespace", timeout: 8 * time.Second, interval: time.Minute, listen: "127.0.0.1:9090", ns: "payments", serve: true},
		{name: "ipv6 listen", timeout: time.Second, interval: time.Minute, listen: "[::1]:8443", ns: "payments", serve: true},
		{name: "ephemeral listen port", timeout: time.Second, interval: time.Minute, listen: "127.0.0.1:0", ns: "payments", serve: true},
		{name: "interval is optional without serve", timeout: time.Second, interval: 0, listen: ":8080", ns: "payments"},
		{name: "empty namespace means all namespaces", timeout: time.Second, interval: time.Minute, listen: ":8080", ns: "", serve: true},
		{name: "longest valid namespace", timeout: time.Second, interval: time.Minute, listen: ":8080", ns: strings.Repeat("a", 63), serve: true},
		{name: "valid label namespace", timeout: time.Second, interval: time.Minute, listen: ":8080", ns: "web-frontend-2", serve: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := validateConfig(tc.timeout, tc.interval, tc.listen, tc.ns, tc.serve); err != nil {
				t.Fatalf("validateConfig() = %v, want nil", err)
			}
		})
	}
}

func TestValidateConfigRejectsInvalidValues(t *testing.T) {
	cases := []struct {
		name     string
		timeout  time.Duration
		interval time.Duration
		listen   string
		ns       string
		serve    bool
		want     string
	}{
		{name: "zero timeout", timeout: 0, interval: time.Minute, listen: ":8080", want: "--timeout"},
		{name: "negative timeout", timeout: -time.Second, interval: time.Minute, listen: ":8080", want: "--timeout"},
		{name: "zero interval with serve", timeout: time.Second, interval: 0, listen: ":8080", serve: true, want: "--scan-interval"},
		{name: "negative interval with serve", timeout: time.Second, interval: -time.Minute, listen: ":8080", serve: true, want: "--scan-interval"},
		{name: "listen without port", timeout: time.Second, interval: time.Minute, listen: "127.0.0.1", serve: true, want: "--listen"},
		{name: "listen with non numeric port", timeout: time.Second, interval: time.Minute, listen: ":https", serve: true, want: "--listen"},
		{name: "listen port too large", timeout: time.Second, interval: time.Minute, listen: "127.0.0.1:70000", serve: true, want: "--listen"},
		{name: "listen port negative", timeout: time.Second, interval: time.Minute, listen: "127.0.0.1:-1", serve: true, want: "--listen"},
		{name: "namespace uppercase", timeout: time.Second, interval: time.Minute, listen: ":8080", ns: "Payments", serve: true, want: "--namespace"},
		{name: "namespace underscore", timeout: time.Second, interval: time.Minute, listen: ":8080", ns: "foo_bar", serve: true, want: "--namespace"},
		{name: "namespace space", timeout: time.Second, interval: time.Minute, listen: ":8080", ns: "foo bar", serve: true, want: "--namespace"},
		{name: "namespace too long", timeout: time.Second, interval: time.Minute, listen: ":8080", ns: strings.Repeat("a", 64), serve: true, want: "--namespace"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateConfig(tc.timeout, tc.interval, tc.listen, tc.ns, tc.serve)
			if err == nil {
				t.Fatalf("validateConfig() = nil, want an error containing %q", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %q, want it to mention %q", err, tc.want)
			}
		})
	}
}
