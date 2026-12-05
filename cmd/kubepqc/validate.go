package main

import (
	"fmt"
	"net"
	"strconv"
	"time"

	"k8s.io/apimachinery/pkg/util/validation"
)

// validateConfig checks the command-line configuration before any network or
// Kubernetes work starts. It returns the first problem found so an invalid
// flag fails fast with a clear message instead of panicking or hanging later.
func validateConfig(timeout, interval time.Duration, listen, namespace string, serve bool) error {
	if timeout <= 0 {
		return fmt.Errorf("--timeout must be greater than zero")
	}
	if serve && interval <= 0 {
		return fmt.Errorf("--scan-interval must be greater than zero when --serve is enabled")
	}
	if err := validateListenAddress(listen); err != nil {
		return err
	}
	if namespace != "" {
		if errs := validation.IsDNS1123Label(namespace); len(errs) > 0 {
			return fmt.Errorf("--namespace %q is not a valid Kubernetes namespace name: %s", namespace, errs[0])
		}
	}
	return nil
}

// validateListenAddress checks that listen is a host:port address the Go
// net package can parse. It does not bind the port, so an address already in
// use is still accepted here.
func validateListenAddress(listen string) error {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return fmt.Errorf("--listen %q is not a valid host:port address", listen)
	}
	if host == "" && port == "" {
		return fmt.Errorf("--listen %q is not a valid host:port address", listen)
	}
	portNumber, err := strconv.Atoi(port)
	if err != nil || portNumber < 0 || portNumber > 65535 {
		return fmt.Errorf("--listen %q has an invalid port", listen)
	}
	return nil
}
