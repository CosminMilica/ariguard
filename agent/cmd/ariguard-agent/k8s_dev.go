//go:build dev

package main

import "flag"

func init() {
	devFlags = func(fs *flag.FlagSet) func(*config) error {
		k8s := fs.String("k8s", "auto", "dev builds only: Kubernetes integration, auto|off (off: no API, no pod identity, kill-gate, isolation or learn-mode)")
		return func(c *config) error {
			m, err := parseK8sMode(*k8s)
			if err != nil {
				return &flagValueError{flag: "--k8s", err: err}
			}
			c.k8s = m
			return nil
		}
	}
}
