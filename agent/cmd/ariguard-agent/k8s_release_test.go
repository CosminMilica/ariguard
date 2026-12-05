//go:build !dev

package main

import "testing"

func TestReleaseHasNoK8sFlag(t *testing.T) {
	if _, err := parse(t, nil, "--object", "o", "--bundle", "b", "--k8s", "off"); err == nil {
		t.Error("--k8s accepted in a release build")
	}
}
