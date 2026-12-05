//go:build dev

package main

import (
	"errors"
	"testing"
)

func TestDevK8sFlag(t *testing.T) {
	c, err := parse(t, nil, "--object", "o", "--bundle", "b", "--k8s", "off")
	if err != nil || c.k8s != k8sOff {
		t.Fatalf("--k8s off: k8s=%v err=%v", c.k8s, err)
	}
	if c, err := parse(t, nil, "--object", "o", "--bundle", "b"); err != nil || c.k8s != k8sAuto {
		t.Errorf("default: k8s=%v err=%v, want auto", c.k8s, err)
	}
	var fe *flagValueError
	if _, err := parse(t, nil, "--object", "o", "--bundle", "b", "--k8s", "maybe"); !errors.As(err, &fe) || fe.flag != "--k8s" {
		t.Errorf("--k8s maybe: %v, want a flagValueError", err)
	}
}
