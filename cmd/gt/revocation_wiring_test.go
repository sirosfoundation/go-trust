package main

import (
	"testing"

	"github.com/sirosfoundation/g119612/pkg/logging"
	"github.com/sirosfoundation/go-trust/pkg/registry/rpcert"
)

func TestRevocationSettings(t *testing.T) {
	for mode, want := range map[string]rpcert.RevocationMode{
		"":     rpcert.RevocationWarn,
		"warn": rpcert.RevocationWarn,
		"fail": rpcert.RevocationFail,
		"off":  rpcert.RevocationOff,
	} {
		s := revocationSettings(logging.SilentLogger(), "test", mode)
		if s.Mode != want {
			t.Errorf("revocation_mode %q: mode = %q, want %q", mode, s.Mode, want)
		}
		if s.Checker == nil || s.Checker != revocationChecker() {
			t.Errorf("revocation_mode %q: not the shared checker", mode)
		}
	}
}
