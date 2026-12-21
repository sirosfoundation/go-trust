package mdociaca

import (
	"context"
	"crypto/x509"
	"testing"
	"time"

	"github.com/sirosfoundation/go-trust/pkg/authzen"
	"github.com/sirosfoundation/go-trust/pkg/registry"
	"github.com/sirosfoundation/go-trust/pkg/registry/revocationtest"
	"github.com/sirosfoundation/go-trust/pkg/registry/rpcert"
)

// revocationOff is for tests about other things than revocation: their
// certificates name no CRL or OCSP responder, which the default refuses.
var revocationOff = registry.RevocationSettings{Mode: rpcert.RevocationOff}

// evaluateWithRevocation evaluates leaf, issued by the test CA serving as
// the issuer's only IACA.
func evaluateWithRevocation(t *testing.T, p *revocationtest.PKI, s registry.RevocationSettings, leaf *x509.Certificate) *authzen.EvaluationResponse {
	t.Helper()
	mock := newMockIssuerServer(t, []*x509.Certificate{p.CA})
	t.Cleanup(mock.Close)
	reg, err := New(&Config{Revocation: s, AllowPrivateIPs: true, AllowHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := reg.Evaluate(context.Background(), &authzen.EvaluationRequest{
		Subject:  authzen.Subject{Type: "key", ID: mock.URL()},
		Resource: authzen.Resource{Type: "x5c", Key: []interface{}{certToBase64(leaf)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestEvaluate_Revocation(t *testing.T) {
	p := revocationtest.New(t)
	good := p.Leaf("Good", true, false)
	revoked := p.Leaf("Revoked", true, false)
	p.Publish(revocationtest.CRL{Revoked: []*x509.Certificate{revoked}})
	checker := registry.NewX509RevocationChecker(registry.X509RevocationCheckerConfig{
		AllowPrivateIPs: true,
		Now:             func() time.Time { return p.Now },
	})
	settings := func(mode rpcert.RevocationMode) registry.RevocationSettings {
		return registry.RevocationSettings{Mode: mode, Checker: checker}
	}

	tests := []struct {
		name     string
		mode     rpcert.RevocationMode
		leaf     *x509.Certificate
		allowed  bool
		code     string
		noAnswer bool
		state    string
	}{
		{name: "absent setting, good", leaf: good, allowed: true, state: "good"},
		{name: "absent setting, revoked", leaf: revoked, allowed: true, state: "revoked"},
		{name: "absent setting, no revocation pointer", leaf: p.Leaf("Unpointed", false, false), allowed: true, state: "undetermined"},
		{name: "fail, no revocation pointer", mode: rpcert.RevocationFail, leaf: p.Leaf("Unpointed2", false, false), code: registry.DenyCodeRevocationUndetermined, noAnswer: true},
		{name: "fail, revoked", mode: rpcert.RevocationFail, leaf: revoked, code: registry.DenyCodeCertificateRevoked},
		{name: "warn, revoked", mode: rpcert.RevocationWarn, leaf: revoked, allowed: true, state: "revoked"},
		{name: "off, revoked", mode: rpcert.RevocationOff, leaf: revoked, allowed: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := evaluateWithRevocation(t, p, settings(tt.mode), tt.leaf)
			if resp.Decision != tt.allowed {
				t.Fatalf("decision = %v, want %v: %+v", resp.Decision, tt.allowed, resp.Context)
			}
			reason := map[string]interface{}{}
			if resp.Context != nil && resp.Context.Reason != nil {
				reason = resp.Context.Reason
			}
			if tt.code != "" && reason["code"] != tt.code {
				t.Errorf("code = %v, want %s", reason["code"], tt.code)
			}
			if resp.CouldNotEvaluate() != tt.noAnswer {
				t.Errorf("CouldNotEvaluate = %v, want %v", resp.CouldNotEvaluate(), tt.noAnswer)
			}
			rev, _ := reason["revocation"].(map[string]interface{})
			switch {
			case tt.state != "" && (rev == nil || rev["state"] != tt.state):
				t.Errorf("reason.revocation = %v, want state %s", rev, tt.state)
			case tt.mode == rpcert.RevocationOff && rev != nil:
				t.Errorf("off reports reason.revocation = %v", rev)
			}
		})
	}
}
