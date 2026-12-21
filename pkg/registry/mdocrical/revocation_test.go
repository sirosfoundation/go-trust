package mdocrical

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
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

// evaluateWithRevocation evaluates leaf, issued by the test CA listed in
// the RICAL as a trust anchor.
func evaluateWithRevocation(t *testing.T, p *revocationtest.PKI, s registry.RevocationSettings, leaf *x509.Certificate) *authzen.EvaluationResponse {
	t.Helper()
	root, rootKey := generateCA(t, "Test RICAL Root")
	signer, signerKey := generateLeaf(t, root, rootKey, "Test RICAL Signer", 2)
	body := buildSignedRical(t, &RICAL{
		Version:          "1.0",
		Provider:         "test-provider",
		Date:             time.Now().UTC().Format(time.RFC3339),
		Type:             "org.iso.18013.5.1.reader_authentication",
		CertificateInfos: []RICALCertificateInfo{{Certificate: p.CA.Raw, SerialNumber: p.CA.SerialNumber, SKI: p.CA.SubjectKeyId, IsTrustAnchor: true}},
	}, signer, signerKey)
	mock := newMockRicalServer(t, body)
	t.Cleanup(mock.Close)
	reg, err := New(&Config{Revocation: s, RicalProviderURL: mock.URL(), RicalRootCertificatePEM: certPEM(root), AllowHTTP: true, AllowPrivateIPs: true})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := reg.Evaluate(context.Background(), &authzen.EvaluationRequest{
		Resource: authzen.Resource{Type: "x5c", Key: []interface{}{certBase64(leaf), certBase64(p.CA)}},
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

// With a cross-signed intermediate the chain verifies along two paths;
// revocation is checked only on the path whose entry governs the trust
// constraints.
func TestResolveCertificateInfo_OnePathForRevocation(t *testing.T) {
	p := revocationtest.New(t)
	other := revocationtest.New(t)
	interKey := revocationtest.Key(t)
	interTmpl := func() *x509.Certificate {
		return &x509.Certificate{
			Subject:               pkix.Name{CommonName: "Reader Intermediate"},
			IsCA:                  true,
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageCertSign,
		}
	}
	viaP := p.Issue(interTmpl(), interKey, p.CA, p.CAKey)
	viaOther := p.Issue(interTmpl(), interKey, other.CA, other.CAKey)
	leaf := p.Issue(&x509.Certificate{Subject: pkix.Name{CommonName: "Reader"}, KeyUsage: x509.KeyUsageDigitalSignature}, revocationtest.Key(t), viaP, interKey)

	infos := []RICALCertificateInfo{
		{Certificate: p.CA.Raw, IsTrustAnchor: true},
		{Certificate: other.CA.Raw, IsTrustAnchor: true},
	}
	_, _, _, paths, err := resolveCertificateInfo([]*x509.Certificate{leaf, viaP, viaOther}, infos, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) != 1 {
		t.Fatalf("got %d paths, want the governing one", len(paths))
	}
}
