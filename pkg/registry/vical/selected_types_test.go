package vical

import (
	"context"
	"testing"
	"time"

	"github.com/sirosfoundation/go-trust/pkg/authzen"
	"github.com/sirosfoundation/go-trust/pkg/registry"
)

// When the request's credential types chose a typed policy, VICAL holds the
// matched entry to them as it does to an explicit doc_type (#310 review): a
// CA listed only for mDL is not accepted for a PID request that named its
// doctype in credential_types alone.
func TestEvaluate_SelectedCredentialTypesRestrictDocType(t *testing.T) {
	vicalRoot, vicalRootKey := generateCA(t, "Test VICAL Root")
	signerCert, signerKey := generateLeaf(t, vicalRoot, vicalRootKey, "Test VICAL Signer", 2)
	issuerCA, issuerCAKey := generateCA(t, "Test IACA")
	issuerLeaf, _ := generateLeaf(t, issuerCA, issuerCAKey, "Test DS", 3)
	body := buildSignedVical(t, &VICAL{
		Version:       "1.0",
		VicalProvider: "test-provider",
		Date:          time.Now().UTC().Format(time.RFC3339),
		CertificateInfos: []CertificateInfo{
			{Certificate: issuerCA.Raw, SerialNumber: issuerCA.SerialNumber, SKI: issuerCA.SubjectKeyId, DocType: []string{"org.iso.18013.5.1.mDL"}},
		},
	}, signerCert, signerKey)
	mock := newMockVicalServer(t, body)
	defer mock.Close()
	reg, err := New(&Config{
		Revocation:              revocationOff,
		VicalProviderURL:        mock.URL(),
		VicalRootCertificatePEM: certPEM(vicalRoot),
		AllowHTTP:               true,
		AllowPrivateIPs:         true,
	})
	if err != nil {
		t.Fatal(err)
	}
	decide := func(ctx map[string]interface{}) bool {
		t.Helper()
		resp, err := reg.Evaluate(context.Background(), &authzen.EvaluationRequest{
			Resource: authzen.Resource{Type: "x5c", Key: []interface{}{certBase64(issuerLeaf), certBase64(issuerCA)}},
			Context:  ctx,
		})
		if err != nil {
			t.Fatal(err)
		}
		return resp.Decision
	}
	sel := registry.SelectedCredentialTypesContextKey

	if decide(map[string]interface{}{sel: []string{"eu.europa.ec.eudi.pid.1", "urn:eudi:pid:1"}}) {
		t.Error("an mDL-only entry was accepted for the PID types that chose the policy")
	}
	if !decide(map[string]interface{}{sel: []string{"urn:other", "org.iso.18013.5.1.mDL"}}) {
		t.Error("an entry listed for one of the selecting types was denied")
	}
	if !decide(map[string]interface{}{"doc_type": "org.iso.18013.5.1.mDL", sel: []string{"eu.europa.ec.eudi.pid.1"}}) {
		t.Error("an explicit doc_type no longer decides")
	}
	if !decide(nil) {
		t.Error("without doc_type or selecting types the check is skipped, as before")
	}
}
