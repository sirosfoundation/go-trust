package lote

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	"github.com/sirosfoundation/go-trust/pkg/authzen"
	"github.com/sirosfoundation/go-trust/pkg/registry"
	"github.com/stretchr/testify/require"
)

const testStatusURI = "https://registrar.example.com/status-list.jwt"

type ctxKey struct{}

// lockProbingFetcher serves a status list token and records whether the
// registry's lock was free and the evaluation context reached it.
type lockProbingFetcher struct {
	reg      *Registry
	token    []byte
	lockFree bool
	ctxSeen  bool
	// whileUnlocked runs under the write lock during the fetch, as a
	// refresh landing mid-evaluation would.
	whileUnlocked func(*Registry)
}

func (f *lockProbingFetcher) FetchStatusList(ctx context.Context, _ string) ([]byte, error) {
	if f.reg.mu.TryLock() {
		f.lockFree = true
		if f.whileUnlocked != nil {
			f.whileUnlocked(f.reg)
		}
		f.reg.mu.Unlock()
	}
	f.ctxSeen = ctx.Value(ctxKey{}) != nil
	return f.token, nil
}

func signTestJWS(t *testing.T, cert *x509.Certificate, key *ecdsa.PrivateKey, typ string, claims map[string]interface{}) string {
	t.Helper()
	hdr, err := json.Marshal(map[string]interface{}{
		"typ": typ, "alg": "ES256",
		"x5c": []string{base64.StdEncoding.EncodeToString(cert.Raw)},
	})
	require.NoError(t, err)
	pay, err := json.Marshal(claims)
	require.NoError(t, err)
	in := base64.RawURLEncoding.EncodeToString(hdr) + "." + base64.RawURLEncoding.EncodeToString(pay)
	digest := sha256.Sum256([]byte(in))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	require.NoError(t, err)
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return in + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestEvaluate_X5C_WRPRCStatusIsCheckedOutsideTheLock(t *testing.T) {
	accessCACert, accessCAKey := generateTestCA(t)
	registrarCACert, registrarCAKey := generateTestCA(t)
	leafCert, _ := mintWRPACTestLeaf(t, accessCACert, accessCAKey)

	accessLote := minimalLoTE("SE", x509Entity("https://access-ca.example.com", accessCACert))
	accessLote.ListAndSchemeInformation.LoTEType = "https://registry.example/schemes/access-ca"
	registrarLote := minimalLoTE("SE", x509Entity("https://registrar.example.com", registrarCACert))
	registrarLote.ListAndSchemeInformation.LoTEType = "https://registry.example/schemes/registrar"
	dir := t.TempDir()
	sources := []string{writeLoTE(t, dir, "access.json", accessLote), writeLoTE(t, dir, "registrar.json", registrarLote)}

	_, err := New(Config{Revocation: revocationOff, Sources: sources, WRPRCStatusUndetermined: "maybe"})
	require.ErrorContains(t, err, "wrprc_status_undetermined")

	statusList := func(status byte) []byte {
		var z bytes.Buffer
		zw := zlib.NewWriter(&z)
		_, err := zw.Write([]byte{status})
		require.NoError(t, err)
		require.NoError(t, zw.Close())
		return []byte(signTestJWS(t, registrarCACert, registrarCAKey, registry.StatusListTyp, map[string]interface{}{
			"sub": testStatusURI, "iat": time.Now().Unix(),
			"status_list": map[string]interface{}{"bits": 1, "lst": base64.RawURLEncoding.EncodeToString(z.Bytes())},
		}))
	}
	fetcher := &lockProbingFetcher{token: statusList(0)}
	reg, err := New(Config{
		Revocation:         revocationOff,
		Sources:            sources,
		WRPRCSchemeTypes:   []string{"https://registry.example/schemes/registrar"},
		WRPRCStatusFetcher: fetcher,
	})
	require.NoError(t, err)
	fetcher.reg = reg

	now := time.Now()
	wrprc := signTestJWS(t, registrarCACert, registrarCAKey, "rc-wrp+jwt", map[string]interface{}{
		"name":         "Intermediary RP",
		"sub":          "LEIXG-INTERMEDIARY",
		"entitlements": []string{"urn:example:entitlement:non-qeaa-provider"},
		"iat":          now.Add(-time.Hour).Unix(),
		"exp":          now.Add(24 * time.Hour).Unix(),
		"status":       map[string]interface{}{"status_list": map[string]interface{}{"idx": 0, "uri": testStatusURI}},
	})
	req := &authzen.EvaluationRequest{
		Subject: authzen.Subject{Type: "key", ID: "https://rp.example.com"},
		Resource: authzen.Resource{
			Type: "x5c", ID: "https://rp.example.com",
			Key: []interface{}{
				base64.StdEncoding.EncodeToString(leafCert.Raw),
				base64.StdEncoding.EncodeToString(accessCACert.Raw),
			},
		},
		Context: map[string]interface{}{"wrprc": wrprc},
	}
	ctx := context.WithValue(context.Background(), ctxKey{}, true)

	resp, err := reg.Evaluate(ctx, req)
	require.NoError(t, err)
	require.True(t, resp.Decision, "%v", resp.Context.Reason)
	require.True(t, fetcher.lockFree, "the status list was fetched with the registry lock held")
	require.True(t, fetcher.ctxSeen, "the evaluation context did not reach the status list fetch")

	fetcher.token = statusList(1)
	resp, err = reg.Evaluate(ctx, req)
	require.NoError(t, err)
	require.False(t, resp.Decision, "a revoked WRPRC must deny")

	// One evaluation, two enrichments: the registrar configuration changes
	// while the first is unlocked, and the second still uses the
	// evaluation's snapshot rather than the changed state.
	fetcher.token = statusList(0)
	fetcher.whileUnlocked = func(r *Registry) { r.config.WRPRCSchemeTypes = nil }
	leaf, err := x509.ParseCertificate(leafCert.Raw)
	require.NoError(t, err)
	ev := &evaluation{ctx: ctx}
	reg.mu.RLock()
	first := reg.enrich(ev, req, leaf)
	fetcher.whileUnlocked = nil
	second := reg.enrich(ev, req, leaf)
	reg.mu.RUnlock()
	require.True(t, first.Decision, "%v", first.FailureReason)
	require.True(t, second.Decision, "the second candidate mixed snapshots: %v", second.FailureReason)
}
