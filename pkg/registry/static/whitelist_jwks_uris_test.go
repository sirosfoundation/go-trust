package static

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	cryptoutil "github.com/sirosfoundation/go-cryptoutil"
	"github.com/sirosfoundation/go-cryptoutil/ed448"
	"github.com/sirosfoundation/go-trust/pkg/authzen"
	"github.com/sirosfoundation/go-trust/pkg/registry"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// signerKey is a status list signer key in its two request forms.
type signerKey struct {
	name string
	jwk  map[string]interface{}
	x5c  string // base64 DER of a self-signed certificate, or "" when none
}

func jwkOf(t *testing.T, pub crypto.PublicKey) map[string]interface{} {
	t.Helper()
	m, err := cryptoutil.PublicKeyToJWK(pub)
	require.NoError(t, err)
	out := make(map[string]interface{}, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func selfSigned(t *testing.T, pub crypto.PublicKey, priv crypto.Signer) string {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "status list signer"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	require.NoError(t, err)
	return base64.StdEncoding.EncodeToString(der)
}

// signerKeys returns one key of every algorithm a status list service signs
// with: ECDSA, Ed25519, Ed448 and ML-DSA-44/65/87.
func signerKeys(t *testing.T) []signerKey {
	t.Helper()
	ec, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	ed448Pub, _, err := ed448.GenerateKey(rand.Reader)
	require.NoError(t, err)
	ed448JWK, err := ed448Pub.JWK()
	require.NoError(t, err)

	keys := []signerKey{
		{"P-384", jwkOf(t, &ec.PublicKey), selfSigned(t, &ec.PublicKey, ec)},
		{"Ed25519", jwkOf(t, edPub), selfSigned(t, edPub, edPriv)},
		{"Ed448", ed448JWK, ""},
	}
	for _, p := range []struct {
		name   string
		params mldsa.Parameters
	}{{"ML-DSA-44", mldsa.MLDSA44()}, {"ML-DSA-65", mldsa.MLDSA65()}, {"ML-DSA-87", mldsa.MLDSA87()}} {
		k, err := mldsa.GenerateKey(p.params)
		require.NoError(t, err)
		keys = append(keys, signerKey{p.name, jwkOf(t, k.PublicKey()), selfSigned(t, k.PublicKey(), k)})
	}
	return keys
}

// statusListServer serves jwks at /.well-known/jwks.json, as a status list
// service does for all of its lists, and nothing else.
func statusListServer(t *testing.T, keys []signerKey) *httptest.Server {
	t.Helper()
	var set []interface{}
	for _, k := range keys {
		set = append(set, k.jwk)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/jwks.json" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"keys": set})
	}))
	t.Cleanup(srv.Close)
	return srv
}

func statusListSignerReq(subject, keyType string, key interface{}) *authzen.EvaluationRequest {
	return &authzen.EvaluationRequest{
		Subject:  authzen.Subject{ID: subject},
		Action:   &authzen.Action{Name: "status-list-signer"},
		Resource: authzen.Resource{Type: keyType, Key: []interface{}{key}},
	}
}

func prefixConfig(srvURL string) WhitelistConfig {
	return WhitelistConfig{
		Lists:     map[string][]string{"status-lists": {srvURL + "/lists/*"}},
		Actions:   map[string]string{"status-list-signer": "status-lists"},
		JWKSURIs:  map[string]string{srvURL + "/lists/*": srvURL + "/.well-known/jwks.json"},
		AllowHTTP: true,
	}
}

// A prefix entry with a JWKS URL binds the signer key of list URIs that are not
// written out in the whitelist (go-trust#256), for every signing algorithm.
func TestWhitelist_JWKSURIs_PrefixBindsRuntimeSubjects(t *testing.T) {
	keys := signerKeys(t)
	srv := statusListServer(t, keys)
	reg := NewWhitelistRegistry(WithWhitelistConfig(prefixConfig(srv.URL)))
	require.NoError(t, reg.Refresh(context.Background()))

	subject := srv.URL + "/lists/3f9c.17"
	for _, k := range keys {
		t.Run(k.name+"/jwk", func(t *testing.T) {
			resp, err := reg.Evaluate(context.Background(), statusListSignerReq(subject, "jwk", k.jwk))
			require.NoError(t, err)
			assert.True(t, resp.Decision, "%v", resp.Context.Reason)
		})
		if k.x5c != "" {
			t.Run(k.name+"/x5c", func(t *testing.T) {
				resp, err := reg.Evaluate(context.Background(), statusListSignerReq(subject, "x5c", k.x5c))
				require.NoError(t, err)
				assert.True(t, resp.Decision, "%v", resp.Context.Reason)
			})
		}
	}

	t.Run("other key denied", func(t *testing.T) {
		other, err := mldsa.GenerateKey(mldsa.MLDSA65())
		require.NoError(t, err)
		resp, err := reg.Evaluate(context.Background(), statusListSignerReq(subject, "jwk", jwkOf(t, other.PublicKey())))
		require.NoError(t, err)
		assert.False(t, resp.Decision)
		assert.Contains(t, resp.Context.Reason["error"], "does not match")
	})

	t.Run("subject outside the prefix denied", func(t *testing.T) {
		resp, err := reg.Evaluate(context.Background(), statusListSignerReq(srv.URL+"/other/1", "jwk", keys[0].jwk))
		require.NoError(t, err)
		assert.False(t, resp.Decision)
		assert.Contains(t, resp.Context.Reason["error"], "not in whitelist")
	})

	t.Run("prefix in another list does not bind", func(t *testing.T) {
		cfg := prefixConfig(srv.URL)
		cfg.Lists["status-lists"] = []string{srv.URL + "/lists/*"}
		cfg.Lists["others"] = []string{srv.URL + "/*"}
		cfg.Actions["issuer"] = "others"
		cfg.JWKSURIs = map[string]string{srv.URL + "/*": srv.URL + "/.well-known/jwks.json"}
		r2 := NewWhitelistRegistry(WithWhitelistConfig(cfg))
		require.NoError(t, r2.Refresh(context.Background()))
		resp, err := r2.Evaluate(context.Background(), statusListSignerReq(subject, "jwk", keys[0].jwk))
		require.NoError(t, err)
		assert.False(t, resp.Decision)
	})
}

// Without a JWKS URL a prefix entry still grants membership only: a key
// binding request is denied, as before.
func TestWhitelist_JWKSURIs_PrefixWithoutURIStillDenies(t *testing.T) {
	keys := signerKeys(t)
	srv := statusListServer(t, keys)
	cfg := prefixConfig(srv.URL)
	cfg.JWKSURIs = nil
	reg := NewWhitelistRegistry(WithWhitelistConfig(cfg))
	require.NoError(t, reg.Refresh(context.Background()))
	resp, err := reg.Evaluate(context.Background(), statusListSignerReq(srv.URL+"/lists/1", "jwk", keys[0].jwk))
	require.NoError(t, err)
	assert.False(t, resp.Decision)
	assert.Contains(t, resp.Context.Reason["error"], "no keys cached")
}

// Until the prefix entry's keys load, or when their fetch fails, the denial
// says the registry could not evaluate rather than that the key is untrusted.
func TestWhitelist_JWKSURIs_PendingIsUnavailable(t *testing.T) {
	keys := signerKeys(t)
	srv := statusListServer(t, keys)
	subject := srv.URL + "/lists/1"

	t.Run("before refresh", func(t *testing.T) {
		reg := NewWhitelistRegistry(WithWhitelistConfig(prefixConfig(srv.URL)))
		resp, err := reg.Evaluate(context.Background(), statusListSignerReq(subject, "jwk", keys[0].jwk))
		require.NoError(t, err)
		assert.False(t, resp.Decision)
		assert.Equal(t, authzen.EvaluationStatusError, resp.Context.Reason[authzen.ReasonKeyEvaluationStatus])
		assert.Contains(t, resp.Context.Reason["error"], "not been loaded")
	})

	t.Run("fetch failed", func(t *testing.T) {
		cfg := prefixConfig(srv.URL)
		cfg.JWKSURIs[srv.URL+"/lists/*"] = srv.URL + "/missing.json"
		reg := NewWhitelistRegistry(WithWhitelistConfig(cfg))
		require.Error(t, reg.Refresh(context.Background()))
		resp, err := reg.Evaluate(context.Background(), statusListSignerReq(subject, "jwk", keys[0].jwk))
		require.NoError(t, err)
		assert.False(t, resp.Decision)
		assert.Equal(t, authzen.EvaluationStatusError, resp.Context.Reason[authzen.ReasonKeyEvaluationStatus])
		assert.Contains(t, resp.Context.Reason["error"], "could not be loaded")
	})
}

// For an exact entry the JWKS URL replaces discovery, which this server
// would fail (it serves nothing under the entity's own path).
func TestWhitelist_JWKSURIs_ExactEntrySkipsDiscovery(t *testing.T) {
	keys := signerKeys(t)
	srv := statusListServer(t, keys)
	entity := srv.URL + "/lists/fixed"
	cfg := WhitelistConfig{
		Lists:     map[string][]string{"status-lists": {entity}},
		Actions:   map[string]string{"status-list-signer": "status-lists"},
		JWKSURIs:  map[string]string{entity: srv.URL + "/.well-known/jwks.json"},
		AllowHTTP: true,
	}
	reg := NewWhitelistRegistry(WithWhitelistConfig(cfg))
	require.NoError(t, reg.Refresh(context.Background()))
	resp, err := reg.Evaluate(context.Background(), statusListSignerReq(entity, "jwk", keys[0].jwk))
	require.NoError(t, err)
	assert.True(t, resp.Decision, "%v", resp.Context.Reason)
}

// The JWKS URL obeys allow_http like any other JWKS fetch.
func TestWhitelist_JWKSURIs_HTTPSRequired(t *testing.T) {
	keys := signerKeys(t)
	srv := statusListServer(t, keys)
	cfg := prefixConfig(srv.URL)
	cfg.AllowHTTP = false
	reg := NewWhitelistRegistry(WithWhitelistConfig(cfg))
	err := reg.Refresh(context.Background())
	require.Error(t, err)
	resp, err := reg.Evaluate(context.Background(), statusListSignerReq(srv.URL+"/lists/1", "jwk", keys[0].jwk))
	require.NoError(t, err)
	assert.False(t, resp.Decision)
}

// An ML-DSA chain validates on the certificate path (trust_x509_via_system_ca
// with a configured root): ML-DSA-65 root, ML-DSA-44 leaf naming the host.
// mldsaChain returns an ML-DSA-65 root (PEM), an ML-DSA-44 leaf for
// verifier.example.com issued by it (DER), and the root and leaf templates.
func mldsaChain(t *testing.T) (rootPEM []byte, leafDER []byte, rootTmpl, leafTmpl *x509.Certificate, leafKey *mldsa.PrivateKey) {
	t.Helper()
	rootKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	rootTmpl = &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "ML-DSA root"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, rootKey.PublicKey(), rootKey)
	require.NoError(t, err)
	root, err := x509.ParseCertificate(rootDER)
	require.NoError(t, err)

	leafKey, err = mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	leafTmpl = &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "verifier.example.com"},
		DNSNames:     []string{"verifier.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}
	leafDER, err = x509.CreateCertificate(rand.Reader, leafTmpl, root, leafKey.PublicKey(), rootKey)
	require.NoError(t, err)

	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER}), leafDER, rootTmpl, leafTmpl, leafKey
}

func TestWhitelist_SystemCA_MLDSAChain(t *testing.T) {
	rootPEM, leafDER, rootTmpl, leafTmpl, leafKey := mldsaChain(t)
	reg := NewWhitelistRegistry(WithWhitelistRevocation(revocationOff), WithWhitelistConfig(WhitelistConfig{
		Lists:                  map[string][]string{"verifiers": {"x509_san_dns:verifier.example.com"}},
		Actions:                map[string]string{"credential-verifier": "verifiers"},
		TrustX509ViaSystemCA:   true,
		AdditionalTrustedRoots: []string{string(rootPEM)},
	}))
	_ = reg.Refresh(context.Background())

	eval := func(subject string) *authzen.EvaluationResponse {
		resp, err := reg.Evaluate(context.Background(), &authzen.EvaluationRequest{
			Subject:  authzen.Subject{ID: subject},
			Action:   &authzen.Action{Name: "credential-verifier"},
			Resource: authzen.Resource{Type: "x5c", Key: []interface{}{base64.StdEncoding.EncodeToString(leafDER)}},
		})
		require.NoError(t, err)
		return resp
	}
	resp := eval("x509_san_dns:verifier.example.com")
	assert.True(t, resp.Decision, "%v", resp.Context.Reason)
	assert.Equal(t, "system_ca", resp.Context.Reason["trust_path"])

	// A leaf from a look-alike root (same name, other ML-DSA key) does not
	// chain to the configured root.
	otherKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	fakeDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, otherKey.PublicKey(), otherKey)
	require.NoError(t, err)
	fake, err := x509.ParseCertificate(fakeDER)
	require.NoError(t, err)
	_ = leafKey
	require.NoError(t, err)
	forgedDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, fake, leafKey.PublicKey(), otherKey)
	require.NoError(t, err)
	resp, err = reg.Evaluate(context.Background(), &authzen.EvaluationRequest{
		Subject:  authzen.Subject{ID: "x509_san_dns:verifier.example.com"},
		Action:   &authzen.Action{Name: "credential-verifier"},
		Resource: authzen.Resource{Type: "x5c", Key: []interface{}{base64.StdEncoding.EncodeToString(forgedDER)}},
	})
	require.NoError(t, err)
	assert.False(t, resp.Decision)
}

// A subject bound through jwks_uris is decided by its bound keys only: while
// they are unavailable a CA-valid certificate does not stand in for them.
func TestWhitelist_JWKSURIs_BoundSubjectSkipsSystemCA(t *testing.T) {
	rootPEM, leafDER, _, _, _ := mldsaChain(t)
	srv := statusListServer(t, nil)
	for _, entry := range []string{"x509_san_dns:verifier.example.com", "x509_san_dns:verifier*"} {
		t.Run(entry, func(t *testing.T) {
			reg := NewWhitelistRegistry(WithWhitelistConfig(WhitelistConfig{
				Lists:                  map[string][]string{"verifiers": {entry}},
				Actions:                map[string]string{"credential-verifier": "verifiers"},
				TrustX509ViaSystemCA:   true,
				AdditionalTrustedRoots: []string{string(rootPEM)},
				JWKSURIs:               map[string]string{entry: srv.URL + "/missing.json"},
				AllowHTTP:              true,
			}))
			require.Error(t, reg.Refresh(context.Background()))
			resp, err := reg.Evaluate(context.Background(), &authzen.EvaluationRequest{
				Subject:  authzen.Subject{ID: "x509_san_dns:verifier.example.com"},
				Action:   &authzen.Action{Name: "credential-verifier"},
				Resource: authzen.Resource{Type: "x5c", Key: []interface{}{base64.StdEncoding.EncodeToString(leafDER)}},
			})
			require.NoError(t, err)
			assert.False(t, resp.Decision, "%v", resp.Context.Reason)
			assert.Equal(t, authzen.EvaluationStatusError, resp.Context.Reason[authzen.ReasonKeyEvaluationStatus])
		})
	}
}

// With overlapping prefixes, a key of a loaded source is allowed, and a key
// matching none of them is could-not-evaluate while another source is down.
func TestWhitelist_JWKSURIs_OverlappingPrefixPartiallyLoaded(t *testing.T) {
	keys := signerKeys(t)
	srv := statusListServer(t, keys[:1])
	cfg := WhitelistConfig{
		Lists:   map[string][]string{"status-lists": {srv.URL + "/lists/*", srv.URL + "/lists/a/*"}},
		Actions: map[string]string{"status-list-signer": "status-lists"},
		JWKSURIs: map[string]string{
			srv.URL + "/lists/*":   srv.URL + "/.well-known/jwks.json",
			srv.URL + "/lists/a/*": srv.URL + "/missing.json",
		},
		AllowHTTP: true,
	}
	reg := NewWhitelistRegistry(WithWhitelistConfig(cfg))
	require.Error(t, reg.Refresh(context.Background()))
	subject := srv.URL + "/lists/a/1"

	resp, err := reg.Evaluate(context.Background(), statusListSignerReq(subject, "jwk", keys[0].jwk))
	require.NoError(t, err)
	assert.True(t, resp.Decision, "%v", resp.Context.Reason)

	resp, err = reg.Evaluate(context.Background(), statusListSignerReq(subject, "jwk", keys[1].jwk))
	require.NoError(t, err)
	assert.False(t, resp.Decision)
	assert.Equal(t, authzen.EvaluationStatusError, resp.Context.Reason[authzen.ReasonKeyEvaluationStatus])
}

// A prefix ending in "/" matches only below that path or host, so neither a
// sibling path nor a look-alike host is admitted, with or without keys.
func TestMatchesList_PrefixBoundaries(t *testing.T) {
	r := NewWhitelistRegistry()
	cases := []struct {
		entry, subject string
		want           bool
	}{
		{"https://lists.example.org/lists/*", "https://lists.example.org/lists/3f9c", true},
		{"https://lists.example.org/lists/*", "https://lists.example.org/lists", true},
		{"https://lists.example.org/lists/*", "https://lists.example.org/lists-evil/1", false},
		{"https://lists.example.org/*", "https://lists.example.org/lists/1", true},
		{"https://lists.example.org/*", "https://lists.example.org.attacker.test/1", false},
		{"https://lists.example.org/*", "https://lists.example.org.attacker.test", false},
		// Without a "/" before the *, the prefix is a plain string prefix.
		{"https://lists.example.org/lists*", "https://lists.example.org/lists-a/1", true},
		{"https://trusted-domain.example.com/*", "https://trusted-domain.example.com/issuer", true},
	}
	for _, c := range cases {
		assert.Equal(t, c.want, r.matchesList(c.subject, []string{c.entry}), "%s vs %s", c.entry, c.subject)
	}
}

// jwksServer serves one JWKS per path. A path in hold blocks until its
// channel is closed.
// arrived, when not nil, receives once each time a held path is requested.
func jwksServer(t *testing.T, sets map[string][]signerKey, hold map[string]chan struct{}, arrived chan struct{}) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ch, ok := hold[r.URL.Path]; ok {
			if arrived != nil {
				arrived <- struct{}{}
			}
			<-ch
		}
		keys, ok := sets[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		var set []interface{}
		for _, k := range keys {
			set = append(set, k.jwk)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"keys": set})
	}))
	t.Cleanup(srv.Close)
	return srv
}

// Changing a prefix's JWKS URL drops the old source's keys at once, and a
// fetch of the old source still in flight does not publish them afterwards.
func TestWhitelist_JWKSURIs_SourceChangeDropsOldKeys(t *testing.T) {
	keys := signerKeys(t)
	release := make(chan struct{})
	arrived := make(chan struct{}, 1)
	srv := jwksServer(t, map[string][]signerKey{"/a.json": keys[:1], "/slow.json": keys[:1]}, map[string]chan struct{}{"/slow.json": release}, arrived)
	subject := srv.URL + "/lists/1"
	withSource := func(uri string) WhitelistConfig {
		cfg := prefixConfig(srv.URL)
		cfg.JWKSURIs[srv.URL+"/lists/*"] = srv.URL + uri
		return cfg
	}

	t.Run("reconfigured", func(t *testing.T) {
		reg := NewWhitelistRegistry(WithWhitelistConfig(withSource("/a.json")))
		require.NoError(t, reg.Refresh(context.Background()))
		reg.SetConfig(withSource("/missing.json"))
		resp, err := reg.Evaluate(context.Background(), statusListSignerReq(subject, "jwk", keys[0].jwk))
		require.NoError(t, err)
		assert.False(t, resp.Decision, "old source's key still accepted")
		assert.Equal(t, authzen.EvaluationStatusError, resp.Context.Reason[authzen.ReasonKeyEvaluationStatus])
	})

	t.Run("in-flight fetch of the old source", func(t *testing.T) {
		reg := NewWhitelistRegistry(WithWhitelistConfig(withSource("/slow.json")))
		done := make(chan struct{})
		go func() {
			_ = reg.Refresh(context.Background())
			close(done)
		}()
		<-arrived // the fetch of the old source has reached the server
		reg.SetConfig(withSource("/missing.json"))
		close(release)
		<-done
		resp, err := reg.Evaluate(context.Background(), statusListSignerReq(subject, "jwk", keys[0].jwk))
		require.NoError(t, err)
		assert.False(t, resp.Decision, "superseded fetch published its keys")
	})
}

// Keys of a prefix source are not found by an exact lookup of a subject
// written like the prefix, so they stay scoped to their own list.
func TestWhitelist_JWKSURIs_LiteralStarSubjectStaysScoped(t *testing.T) {
	keys := signerKeys(t)
	srv := jwksServer(t, map[string][]signerKey{"/a.json": keys[:1], "/b.json": keys[1:2]}, nil, nil)
	cfg := WhitelistConfig{
		Lists: map[string][]string{
			"status-lists": {srv.URL + "/lists/*"},
			"issuers":      {srv.URL + "/lists/a/*"},
		},
		Actions: map[string]string{"status-list-signer": "status-lists", "issuer": "issuers"},
		JWKSURIs: map[string]string{
			srv.URL + "/lists/*":   srv.URL + "/a.json",
			srv.URL + "/lists/a/*": srv.URL + "/b.json",
		},
		AllowHTTP: true,
	}
	reg := NewWhitelistRegistry(WithWhitelistConfig(cfg))
	require.NoError(t, reg.Refresh(context.Background()))
	resp, err := reg.Evaluate(context.Background(), statusListSignerReq(srv.URL+"/lists/a/*", "jwk", keys[1].jwk))
	require.NoError(t, err)
	assert.False(t, resp.Decision, "issuer-list key accepted for status-list-signer")
}

// An exact entry's own JWKS URL decides it: while that source is down, a
// covering prefix's key is not accepted in its place.
func TestWhitelist_JWKSURIs_ExactBindingAuthoritative(t *testing.T) {
	keys := signerKeys(t)
	srv := jwksServer(t, map[string][]signerKey{"/prefix.json": keys[:1]}, nil, nil)
	fixed := srv.URL + "/lists/fixed"
	cfg := prefixConfig(srv.URL)
	cfg.Lists["status-lists"] = append(cfg.Lists["status-lists"], fixed)
	cfg.JWKSURIs = map[string]string{
		srv.URL + "/lists/*": srv.URL + "/prefix.json",
		fixed:                srv.URL + "/missing.json",
	}
	reg := NewWhitelistRegistry(WithWhitelistConfig(cfg))
	require.Error(t, reg.Refresh(context.Background()))
	resp, err := reg.Evaluate(context.Background(), statusListSignerReq(fixed, "jwk", keys[0].jwk))
	require.NoError(t, err)
	assert.False(t, resp.Decision, "prefix key stood in for the exact binding")
	assert.Equal(t, authzen.EvaluationStatusError, resp.Context.Reason[authzen.ReasonKeyEvaluationStatus])
}

// A jwks_uris mapping for an entry that no list names has no effect, so it
// cannot switch off the certificate fallback for a subject a prefix admits.
func TestWhitelist_JWKSURIs_UnlistedMappingIgnored(t *testing.T) {
	rootPEM, leafDER, _, _, _ := mldsaChain(t)
	reg := NewWhitelistRegistry(WithWhitelistRevocation(revocationOff), WithWhitelistConfig(WhitelistConfig{
		Lists:                  map[string][]string{"verifiers": {"x509_san_dns:verifier*"}},
		Actions:                map[string]string{"credential-verifier": "verifiers"},
		TrustX509ViaSystemCA:   true,
		AdditionalTrustedRoots: []string{string(rootPEM)},
		JWKSURIs:               map[string]string{"x509_san_dns:verifier.example.com": "https://keys.example.org/jwks.json"},
	}))
	_ = reg.Refresh(context.Background())
	resp, err := reg.Evaluate(context.Background(), &authzen.EvaluationRequest{
		Subject:  authzen.Subject{ID: "x509_san_dns:verifier.example.com"},
		Action:   &authzen.Action{Name: "credential-verifier"},
		Resource: authzen.Resource{Type: "x5c", Key: []interface{}{base64.StdEncoding.EncodeToString(leafDER)}},
	})
	require.NoError(t, err)
	assert.True(t, resp.Decision, "%v", resp.Context.Reason)
}

// RegistryManager rewrites "x509_san_dns:host" to "https://host" before the
// registry sees it. An exact binding written in the client_id form is still
// found, so a CA-valid certificate does not bypass it.
func TestWhitelist_JWKSURIs_BindingFoundAfterManagerRewrite(t *testing.T) {
	rootPEM, leafDER, _, _, _ := mldsaChain(t)
	srv := statusListServer(t, nil)
	reg := NewWhitelistRegistry(WithWhitelistConfig(WhitelistConfig{
		Lists:                  map[string][]string{"verifiers": {"x509_san_dns:verifier.example.com", "*"}},
		Actions:                map[string]string{"credential-verifier": "verifiers"},
		TrustX509ViaSystemCA:   true,
		AdditionalTrustedRoots: []string{string(rootPEM)},
		JWKSURIs:               map[string]string{"x509_san_dns:verifier.example.com": srv.URL + "/missing.json"},
		AllowHTTP:              true,
	}))
	require.Error(t, reg.Refresh(context.Background()))
	req := &authzen.EvaluationRequest{
		Subject:  authzen.Subject{ID: registry.NormalizeSubjectID("x509_san_dns:verifier.example.com")},
		Action:   &authzen.Action{Name: "credential-verifier"},
		Resource: authzen.Resource{Type: "x5c", Key: []interface{}{base64.StdEncoding.EncodeToString(leafDER)}},
	}
	registry.StashOriginalSubjectID(req, "x509_san_dns:verifier.example.com")
	resp, err := reg.Evaluate(context.Background(), req)
	require.NoError(t, err)
	assert.False(t, resp.Decision, "certificate bypassed the binding")
	assert.Equal(t, authzen.EvaluationStatusError, resp.Context.Reason[authzen.ReasonKeyEvaluationStatus])
}

// A source switched A -> B -> A while a fetch of B is in flight: B's keys
// are not published under A.
func TestWhitelist_JWKSURIs_RollbackDuringFetch(t *testing.T) {
	keys := signerKeys(t)
	release := make(chan struct{})
	arrived := make(chan struct{}, 1)
	srv := jwksServer(t, map[string][]signerKey{"/a.json": keys[:1], "/b.json": keys[1:2]},
		map[string]chan struct{}{"/b.json": release}, arrived)
	withSource := func(uri string) WhitelistConfig {
		cfg := prefixConfig(srv.URL)
		cfg.JWKSURIs[srv.URL+"/lists/*"] = srv.URL + uri
		return cfg
	}
	reg := NewWhitelistRegistry(WithWhitelistConfig(withSource("/b.json")))
	done := make(chan struct{})
	go func() {
		_ = reg.Refresh(context.Background())
		close(done)
	}()
	<-arrived // the fetch of B has reached the server
	reg.SetConfig(withSource("/a.json"))
	reg.SetConfig(withSource("/b.json"))
	reg.SetConfig(withSource("/a.json"))
	close(release)
	<-done
	resp, err := reg.Evaluate(context.Background(), statusListSignerReq(srv.URL+"/lists/1", "jwk", keys[1].jwk))
	require.NoError(t, err)
	assert.False(t, resp.Decision, "B's key published after the rollback to A")
}

// A jwks_uris configuration error leaves the entry bound and makes it
// could-not-evaluate with the error, whatever the map order: two spellings
// of one entry with different URLs, or a URL that is not http(s).
func TestWhitelist_JWKSURIs_ConfigErrorsFailClosed(t *testing.T) {
	keys := signerKeys(t)
	srv := jwksServer(t, map[string][]signerKey{"/a.json": keys[:1], "/b.json": keys[1:2]}, nil, nil)
	cases := map[string]map[string]string{
		"conflicting spellings": {
			srv.URL + "/lists/fixed":  srv.URL + "/a.json",
			srv.URL + "/lists/fixed/": srv.URL + "/b.json",
		},
		"not http(s)": {srv.URL + "/lists/fixed": "ftp://keys.example.org/jwks.json"},
	}
	for name, uris := range cases {
		t.Run(name, func(t *testing.T) {
			for range 20 { // map order varies between runs
				reg := NewWhitelistRegistry(WithWhitelistConfig(WhitelistConfig{
					Lists:     map[string][]string{"status-lists": {srv.URL + "/lists/fixed"}},
					Actions:   map[string]string{"status-list-signer": "status-lists"},
					JWKSURIs:  uris,
					AllowHTTP: true,
				}))
				require.Error(t, reg.Refresh(context.Background()))
				for _, k := range keys[:2] {
					resp, err := reg.Evaluate(context.Background(), statusListSignerReq(srv.URL+"/lists/fixed", "jwk", k.jwk))
					require.NoError(t, err)
					require.False(t, resp.Decision, "%s accepted", k.name)
					require.Equal(t, authzen.EvaluationStatusError, resp.Context.Reason[authzen.ReasonKeyEvaluationStatus])
					require.Contains(t, resp.Context.Reason["error"], "jwks_uris")
				}
			}
		})
	}
}

// Removing an invalid binding clears its recorded error: the subject is then
// judged as an unbound entry again, a settled denial.
func TestWhitelist_JWKSURIs_RemovingInvalidBindingClearsError(t *testing.T) {
	keys := signerKeys(t)
	cfg := WhitelistConfig{
		Lists:    map[string][]string{"issuers": {"did:example:issuer"}},
		Actions:  map[string]string{"issuer": "issuers"},
		JWKSURIs: map[string]string{"did:example:issuer": "ftp://keys.example.org/jwks.json"},
	}
	reg := NewWhitelistRegistry(WithWhitelistConfig(cfg))
	require.Error(t, reg.Refresh(context.Background()))
	req := &authzen.EvaluationRequest{
		Subject:  authzen.Subject{ID: "did:example:issuer"},
		Action:   &authzen.Action{Name: "issuer"},
		Resource: authzen.Resource{Type: "jwk", Key: []interface{}{keys[0].jwk}},
	}
	resp, err := reg.Evaluate(context.Background(), req)
	require.NoError(t, err)
	require.Equal(t, authzen.EvaluationStatusError, resp.Context.Reason[authzen.ReasonKeyEvaluationStatus])

	cfg.JWKSURIs = nil
	reg.SetConfig(cfg)
	resp, err = reg.Evaluate(context.Background(), req)
	require.NoError(t, err)
	assert.False(t, resp.Decision)
	assert.Nil(t, resp.Context.Reason[authzen.ReasonKeyEvaluationStatus], "%v", resp.Context.Reason)
}

// A refresh target taken before a configuration change is not fetched once
// the change removed it: the removed exact entry's keys (found by discovery)
// do not stand in for the prefix binding that still admits the subject.
func TestWhitelist_JWKSURIs_QueuedTargetRevalidated(t *testing.T) {
	keys := signerKeys(t)
	srv := jwksServer(t, map[string][]signerKey{
		"/prefix.json":                       keys[:1],
		"/fixed.json":                        keys[1:2],
		"/lists/fixed/.well-known/jwks.json": keys[1:2],
	}, nil, nil)
	fixed := srv.URL + "/lists/fixed"
	config := func(withFixed bool) WhitelistConfig {
		cfg := prefixConfig(srv.URL)
		cfg.JWKSURIs[srv.URL+"/lists/*"] = srv.URL + "/prefix.json"
		if withFixed {
			cfg.Lists["status-lists"] = append(cfg.Lists["status-lists"], fixed)
			cfg.JWKSURIs[fixed] = srv.URL + "/fixed.json"
		}
		return cfg
	}
	reg := NewWhitelistRegistry(WithWhitelistConfig(config(true)))
	require.NoError(t, reg.Refresh(context.Background()))

	// A refresh snapshotted the exact entry as a target, then the exact
	// entry and its binding were removed before the target was fetched.
	stale := map[string]string{entryKey(fixed): fixed}
	reg.SetConfig(config(false))
	require.NoError(t, reg.Refresh(context.Background()))
	reg.refreshEntities(context.Background(), stale, false)

	resp, err := reg.Evaluate(context.Background(), statusListSignerReq(fixed, "jwk", keys[1].jwk))
	require.NoError(t, err)
	assert.False(t, resp.Decision, "removed exact entry's key accepted")
	resp, err = reg.Evaluate(context.Background(), statusListSignerReq(fixed, "jwk", keys[0].jwk))
	require.NoError(t, err)
	assert.True(t, resp.Decision, "%v", resp.Context.Reason)
}

// Removing an exact entry that found its keys by discovery drops them at
// once: the subject, still admitted by a bound prefix, is judged by the
// prefix's keys only.
func TestWhitelist_JWKSURIs_RemovedDiscoveryEntryForgotten(t *testing.T) {
	keys := signerKeys(t)
	srv := jwksServer(t, map[string][]signerKey{
		"/prefix.json":                       keys[:1],
		"/lists/fixed/.well-known/jwks.json": keys[1:2],
	}, nil, nil)
	fixed := srv.URL + "/lists/fixed"
	config := func(withFixed bool) WhitelistConfig {
		cfg := prefixConfig(srv.URL)
		cfg.JWKSURIs[srv.URL+"/lists/*"] = srv.URL + "/prefix.json"
		if withFixed {
			cfg.Lists["status-lists"] = append(cfg.Lists["status-lists"], fixed)
		}
		return cfg
	}
	reg := NewWhitelistRegistry(WithWhitelistConfig(config(true)))
	require.NoError(t, reg.Refresh(context.Background()))
	resp, err := reg.Evaluate(context.Background(), statusListSignerReq(fixed, "jwk", keys[1].jwk))
	require.NoError(t, err)
	require.True(t, resp.Decision, "discovered key not loaded: %v", resp.Context.Reason)

	reg.SetConfig(config(false)) // no refresh after this
	resp, err = reg.Evaluate(context.Background(), statusListSignerReq(fixed, "jwk", keys[1].jwk))
	require.NoError(t, err)
	assert.False(t, resp.Decision, "removed entry's discovered key still accepted")
	resp, err = reg.Evaluate(context.Background(), statusListSignerReq(fixed, "jwk", keys[0].jwk))
	require.NoError(t, err)
	assert.True(t, resp.Decision, "%v", resp.Context.Reason)
}

// An exact entry removed while its first discovery fetch is in flight is not
// published when the fetch completes.
func TestWhitelist_JWKSURIs_EntryRemovedDuringFirstFetch(t *testing.T) {
	keys := signerKeys(t)
	release := make(chan struct{})
	arrived := make(chan struct{}, 1)
	held := "/lists/fixed/.well-known/jwks.json"
	srv := jwksServer(t, map[string][]signerKey{"/prefix.json": keys[:1], held: keys[1:2]},
		map[string]chan struct{}{held: release}, arrived)
	fixed := srv.URL + "/lists/fixed"
	config := func(withFixed bool) WhitelistConfig {
		cfg := prefixConfig(srv.URL)
		cfg.JWKSURIs[srv.URL+"/lists/*"] = srv.URL + "/prefix.json"
		if withFixed {
			cfg.Lists["status-lists"] = append(cfg.Lists["status-lists"], fixed)
		}
		return cfg
	}
	reg := NewWhitelistRegistry(WithWhitelistConfig(config(true)))
	done := make(chan struct{})
	go func() {
		_ = reg.Refresh(context.Background())
		close(done)
	}()
	<-arrived // the first discovery fetch for the exact entry is in flight
	reg.SetConfig(config(false))
	close(release)
	<-done
	resp, err := reg.Evaluate(context.Background(), statusListSignerReq(fixed, "jwk", keys[1].jwk))
	require.NoError(t, err)
	assert.False(t, resp.Decision, "removed entry's key published")
	resp, err = reg.Evaluate(context.Background(), statusListSignerReq(fixed, "jwk", keys[0].jwk))
	require.NoError(t, err)
	assert.True(t, resp.Decision, "%v", resp.Context.Reason)
}
