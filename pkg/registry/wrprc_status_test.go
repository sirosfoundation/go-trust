package registry

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sirosfoundation/go-trust/pkg/authzen"
	"github.com/sirosfoundation/go-trust/pkg/registry/rpcert"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testStatusURI = "https://registrar.example.org/status-list.jwt"

// testRegistrar is a self-signed registrar CA that signs both WRPRCs and
// status list tokens, as siros-wrpac-tool does.
type testRegistrar struct {
	key  *ecdsa.PrivateKey
	cert *x509.Certificate
	pool *x509.CertPool
}

func newTestRegistrar(t *testing.T) *testRegistrar {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(7),
		Subject:               pkix.Name{CommonName: "registrar.example"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &testRegistrar{key: key, cert: cert, pool: pool}
}

func (r *testRegistrar) sign(t *testing.T, typ string, claims map[string]interface{}) string {
	t.Helper()
	hdr, err := json.Marshal(map[string]interface{}{
		"typ": typ, "alg": "ES256",
		"x5c": []string{base64.StdEncoding.EncodeToString(r.cert.Raw)},
	})
	require.NoError(t, err)
	pay, err := json.Marshal(claims)
	require.NoError(t, err)
	in := base64.RawURLEncoding.EncodeToString(hdr) + "." + base64.RawURLEncoding.EncodeToString(pay)
	sig, err := mintWRPRCSignature(r.key, "ES256", []byte(in))
	require.NoError(t, err)
	return in + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// statusList returns a status list token over list (bits-wide entries).
func (r *testRegistrar) statusList(t *testing.T, bits int, list []byte, extra map[string]interface{}) []byte {
	t.Helper()
	var z bytes.Buffer
	zw := zlib.NewWriter(&z)
	_, err := zw.Write(list)
	require.NoError(t, err)
	require.NoError(t, zw.Close())
	claims := map[string]interface{}{
		"sub": testStatusURI,
		"iat": time.Now().Unix(),
		"exp": time.Now().Add(time.Hour).Unix(),
		"status_list": map[string]interface{}{
			"bits": bits,
			"lst":  base64.RawURLEncoding.EncodeToString(z.Bytes()),
		},
	}
	for k, v := range extra {
		claims[k] = v
	}
	return []byte(r.sign(t, StatusListTyp, claims))
}

// wrprc returns a WRPRC referencing index idx of testStatusURI; idx < 0
// leaves out the status claim.
func (r *testRegistrar) wrprc(t *testing.T, idx int) []byte {
	t.Helper()
	now := time.Now()
	claims := map[string]interface{}{
		"name":         "Corner Shop",
		"sub":          "LEISE-CORNER",
		"entitlements": []string{"https://uri.etsi.org/19475/Entitlement/Service_Provider"},
		"iat":          now.Add(-time.Hour).Unix(),
		"exp":          now.Add(24 * time.Hour).Unix(),
	}
	if idx >= 0 {
		claims["status"] = map[string]interface{}{
			"status_list": map[string]interface{}{"idx": idx, "uri": testStatusURI},
		}
	}
	return []byte(r.sign(t, "rc-wrp+jwt", claims))
}

type fakeStatusFetcher struct {
	token []byte
	err   error
	calls int
}

func (f *fakeStatusFetcher) FetchStatusList(_ context.Context, _ string) ([]byte, error) {
	f.calls++
	return f.token, f.err
}

// The worked examples of draft-ietf-oauth-status-list section 4.1: the lst
// values, their decompressed bytes, and the statuses they encode.
func TestStatusList_SpecExamples(t *testing.T) {
	cases := []struct {
		lst, hex string
		bits     int
		want     []int
	}{
		{"eNrbuRgAAhcBXQ", "b9a3", 1, []int{1, 0, 0, 1, 1, 1, 0, 1, 1, 1, 0, 0, 0, 1, 0, 1}},
		{"eNo76fITAAPfAgc", "c944f9", 2, []int{1, 2, 0, 3, 0, 1, 0, 1, 1, 2, 3, 3}},
	}
	for _, c := range cases {
		list, err := decodeStatusList(c.lst)
		require.NoError(t, err)
		require.Equal(t, c.hex, hex.EncodeToString(list))
		for i, want := range c.want {
			got, err := statusAt(list, c.bits, i)
			require.NoError(t, err)
			require.Equalf(t, want, got, "%s index %d", c.lst, i)
		}
		_, err = statusAt(list, c.bits, len(c.want))
		require.Error(t, err, "an index past the list must not read as VALID")
	}
	_, err := statusAt([]byte{0}, 1, -1)
	require.Error(t, err)
}

func TestStatusList_DecodeRefusesBadInput(t *testing.T) {
	_, err := decodeStatusList("not base64!")
	require.Error(t, err)
	_, err = decodeStatusList(base64.RawURLEncoding.EncodeToString([]byte("not zlib")))
	require.Error(t, err)

	var z bytes.Buffer
	zw := zlib.NewWriter(&z)
	_, err = zw.Write(make([]byte, maxStatusListBytes+1))
	require.NoError(t, err)
	require.NoError(t, zw.Close())
	_, err = decodeStatusList(base64.RawURLEncoding.EncodeToString(z.Bytes()))
	require.ErrorContains(t, err, "decompresses beyond")
}

func TestVerifyStatusListToken(t *testing.T) {
	reg := newTestRegistrar(t)
	now := time.Now()

	bits, list, err := verifyStatusListToken(reg.statusList(t, 1, []byte{0x02}, nil), reg.pool, testStatusURI, now)
	require.NoError(t, err)
	require.Equal(t, 1, bits)
	require.Equal(t, []byte{0x02}, list)

	_, _, err = verifyStatusListToken(reg.statusList(t, 1, []byte{0}, map[string]interface{}{"nbf": now.Add(-time.Minute).Unix()}), reg.pool, testStatusURI, now)
	require.NoError(t, err, "a past nbf is accepted")

	// A fractional NumericDate in the future is accepted.
	_, _, err = verifyStatusListToken(reg.statusList(t, 1, []byte{0}, map[string]interface{}{"exp": float64(now.Unix()) + 60.5}), reg.pool, testStatusURI, now)
	require.NoError(t, err)

	other := newTestRegistrar(t)
	good := string(reg.statusList(t, 1, []byte{0}, nil))
	parts := strings.Split(good, ".")
	cases := map[string]struct {
		token []byte
		roots *x509.CertPool
		want  string
	}{
		"no roots":        {[]byte(good), nil, "no trust anchors"},
		"not a JWS":       {[]byte("a.b"), reg.pool, "3 parts"},
		"wrong typ":       {[]byte(reg.sign(t, "JWT", map[string]interface{}{"sub": testStatusURI})), reg.pool, "unexpected JWS typ"},
		"unanchored":      {other.statusList(t, 1, []byte{0}, nil), reg.pool, "does not anchor"},
		"bad signature":   {[]byte(parts[0] + "." + parts[1] + "." + base64.RawURLEncoding.EncodeToString(make([]byte, 64))), reg.pool, "signature"},
		"other list":      {reg.statusList(t, 1, []byte{0}, map[string]interface{}{"sub": "https://registrar.example.org/other.jwt"}), reg.pool, "is not the referenced URI"},
		"expired":         {reg.statusList(t, 1, []byte{0}, map[string]interface{}{"exp": now.Add(-time.Minute).Unix()}), reg.pool, "expired"},
		"exp zero":        {reg.statusList(t, 1, []byte{0}, map[string]interface{}{"exp": 0}), reg.pool, "expired"},
		"exp negative":    {reg.statusList(t, 1, []byte{0}, map[string]interface{}{"exp": -5}), reg.pool, "expired"},
		"exp null":        {reg.statusList(t, 1, []byte{0}, map[string]interface{}{"exp": nil}), reg.pool, "NumericDate"},
		"exp a string":    {reg.statusList(t, 1, []byte{0}, map[string]interface{}{"exp": "tomorrow"}), reg.pool, "NumericDate"},
		"nbf in future":   {reg.statusList(t, 1, []byte{0}, map[string]interface{}{"nbf": now.Add(time.Minute).Unix()}), reg.pool, "not yet valid"},
		"nbf null":        {reg.statusList(t, 1, []byte{0}, map[string]interface{}{"nbf": nil}), reg.pool, "NumericDate"},
		"bad bits":        {reg.statusList(t, 3, []byte{0}, nil), reg.pool, "bits must be"},
		"critical header": {[]byte(signWithHeader(t, reg, map[string]interface{}{"crit": []string{"x"}})), reg.pool, "critical"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, _, err := verifyStatusListToken(c.token, c.roots, testStatusURI, now)
			require.ErrorContains(t, err, c.want)
		})
	}
}

func signWithHeader(t *testing.T, reg *testRegistrar, extra map[string]interface{}) string {
	t.Helper()
	h := map[string]interface{}{
		"typ": StatusListTyp, "alg": "ES256",
		"x5c": []string{base64.StdEncoding.EncodeToString(reg.cert.Raw)},
	}
	for k, v := range extra {
		h[k] = v
	}
	hdr, err := json.Marshal(h)
	require.NoError(t, err)
	pay, err := json.Marshal(map[string]interface{}{"sub": testStatusURI, "status_list": map[string]interface{}{"bits": 1, "lst": "eNrbuRgAAhcBXQ"}})
	require.NoError(t, err)
	in := base64.RawURLEncoding.EncodeToString(hdr) + "." + base64.RawURLEncoding.EncodeToString(pay)
	sig, err := mintWRPRCSignature(reg.key, "ES256", []byte(in))
	require.NoError(t, err)
	return in + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestStatusListChecker_CheckStatus(t *testing.T) {
	reg := newTestRegistrar(t)
	// 2-bit entries: index 0 VALID, 1 INVALID, 2 SUSPENDED, 3 application-specific.
	f := &fakeStatusFetcher{token: reg.statusList(t, 2, []byte{0b11_10_01_00}, nil)}
	c := &statusListChecker{roots: reg.pool, fetcher: f}
	for idx, want := range []rpcert.RevocationState{
		rpcert.RevocationGood, rpcert.RevocationRevoked, rpcert.RevocationRevoked, rpcert.RevocationUndetermined,
	} {
		got, _ := c.CheckStatus(context.Background(), rpcert.StatusReference{URI: testStatusURI, Index: idx})
		require.Equalf(t, want, got, "index %d", idx)
	}
	f.err = errors.New("unreachable")
	got, err := c.CheckStatus(context.Background(), rpcert.StatusReference{URI: testStatusURI})
	require.Equal(t, rpcert.RevocationUndetermined, got)
	require.Error(t, err)

	got, err = (&statusListChecker{roots: reg.pool}).CheckStatus(context.Background(), rpcert.StatusReference{URI: testStatusURI})
	require.Equal(t, rpcert.RevocationUndetermined, got)
	require.ErrorContains(t, err, "no status list fetcher")
}

func TestVerifyWRPRC_StatusList(t *testing.T) {
	reg := newTestRegistrar(t)
	// 2-bit entries: index 0 VALID, 1 INVALID, 2 SUSPENDED, 3 application-specific.
	list := reg.statusList(t, 2, []byte{0b11_10_01_00}, nil)

	verify := func(cfg WRPRCStatusConfig, idx int) (*rpcert.RPEntitlements, error) {
		return NewAnchoredWRPRCVerifierWithStatus(reg.pool, cfg).VerifyWRPRC(context.Background(), reg.wrprc(t, idx))
	}

	t.Run("valid entry marks the registration registered", func(t *testing.T) {
		ent, err := verify(WRPRCStatusConfig{Fetcher: &fakeStatusFetcher{token: list}}, 0)
		require.NoError(t, err)
		require.Equal(t, rpcert.StatusRegistered, ent.RegistrationStatus)
	})
	for _, warn := range []bool{false, true} {
		cfg := WRPRCStatusConfig{Fetcher: &fakeStatusFetcher{token: list}, UndeterminedWarn: warn}
		_, err := verify(cfg, 1)
		require.ErrorContainsf(t, err, "revoked", "warn=%v", warn)
		_, err = verify(cfg, 2)
		require.ErrorContainsf(t, err, "suspended", "warn=%v", warn)
	}
	t.Run("undetermined denies by default", func(t *testing.T) {
		_, err := verify(WRPRCStatusConfig{Fetcher: &fakeStatusFetcher{err: errors.New("unreachable")}}, 0)
		require.ErrorContains(t, err, "unreachable")
		_, err = verify(WRPRCStatusConfig{Fetcher: &fakeStatusFetcher{token: list}}, 3)
		require.ErrorContains(t, err, "not one this verifier interprets")
	})
	t.Run("undetermined in warn mode is accepted as unknown", func(t *testing.T) {
		ent, err := verify(WRPRCStatusConfig{Fetcher: &fakeStatusFetcher{err: errors.New("unreachable")}, UndeterminedWarn: true}, 0)
		require.NoError(t, err)
		require.Equal(t, rpcert.StatusUnknown, ent.RegistrationStatus)
	})
	t.Run("a status claim without a fetcher fails closed", func(t *testing.T) {
		_, err := NewAnchoredWRPRCVerifier(reg.pool).VerifyWRPRC(context.Background(), reg.wrprc(t, 0))
		require.ErrorContains(t, err, "no status list fetcher")
	})
	t.Run("a WRPRC without a status claim is unchanged", func(t *testing.T) {
		f := &fakeStatusFetcher{err: errors.New("must not be called")}
		ent, err := verify(WRPRCStatusConfig{Fetcher: f}, -1)
		require.NoError(t, err)
		require.Equal(t, 0, f.calls)
		require.Equal(t, rpcert.StatusUnknown, ent.RegistrationStatus)
	})
}

func TestParseWRPRCStatusUndetermined(t *testing.T) {
	for v, want := range map[string]bool{"": false, "deny": false, "warn": true} {
		got, err := ParseWRPRCStatusUndetermined(v)
		require.NoError(t, err)
		require.Equal(t, want, got, v)
	}
	_, err := ParseWRPRCStatusUndetermined("allow")
	require.Error(t, err)
}

type countingClient struct {
	body   []byte
	status int
	calls  int
}

func (c *countingClient) Do(req *http.Request) (*http.Response, error) {
	c.calls++
	return &http.Response{StatusCode: c.status, Body: io.NopCloser(bytes.NewReader(c.body)), Request: req}, nil
}

func TestHTTPStatusListFetcher_CachesForTheTokenTTL(t *testing.T) {
	reg := newTestRegistrar(t)
	now := time.Now()
	token := reg.statusList(t, 1, []byte{0}, map[string]interface{}{"ttl": 60, "exp": now.Add(time.Hour).Unix()})
	client := &countingClient{body: append(append([]byte{}, token...), '\n'), status: http.StatusOK}
	f := &HTTPStatusListFetcher{client: client, now: func() time.Time { return now }, cache: map[string]cachedStatusList{}}

	got, err := f.FetchStatusList(context.Background(), testStatusURI)
	require.NoError(t, err)
	require.Equal(t, token, got, "surrounding whitespace is trimmed")
	_, err = f.FetchStatusList(context.Background(), testStatusURI)
	require.NoError(t, err)
	require.Equal(t, 1, client.calls, "served from the cache within ttl")

	now = now.Add(61 * time.Second)
	_, err = f.FetchStatusList(context.Background(), testStatusURI)
	require.NoError(t, err)
	require.Equal(t, 2, client.calls, "refetched after ttl")

	client.status = http.StatusNotFound
	_, err = f.FetchStatusList(context.Background(), "https://registrar.example.org/missing.jwt")
	require.ErrorContains(t, err, "404")
}

func TestStatusListCacheExpiry(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	tok := func(claims map[string]interface{}) []byte {
		b, _ := json.Marshal(claims)
		return []byte("e30." + base64.RawURLEncoding.EncodeToString(b) + ".sig")
	}
	require.Equal(t, now.Add(defaultStatusListCacheTTL), statusListCacheExpiry([]byte("garbage"), now))
	require.Equal(t, now.Add(2*time.Minute), statusListCacheExpiry(tok(map[string]interface{}{"ttl": 120}), now))
	require.Equal(t, now.Add(maxStatusListCacheTTL), statusListCacheExpiry(tok(map[string]interface{}{"ttl": 86400}), now))
	require.Equal(t, now.Add(30*time.Second), statusListCacheExpiry(tok(map[string]interface{}{"ttl": 120, "exp": now.Add(30 * time.Second).Unix()}), now))
	// ttl may be fractional, and a huge one is clamped before conversion.
	require.Equal(t, now.Add(500*time.Millisecond), statusListCacheExpiry(tok(map[string]interface{}{"ttl": 0.5}), now))
	require.Equal(t, now.Add(maxStatusListCacheTTL), statusListCacheExpiry(tok(map[string]interface{}{"ttl": 1e300}), now))
	require.Equal(t, now.Add(defaultStatusListCacheTTL), statusListCacheExpiry(tok(map[string]interface{}{"ttl": -3}), now))
}

// In warn mode an undetermined status is accepted and reported; a VALID one
// is reported as registered with no warning.
func TestEnrichX5CResponse_WRPRCStatusWarning(t *testing.T) {
	reg := newTestRegistrar(t)
	claims := wrprcClaims("")
	claims["status"] = map[string]interface{}{"status_list": map[string]interface{}{"idx": 0, "uri": testStatusURI}}
	token := reg.sign(t, rpcert.WRPRCTyp, claims)
	req := &authzen.EvaluationRequest{Context: map[string]interface{}{"wrprc": token}}
	leaf := wrpacLeaf(t, "LEIXG-FRONTED")

	enrich := func(cfg WRPRCStatusConfig) (*X5CEnrichmentResult, *authzen.EvaluationResponse) {
		result := EnrichX5CResponseWithProfiles(req, leaf, rpcert.DefaultProfileRegistry(), NewAnchoredWRPRCVerifierWithStatus(reg.pool, cfg))
		resp := &authzen.EvaluationResponse{Decision: result.Decision}
		ApplyEnrichmentToResponse(resp, result)
		return result, resp
	}

	result, resp := enrich(WRPRCStatusConfig{Fetcher: &fakeStatusFetcher{err: errors.New("unreachable")}})
	require.False(t, result.Decision, "undetermined denies by default")

	result, resp = enrich(WRPRCStatusConfig{Fetcher: &fakeStatusFetcher{err: errors.New("unreachable")}, UndeterminedWarn: true})
	require.True(t, result.Decision)
	require.Contains(t, resp.Context.Reason["wrprc_status_warning"], "could not be determined")
	md := resp.Context.TrustMetadata.(map[string]interface{})["wrprc"].(map[string]interface{})
	require.Equal(t, string(rpcert.StatusUnknown), md["registration_status"])

	result, resp = enrich(WRPRCStatusConfig{Fetcher: &fakeStatusFetcher{token: reg.statusList(t, 1, []byte{0}, nil)}})
	require.True(t, result.Decision)
	require.NotContains(t, resp.Context.Reason, "wrprc_status_warning")
	md = resp.Context.TrustMetadata.(map[string]interface{})["wrprc"].(map[string]interface{})
	require.Equal(t, string(rpcert.StatusRegistered), md["registration_status"])

	result, _ = enrich(WRPRCStatusConfig{Fetcher: &fakeStatusFetcher{token: reg.statusList(t, 1, []byte{1}, nil)}, UndeterminedWarn: true})
	require.False(t, result.Decision, "a revoked WRPRC denies even in warn mode")
}

// gatedClient blocks every request until released or until a second request
// arrives, and counts requests.
type gatedClient struct {
	mu    sync.Mutex
	calls int
	body  []byte
	gate  chan struct{}
}

func (c *gatedClient) Do(req *http.Request) (*http.Response, error) {
	c.mu.Lock()
	c.calls++
	c.mu.Unlock()
	select {
	case <-c.gate:
	case <-time.After(300 * time.Millisecond):
	}
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(c.body)), Request: req}, nil
}

func TestHTTPStatusListFetcher_CoalescesConcurrentMisses(t *testing.T) {
	reg := newTestRegistrar(t)
	client := &gatedClient{body: reg.statusList(t, 1, []byte{0}, nil), gate: make(chan struct{})}
	f := &HTTPStatusListFetcher{client: client, now: time.Now, cache: map[string]cachedStatusList{}}

	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := f.FetchStatusList(context.Background(), testStatusURI)
			assert.NoError(t, err)
		}()
	}
	wg.Wait()
	require.Equal(t, 1, client.calls, "concurrent misses for one URI must share one fetch")

	// A caller whose context ends stops waiting, with its context's error.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := f.FetchStatusList(ctx, "https://registrar.example.org/other.jwt")
	require.ErrorIs(t, err, context.Canceled)
}

// A WRPRC that expires while its status is being looked up is refused.
func TestVerifyWRPRC_ExpiresDuringTheStatusCheck(t *testing.T) {
	reg := newTestRegistrar(t)
	exp := time.Now().Add(time.Second).Truncate(time.Second).Add(time.Second)
	token := reg.sign(t, "rc-wrp+jwt", map[string]interface{}{
		"name": "Corner Shop", "sub": "LEISE-CORNER",
		"entitlements": []string{"https://uri.etsi.org/19475/Entitlement/Service_Provider"},
		"iat":          time.Now().Add(-time.Hour).Unix(),
		"exp":          exp.Unix(),
		"status":       map[string]interface{}{"status_list": map[string]interface{}{"idx": 0, "uri": testStatusURI}},
	})
	list := reg.statusList(t, 1, []byte{0}, nil)
	f := &sleepingFetcher{until: exp.Add(50 * time.Millisecond), token: list}
	_, err := NewAnchoredWRPRCVerifierWithStatus(reg.pool, WRPRCStatusConfig{Fetcher: f}).VerifyWRPRC(context.Background(), []byte(token))
	require.ErrorContains(t, err, "expired during the status check")
}

type sleepingFetcher struct {
	until time.Time
	token []byte
}

func (f *sleepingFetcher) FetchStatusList(context.Context, string) ([]byte, error) {
	time.Sleep(time.Until(f.until))
	return f.token, nil
}
