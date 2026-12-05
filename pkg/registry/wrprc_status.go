package registry

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/sirosfoundation/go-trust/pkg/registry/rpcert"
	"golang.org/x/sync/singleflight"
)

// StatusListTyp is the media type of an IETF Token Status List token in JWT
// form (draft-ietf-oauth-status-list, "statuslist+jwt").
const StatusListTyp = "statuslist+jwt"

const (
	// maxStatusListTokenBytes bounds a fetched status list token.
	maxStatusListTokenBytes = 4 << 20
	// maxStatusListBytes bounds the decompressed status list: a small
	// compressed lst must not inflate into an unbounded allocation.
	maxStatusListBytes = 16 << 20
	// defaultStatusListCacheTTL applies when a token carries no ttl claim.
	defaultStatusListCacheTTL = 5 * time.Minute
	// maxStatusListCacheTTL caps a token's ttl: a stale list is how a
	// revoked certificate keeps being accepted.
	maxStatusListCacheTTL = time.Hour
	// maxStatusListCacheEntries bounds the fetcher's cache.
	maxStatusListCacheEntries = 1024
)

// Token Status List status values (draft-ietf-oauth-status-list, "Status
// Types"). Other values are application-specific or reserved, and this
// verifier does not interpret them.
const (
	statusValid     = 0x00
	statusInvalid   = 0x01
	statusSuspended = 0x02
)

// StatusListFetcher returns the status list token published at uri, as
// fetched. The caller verifies it: a fetcher does not decide trust.
type StatusListFetcher interface {
	FetchStatusList(ctx context.Context, uri string) ([]byte, error)
}

// HTTPStatusListFetcher fetches status list tokens over HTTPS through the
// SSRF-safe client and caches them for the token's ttl (5 minutes when it
// carries none, never more than an hour, never past its exp). The cache
// holds the token bytes only: every use is verified again, against the
// trust anchors current at that moment.
type HTTPStatusListFetcher struct {
	client HTTPClientInterface
	now    func() time.Time

	mu    sync.Mutex
	cache map[string]cachedStatusList
	// inflight coalesces concurrent misses for one URI into one fetch, so a
	// slow response carrying an older list cannot overwrite a newer one
	// another evaluation cached meanwhile.
	inflight singleflight.Group
}

type cachedStatusList struct {
	token   []byte
	expires time.Time
}

// NewHTTPStatusListFetcher returns a fetcher whose requests time out after
// timeout (30 seconds when zero).
func NewHTTPStatusListFetcher(timeout time.Duration) *HTTPStatusListFetcher {
	return &HTTPStatusListFetcher{
		client: NewSafeHTTPClient(SafeClientConfig{Timeout: timeout}),
		now:    time.Now,
		cache:  make(map[string]cachedStatusList),
	}
}

// FetchStatusList implements StatusListFetcher.
func (f *HTTPStatusListFetcher) FetchStatusList(ctx context.Context, uri string) ([]byte, error) {
	now := f.now()
	f.mu.Lock()
	if c, ok := f.cache[uri]; ok && now.Before(c.expires) {
		f.mu.Unlock()
		return c.token, nil
	}
	f.mu.Unlock()

	// The shared fetch is not cancelled with any one caller (the client's
	// timeout bounds it); each caller stops waiting when its own ctx ends.
	ch := f.inflight.DoChan(uri, func() (interface{}, error) {
		return f.fetch(context.WithoutCancel(ctx), uri)
	})
	select {
	case res := <-ch:
		if res.Err != nil {
			return nil, res.Err
		}
		return res.Val.([]byte), nil
	case <-ctx.Done():
		return nil, fmt.Errorf("status list: fetching %s: %w", uri, ctx.Err())
	}
}

// fetch performs one GET of the status list token and caches it.
func (f *HTTPStatusListFetcher) fetch(ctx context.Context, uri string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, uri, nil)
	if err != nil {
		return nil, fmt.Errorf("status list: %w", err)
	}
	req.Header.Set("Accept", "application/"+StatusListTyp)
	resp, err := f.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("status list: fetching %s: %w", uri, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status list: %s answered %d", uri, resp.StatusCode)
	}
	token, err := io.ReadAll(io.LimitReader(resp.Body, maxStatusListTokenBytes+1))
	if err != nil {
		return nil, fmt.Errorf("status list: reading %s: %w", uri, err)
	}
	if len(token) > maxStatusListTokenBytes {
		return nil, fmt.Errorf("status list: %s exceeds %d bytes", uri, maxStatusListTokenBytes)
	}
	token = bytes.TrimSpace(token)

	now := f.now()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.cache) >= maxStatusListCacheEntries {
		for k, c := range f.cache {
			if !now.Before(c.expires) {
				delete(f.cache, k)
			}
		}
		if len(f.cache) >= maxStatusListCacheEntries {
			f.cache = make(map[string]cachedStatusList)
		}
	}
	f.cache[uri] = cachedStatusList{token: token, expires: statusListCacheExpiry(token, now)}
	return token, nil
}

// statusListCacheExpiry reads the (unverified) ttl and exp of a token for
// caching only. A token that cannot be read is cached for the default TTL:
// it is verified, and refused, on every use anyway.
func statusListCacheExpiry(token []byte, now time.Time) time.Time {
	ttl := defaultStatusListCacheTTL
	var claims struct {
		Exp *float64 `json:"exp"`
		TTL *float64 `json:"ttl"`
	}
	parts := strings.Split(string(token), ".")
	if len(parts) != 3 {
		return now.Add(ttl)
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || json.Unmarshal(raw, &claims) != nil {
		return now.Add(ttl)
	}
	// ttl is a positive number of seconds, possibly fractional; clamp it
	// before converting so a huge value cannot overflow the Duration.
	if claims.TTL != nil && *claims.TTL > 0 {
		ttl = maxStatusListCacheTTL
		if *claims.TTL < maxStatusListCacheTTL.Seconds() {
			ttl = time.Duration(*claims.TTL * float64(time.Second))
		}
	}
	if ttl > maxStatusListCacheTTL {
		ttl = maxStatusListCacheTTL
	}
	expires := now.Add(ttl)
	if claims.Exp != nil {
		if e := numericDate(*claims.Exp); e.Before(expires) {
			expires = e
		}
	}
	return expires
}

// parseNumericDate parses a supplied JWT NumericDate claim; null or a
// non-number is refused.
func parseNumericDate(name string, raw json.RawMessage) (time.Time, error) {
	var v *float64
	if err := json.Unmarshal(raw, &v); err != nil || v == nil {
		return time.Time{}, fmt.Errorf("status list: %s must be a NumericDate, got %s", name, raw)
	}
	return numericDate(*v), nil
}

// numericDate converts a JWT NumericDate (seconds since the epoch, possibly
// fractional) to a time.
func numericDate(v float64) time.Time {
	sec := math.Floor(v)
	return time.Unix(int64(sec), int64((v-sec)*float64(time.Second)))
}

// statusListChecker resolves a Token Status List entry against a fetched and
// verified status list token. The token must be signed by a certificate that
// anchors in roots — the same registrar anchors the WRPRC itself anchors in —
// and its sub must be the URI the WRPRC references.
type statusListChecker struct {
	roots   *x509.CertPool
	fetcher StatusListFetcher
	now     func() time.Time
}

var _ rpcert.StatusListChecker = (*statusListChecker)(nil)

// CheckStatus implements rpcert.StatusListChecker: VALID is good, INVALID
// and SUSPENDED are revoked, and everything else — a failed fetch or
// verification, or a value this verifier does not interpret — is
// undetermined, with the cause.
func (c *statusListChecker) CheckStatus(ctx context.Context, ref rpcert.StatusReference) (rpcert.RevocationState, error) {
	value, err := c.statusValue(ctx, ref)
	if err != nil {
		return rpcert.RevocationUndetermined, err
	}
	switch value {
	case statusValid:
		return rpcert.RevocationGood, nil
	case statusInvalid, statusSuspended:
		return rpcert.RevocationRevoked, nil
	}
	return rpcert.RevocationUndetermined, fmt.Errorf("status list: status value 0x%02x is not one this verifier interprets", value)
}

// statusValue fetches, verifies and reads the status of ref.
func (c *statusListChecker) statusValue(ctx context.Context, ref rpcert.StatusReference) (int, error) {
	if c.fetcher == nil {
		return 0, errors.New("status list: no status list fetcher is configured")
	}
	token, err := c.fetcher.FetchStatusList(ctx, ref.URI)
	if err != nil {
		return 0, err
	}
	now := time.Now()
	if c.now != nil {
		now = c.now()
	}
	bits, list, err := verifyStatusListToken(token, c.roots, ref.URI, now)
	if err != nil {
		return 0, err
	}
	return statusAt(list, bits, ref.Index)
}

// verifyStatusListToken verifies a status list token and returns its bit
// width and decompressed list: the typ, the x5c chain against roots, the
// signature under the anchored leaf's key, sub against the referenced URI,
// and exp against now.
func verifyStatusListToken(token []byte, roots *x509.CertPool, uri string, now time.Time) (int, []byte, error) {
	if roots == nil {
		return 0, nil, errors.New("status list: no trust anchors to verify the status list against")
	}
	parts := strings.Split(strings.TrimSpace(string(token)), ".")
	if len(parts) != 3 {
		return 0, nil, fmt.Errorf("status list: expected a compact JWS with 3 parts, got %d", len(parts))
	}
	headerRaw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return 0, nil, fmt.Errorf("status list: decoding JWS header: %w", err)
	}
	var header struct {
		Typ  string   `json:"typ"`
		Alg  string   `json:"alg"`
		X5C  []string `json:"x5c"`
		Crit []string `json:"crit"`
	}
	if err := json.Unmarshal(headerRaw, &header); err != nil {
		return 0, nil, fmt.Errorf("status list: parsing JWS header: %w", err)
	}
	if len(header.Crit) > 0 {
		return 0, nil, fmt.Errorf("status list: the JWS declares critical header parameters %v this verifier does not implement", header.Crit)
	}
	if header.Typ != StatusListTyp {
		return 0, nil, fmt.Errorf("status list: unexpected JWS typ %q, want %q", header.Typ, StatusListTyp)
	}
	leaf, intermediates, err := ParseJWSX5CChain(header.X5C)
	if err != nil {
		return 0, nil, fmt.Errorf("status list: %w", err)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		return 0, nil, fmt.Errorf("status list: signer chain does not anchor: %w", err)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return 0, nil, fmt.Errorf("status list: decoding JWS signature: %w", err)
	}
	if err := VerifyJWSSignature(header.Alg, leaf.PublicKey, []byte(parts[0]+"."+parts[1]), sig); err != nil {
		return 0, nil, fmt.Errorf("status list: JWS signature: %w", err)
	}

	payloadRaw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return 0, nil, fmt.Errorf("status list: decoding JWS payload: %w", err)
	}
	var payload struct {
		Sub        string          `json:"sub"`
		Exp        json.RawMessage `json:"exp"`
		Nbf        json.RawMessage `json:"nbf"`
		StatusList struct {
			Bits int    `json:"bits"`
			Lst  string `json:"lst"`
		} `json:"status_list"`
	}
	if err := json.Unmarshal(payloadRaw, &payload); err != nil {
		return 0, nil, fmt.Errorf("status list: parsing JWS payload: %w", err)
	}
	// The token must be the list the WRPRC references, not some other list
	// signed by the same registrar.
	if payload.Sub != uri {
		return 0, nil, fmt.Errorf("status list: sub %q is not the referenced URI %q", payload.Sub, uri)
	}
	// Every supplied exp is checked, zero and negative included: they are
	// in the past, not absent.
	if len(payload.Exp) > 0 {
		exp, err := parseNumericDate("exp", payload.Exp)
		if err != nil {
			return 0, nil, err
		}
		if !now.Before(exp) {
			return 0, nil, fmt.Errorf("status list: expired (exp %s)", exp.UTC().Format(time.RFC3339))
		}
	}
	// A list is not used before its nbf (RFC 7519 section 4.1.5).
	if len(payload.Nbf) > 0 {
		nbf, err := parseNumericDate("nbf", payload.Nbf)
		if err != nil {
			return 0, nil, err
		}
		if now.Before(nbf) {
			return 0, nil, fmt.Errorf("status list: not yet valid (nbf %s)", nbf.UTC().Format(time.RFC3339))
		}
	}
	switch payload.StatusList.Bits {
	case 1, 2, 4, 8:
	default:
		return 0, nil, fmt.Errorf("status list: bits must be 1, 2, 4 or 8, got %d", payload.StatusList.Bits)
	}
	list, err := decodeStatusList(payload.StatusList.Lst)
	if err != nil {
		return 0, nil, err
	}
	return payload.StatusList.Bits, list, nil
}

// decodeStatusList decodes lst: base64url without padding, over a ZLIB
// stream, bounded by maxStatusListBytes.
func decodeStatusList(lst string) ([]byte, error) {
	compressed, err := base64.RawURLEncoding.DecodeString(lst)
	if err != nil {
		return nil, fmt.Errorf("status list: decoding lst: %w", err)
	}
	zr, err := zlib.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return nil, fmt.Errorf("status list: lst is not a zlib stream: %w", err)
	}
	defer func() { _ = zr.Close() }()
	list, err := io.ReadAll(io.LimitReader(zr, maxStatusListBytes+1))
	if err != nil {
		return nil, fmt.Errorf("status list: decompressing lst: %w", err)
	}
	if len(list) > maxStatusListBytes {
		return nil, fmt.Errorf("status list: lst decompresses beyond %d bytes", maxStatusListBytes)
	}
	return list, nil
}

// statusAt reads the status at index from a list of bits-wide entries,
// least significant bits first within each byte.
func statusAt(list []byte, bits, index int) (int, error) {
	if index < 0 {
		return 0, fmt.Errorf("status list: negative index %d", index)
	}
	perByte := 8 / bits
	pos := index / perByte
	if pos >= len(list) {
		return 0, fmt.Errorf("status list: index %d is beyond the list (%d entries)", index, len(list)*perByte)
	}
	shift := uint((index % perByte) * bits)
	return int(list[pos]>>shift) & (1<<uint(bits) - 1), nil
}
