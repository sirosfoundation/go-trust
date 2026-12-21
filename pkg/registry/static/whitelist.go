// Package static provides simple static trust registries.
package static

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fsnotify/fsnotify"
	"gopkg.in/yaml.v3"

	"github.com/sirosfoundation/g119612/pkg/utils/x509util"
	gocryptoutil "github.com/sirosfoundation/go-cryptoutil"
	"github.com/sirosfoundation/go-trust/pkg/authzen"
	"github.com/sirosfoundation/go-trust/pkg/registry"
	"github.com/sirosfoundation/go-trust/pkg/resilience"
)

// DefaultRefreshInterval is the default JWKS refresh interval when none is configured.
// This ensures keys are always periodically refreshed for security.
const DefaultRefreshInterval = 5 * time.Minute

const (
	// refreshConcurrency bounds how many entities a refresh fetches at once.
	refreshConcurrency = 8

	// defaultEntityTimeout caps the time spent on one entity in a refresh, so a
	// dead host occupies one fetch slot for a bounded time.
	defaultEntityTimeout = 45 * time.Second
)

// defaultRetryBackoff spaces the retries of entities whose fetch failed
// transiently, before the normal refresh interval takes over.
var defaultRetryBackoff = []time.Duration{5 * time.Second, 15 * time.Second, 45 * time.Second}

// fetchFailure records why an entity's last JWKS fetch failed.
type fetchFailure struct {
	msg       string
	retryable bool
}

// WhitelistRegistry is a TrustRegistry that maintains a whitelist of trusted subjects
// and validates name-to-key bindings by fetching and caching entity JWKS.
//
// Unlike simple URL-based whitelisting, this registry:
// 1. Resolves each whitelisted entity's JWKS endpoint
// 2. Extracts and normalizes public keys
// 3. Computes SHA-256 fingerprints for each key
// 4. Validates that incoming request keys match a whitelisted entity's keys
type WhitelistRegistry struct {
	name        string
	description string
	revocation  registry.RevocationSettings

	mu     sync.RWMutex
	config WhitelistConfig

	// resolvedLists is the merged view of Lists + legacy Issuers/Verifiers/TrustedSubjects.
	// Key is list name, value is list of entity IDs/patterns.
	resolvedLists map[string][]string

	// resolvedActions maps action name -> list name.
	resolvedActions map[string]string

	// jwksURIs maps the cache key (entryKey) of a listed entry to its
	// configured JWKS URL (WhitelistConfig.JWKSURIs).
	jwksURIs map[string]string

	// sourceGen counts, per entryKey, the changes of the entry's JWKS URL, so
	// a fetch that started before a change (even one later undone) is not
	// published.
	sourceGen map[string]uint64

	// jwksURIErrs holds, per entryKey, a jwks_uris configuration error
	// (conflicting or non-http(s) URLs). Such an entry stays bound, and its
	// refresh fails with the error, so it is could-not-evaluate.
	jwksURIErrs map[string]string

	// keyHashes maps entity ID to a set of allowed key fingerprints.
	// Each entity can have multiple keys (key rotation, different purposes).
	keyHashes map[string]map[string]bool

	// fetchErrs holds the entities (normalized ids) whose most recent JWKS fetch
	// failed. An entity listed here has no verdict yet: a denial for lack of its
	// keys means "could not evaluate", not "not trusted".
	fetchErrs map[string]fetchFailure

	// fetched holds the entities (normalized ids) whose JWKS fetch has completed
	// successfully at least once, so an entity with no keys is either pending
	// (not in fetched, or in fetchErrs) or settled (fetched without usable keys).
	fetched map[string]bool

	// refreshMu serializes refreshes (periodic tick and startup retry).
	refreshMu sync.Mutex

	// entityTimeout bounds the fetch of one entity; retryBackoff spaces the
	// retries of transient failures; retrying guards a single retry sequence.
	entityTimeout time.Duration
	retryBackoff  []time.Duration
	retrying      atomic.Bool

	// HTTP client for fetching JWKS
	httpClient *http.Client

	// File watching
	configPath string
	watcher    *fsnotify.Watcher
	stopCh     chan struct{}
	stopOnce   sync.Once // guards Close of stopCh
	logger     *slog.Logger

	// Track refresh state for health reporting.
	// keysLoaded is true only when the most recent refresh loaded keys
	// for ALL configured entities without errors.
	keysLoaded  bool
	lastRefresh time.Time

	// Background refresh
	refreshInterval time.Duration
	refreshStopCh   chan struct{}
	refreshOnce     sync.Once // guards Close of refreshStopCh

	// jwksFetcher handles JWKS fetches with retry and stale-cache fallback.
	jwksFetcher *resilience.Fetcher[[]crypto.PublicKey]

	// systemCertPool backs the TrustX509ViaSystemCA fallback path. Lazily
	// loaded once (loading the OS root pool is a real, non-trivial syscall
	// on some platforms) and reused for the registry's lifetime.
	systemCertPoolOnce sync.Once
	systemCertPool     *x509.CertPool
	systemCertPoolErr  error

	// cryptoExt provides curve support beyond Go's stdlib crypto/x509 (e.g.
	// brainpool, used by several real-world ISO 18013-5 reader-CA roots) for
	// parsing AdditionalTrustedRoots. Nil falls back to stdlib parsing only,
	// same as every other registry's use of this type (see
	// pkg/registry/cryptoext.go's ParseCertificatesPEM).
	cryptoExt *gocryptoutil.Extensions

	// additionalTrustedRootCerts mirrors AdditionalTrustedRoots as already-
	// parsed certificates (populated alongside systemCertPool in
	// loadSystemCertPool), used by evaluateViaSystemCA's cryptoExt fallback
	// chain walk. Go's stdlib x509.Certificate.Verify() cannot build a chain
	// through a root using a curve it doesn't natively support (confirmed
	// live: brainpoolP256r1, a real ISO 18013-5/eIDAS reader-CA curve) even
	// when the root parses fine via cryptoExt and the signature is
	// genuinely valid per cryptoExt.CheckSignature - Verify()'s internal
	// signature check is stdlib-only and has no extension point. This slice
	// lets the fallback walk reuse the exact same trusted-root set without
	// needing to enumerate x509.CertPool (which doesn't expose its members).
	additionalTrustedRootCerts []*x509.Certificate
}

// WhitelistConfig holds the whitelist configuration.
type WhitelistConfig struct {
	// Lists is a map of named entity lists. Each key is a list name and the
	// value is a slice of entity URLs/identifiers (supports wildcards).
	// Use together with Actions to map action names to lists.
	Lists map[string][]string `json:"lists,omitempty" yaml:"lists,omitempty"`

	// Actions maps action names (from request action.name) to list names.
	// For example: {"pid-provider": "pid-issuers", "verifier": "verifiers"}
	Actions map[string]string `json:"actions,omitempty" yaml:"actions,omitempty"`

	// --- Legacy fields (backward compatible) ---
	// When Lists/Actions are not set, these are used to build implicit lists.
	// Legacy "issuers" maps to actions: issuer, credential-issuer, pid-provider.
	// Legacy "verifiers" maps to actions: verifier, credential-verifier.

	// Issuers is a list of trusted credential issuer URLs/identifiers.
	Issuers []string `json:"issuers,omitempty" yaml:"issuers,omitempty"`

	// Verifiers is a list of trusted verifier URLs/identifiers.
	Verifiers []string `json:"verifiers,omitempty" yaml:"verifiers,omitempty"`

	// TrustedSubjects is a catch-all for subjects that should be trusted
	// regardless of role. This is checked if no action-specific list matches.
	TrustedSubjects []string `json:"trusted_subjects,omitempty" yaml:"trusted_subjects,omitempty"`

	// JWKSEndpointPattern specifies an explicit URL pattern for fetching JWKS.
	// When set, metadata discovery is skipped and this pattern is used directly.
	// Use {entity} as placeholder for the entity URL.
	//
	// When empty (default), the registry tries standard metadata discovery first:
	//   1. {entity}/.well-known/jwt-vc-issuer              (SD-JWT VC §5.3, RFC 8615)
	//   2. {entity}/.well-known/oauth-authorization-server  (RFC 8414)
	//   3. {entity}/.well-known/openid-configuration        (OIDC Discovery)
	//   4. {entity}/.well-known/openid-credential-issuer    (OpenID4VCI)
	// and falls back to {entity}/.well-known/jwks.json if no jwks_uri is found.
	JWKSEndpointPattern string `json:"jwks_endpoint_pattern,omitempty" yaml:"jwks_endpoint_pattern,omitempty"`

	// JWKSURIs maps a list entry, written as it appears in a list, to the URL
	// of the JWKS that holds its keys. Discovery and JWKSEndpointPattern are
	// skipped for that entry. For a prefix entry (ending in *) the keys are
	// fetched at refresh like any other entity's and bind every subject under
	// the prefix that has no keys of its own. This is how a service whose
	// subjects are created at runtime, such as a status list service's list
	// URIs, is whitelisted with its signing key:
	//
	//	lists:
	//	  status-list-signers: ["https://lists.example.org/lists/*"]
	//	jwks_uris:
	//	  "https://lists.example.org/lists/*": "https://lists.example.org/.well-known/jwks.json"
	JWKSURIs map[string]string `json:"jwks_uris,omitempty" yaml:"jwks_uris,omitempty"`

	// FetchTimeout is the timeout for fetching JWKS (default: 30s).
	FetchTimeout string `json:"fetch_timeout,omitempty" yaml:"fetch_timeout,omitempty"`

	// AllowHTTP allows fetching JWKS over HTTP (default: false, requires HTTPS).
	AllowHTTP bool `json:"allow_http,omitempty" yaml:"allow_http,omitempty"`

	// RefreshInterval specifies how often to refresh JWKS keys.
	// Default: 5m (5 minutes). Set to "0" to disable background refresh.
	// Example: "5m", "1h", "30s"
	RefreshInterval string `json:"refresh_interval,omitempty" yaml:"refresh_interval,omitempty"`

	// TrustX509ViaSystemCA enables a fallback trust path for whitelisted
	// entities identified by a non-HTTP(S) scheme (e.g. OpenID4VP's
	// "x509_san_dns:example.com" or "x509_hash:<leaf-cert-der-hash>"
	// client_id_schemes) that therefore have no JWKS endpoint to fetch keys
	// from at all. When true, if an entity in
	// this state is a member of the matched action's list (still gated by
	// the same whitelist membership check every other entry goes through -
	// this is NOT a blanket "trust any certificate" fallback), its presented
	// x5c certificate must be bound to the claimed identity per the
	// client_id_scheme's own semantics - a DNS/URI SAN match for
	// x509_san_dns/x509_san_uri, or a cert-hash match for x509_hash, see
	// registry.VerifyLeafBinding - instead of being denied outright for
	// having no cached JWKS keys.
	//
	// For x509_san_dns/x509_san_uri, that binding check alone isn't enough:
	// a SAN claim is forgeable by any self-signed certificate, so the chain
	// must ALSO verify against the operating system's root CA pool to
	// establish the claimed DNS name/URI is genuine.
	//
	// For x509_hash, the binding check IS the whole trust decision: it pins
	// the exact leaf certificate's bytes, so which CA (if any) issued it
	// adds no further information once the hash matches - chain validation
	// is skipped unconditionally for this scheme. This is what makes
	// x509_hash usable for whitelisting a self-signed or otherwise
	// non-publicly-CA-chained certificate (e.g. a conformance/demo test
	// site) - confirmed a real, common case live against
	// digital-credentials.dev and verifier.multipaz.org, both of which
	// present certificates that don't chain to any public root CA.
	//
	// Only entities using one of these three recognized schemes are
	// eligible; any other non-fetchable scheme (e.g. "did:...") is denied
	// outright since there is no defined way to bind it to an x5c chain.
	// This only applies to entities that were never JWKS-fetchable in the
	// first place; a real https:// entity whose JWKS fetch failed (network
	// error, misconfiguration) is still denied, not silently downgraded to
	// cert-pool trust.
	TrustX509ViaSystemCA bool `json:"trust_x509_via_system_ca,omitempty" yaml:"trust_x509_via_system_ca,omitempty"`

	// AdditionalTrustedRoots is a list of PEM-encoded CA certificates merged
	// into the OS root pool used by TrustX509ViaSystemCA's chain-validation
	// step (x509_san_dns/x509_san_uri only - x509_hash skips chain
	// validation entirely, see allowViaPinnedHash, so this has no effect on
	// that scheme).
	//
	// This exists for verifiers whose request-signing certificate is issued
	// by a long-lived, self-signed "reader CA" root that is meant to be
	// trusted out-of-band per ISO 18013-5 convention, rather than chaining
	// to a public root - confirmed live: verifier.multipaz.org's
	// request-signing leaf is issued by exactly such a root (published at
	// https://verifier.multipaz.org/verifier/readerRootCert), distinct from
	// its ordinary publicly-CA-issued HTTPS/TLS certificate. Trusting the
	// root here is preferable to x509_hash-pinning the leaf: the root is
	// long-lived and covers future leaf rotations, whereas a pinned leaf
	// hash breaks the moment the verifier rotates its signing certificate.
	//
	// Mirrors the same "trust a specific root for a specific purpose"
	// pattern this package's sibling mdociaca registry already uses for
	// credential issuers (IACA cert validation) - this is the equivalent
	// for verifiers.
	//
	// Gotcha confirmed live against verifier.multipaz.org's actual root:
	// Go's x509 parser rejects certificates with a negative serial number
	// by default (since Go 1.23; RFC 5280 recommends non-negative but
	// doesn't forbid it, and real-world CA tooling still produces them -
	// openssl and every other major TLS stack accept such certs without
	// complaint). If a root supplied here has one, AppendCertsFromPEM
	// silently fails to add it and this field becomes a no-op for that
	// root. The binary this package ships (see this repo's Dockerfile)
	// sets GODEBUG=x509negativeserial=1 to accommodate this; anything
	// embedding this package directly must set the same.
	AdditionalTrustedRoots []string `json:"additional_trusted_roots,omitempty" yaml:"additional_trusted_roots,omitempty"`
}

// WhitelistOption is a functional option for configuring WhitelistRegistry.
type WhitelistOption func(*WhitelistRegistry)

// WithWhitelistName sets the registry name.
func WithWhitelistName(name string) WhitelistOption {
	return func(r *WhitelistRegistry) {
		r.name = name
	}
}

// WithWhitelistDescription sets the registry description.
func WithWhitelistDescription(desc string) WhitelistOption {
	return func(r *WhitelistRegistry) {
		r.description = desc
	}
}

// WithWhitelistConfig sets the initial configuration.
func WithWhitelistConfig(cfg WhitelistConfig) WhitelistOption {
	return func(r *WhitelistRegistry) {
		r.config = cfg
	}
}

// WithWhitelistLogger sets the logger for file watch events.
func WithWhitelistLogger(logger *slog.Logger) WhitelistOption {
	return func(r *WhitelistRegistry) {
		r.logger = logger
	}
}

// WithHTTPClient sets a custom HTTP client for JWKS fetching.
func WithHTTPClient(client *http.Client) WhitelistOption {
	return func(r *WhitelistRegistry) {
		r.httpClient = client
	}
}

// WithRefreshInterval sets the background refresh interval for JWKS keys.
// If set to 0 (default), no background refresh is performed.
func WithRefreshInterval(interval time.Duration) WhitelistOption {
	return func(r *WhitelistRegistry) {
		r.refreshInterval = interval
	}
}

// WithWhitelistCryptoExt sets curve support beyond stdlib crypto/x509 (e.g.
// brainpool) for parsing AdditionalTrustedRoots PEMs. Without this, a root
// using a curve stdlib doesn't recognize (confirmed live for a real ISO
// 18013-5 reader-CA root using brainpoolP256r1) fails the whole registry's
// CA pool construction, denying every whitelisted entity, not just the one
// with the unsupported root.
func WithWhitelistCryptoExt(ext *gocryptoutil.Extensions) WhitelistOption {
	return func(r *WhitelistRegistry) {
		r.cryptoExt = ext
	}
}

// WithWhitelistRevocation sets how the certificates on a chain validated to
// the system or additional trusted roots are checked for revocation. Without
// this option the check runs in fail mode.
func WithWhitelistRevocation(s registry.RevocationSettings) WhitelistOption {
	return func(r *WhitelistRegistry) {
		r.revocation = s
	}
}

// NewWhitelistRegistry creates a new whitelist registry.
func NewWhitelistRegistry(opts ...WhitelistOption) *WhitelistRegistry {
	r := &WhitelistRegistry{
		name:        "whitelist",
		description: "Key-binding whitelist for trusted issuers and verifiers",
		config:      WhitelistConfig{},
		logger:      slog.Default(),
		keyHashes:   make(map[string]map[string]bool),
		fetchErrs:   make(map[string]fetchFailure),
		fetched:     make(map[string]bool),

		entityTimeout: defaultEntityTimeout,
		retryBackoff:  defaultRetryBackoff,
		httpClient: &http.Client{
			Timeout: 30 * time.Second,
		},
	}

	for _, opt := range opts {
		opt(r)
	}

	// Create JWKS fetcher with retry (uses the configured HTTP client).
	r.jwksFetcher = resilience.NewFetcher(r.httpClient, parseJWKSPublicKeys, resilience.FetcherConfig{
		MaxBodyBytes: int64(registry.GetMaxResponseBodyBytes()),
	})

	r.resolveConfig()

	return r
}

// resolveConfig builds the resolved lists and action mappings from the config.
// It merges the new Lists/Actions format with legacy Issuers/Verifiers/TrustedSubjects.
func (r *WhitelistRegistry) resolveConfig() {
	r.resolvedLists = make(map[string][]string)

	// Copy explicit lists
	for name, entries := range r.config.Lists {
		r.resolvedLists[name] = entries
	}

	r.resolvedActions = r.config.ResolvedActions()

	// Merge legacy issuers and verifiers into resolved lists; ResolvedActions
	// maps their default actions.
	if len(r.config.Issuers) > 0 {
		r.resolvedLists["issuers"] = appendUnique(r.resolvedLists["issuers"], r.config.Issuers)
	}
	if len(r.config.Verifiers) > 0 {
		r.resolvedLists["verifiers"] = appendUnique(r.resolvedLists["verifiers"], r.config.Verifiers)
	}

	// Merge legacy trusted_subjects
	if len(r.config.TrustedSubjects) > 0 {
		r.resolvedLists["trusted_subjects"] = appendUnique(r.resolvedLists["trusted_subjects"], r.config.TrustedSubjects)
	}

	old, oldErrs := r.jwksURIs, r.jwksURIErrs
	r.jwksURIs = make(map[string]string, len(r.config.JWKSURIs))
	r.jwksURIErrs = make(map[string]string)
	for entry, uri := range r.config.JWKSURIs {
		key := entryKey(entry)
		if !r.listed(key) {
			r.logger.Warn("jwks_uris entry names no list entry; it is ignored", "entry", entry)
			continue
		}
		if prev, dup := r.jwksURIs[key]; dup && prev != uri {
			// Two spellings of one entry name different sources: neither is
			// used, and the entry is could-not-evaluate until this is fixed.
			r.jwksURIErrs[key] = fmt.Sprintf("jwks_uris names more than one JWKS URL for %s", entry)
		} else if !isHTTPScheme(uri) {
			r.jwksURIErrs[key] = fmt.Sprintf("jwks_uris URL for %s is not an http(s) URL", entry)
		}
		r.jwksURIs[key] = uri
	}
	for key, msg := range r.jwksURIErrs {
		r.jwksURIs[key] = ""
		r.logger.Error("invalid jwks_uris configuration", "error", msg)
	}
	// Keys and load state from a source that is no longer configured for an
	// entry must not stand in for the new one.
	for key, uri := range old {
		if now, ok := r.jwksURIs[key]; !ok || now != uri || r.jwksURIErrs[key] != oldErrs[key] {
			r.forget(key)
		}
	}
	for key := range r.jwksURIs {
		if _, had := old[key]; !had {
			r.forget(key)
		}
	}
	// Entries no longer configured (or no longer fetchable) lose their keys
	// now, not at the next full refresh.
	configured := make(map[string]bool)
	for _, entries := range r.resolvedLists {
		for _, entry := range entries {
			if r.fetchable(entry) {
				configured[entryKey(entry)] = true
			}
		}
	}
	for _, m := range []map[string]bool{r.fetched, mapKeys(r.keyHashes), mapKeys(r.fetchErrs)} {
		for key := range m {
			if !configured[key] {
				r.forget(key)
			}
		}
	}
}

// mapKeys returns the key set of m.
func mapKeys[V any](m map[string]V) map[string]bool {
	out := make(map[string]bool, len(m))
	for k := range m {
		out[k] = true
	}
	return out
}

// forget drops the cached keys and load state of an entry (by entryKey) and
// starts a new source generation for it.
func (r *WhitelistRegistry) forget(key string) {
	if r.sourceGen == nil {
		r.sourceGen = make(map[string]uint64)
	}
	r.sourceGen[key]++
	delete(r.keyHashes, key)
	delete(r.fetchErrs, key)
	delete(r.fetched, key)
}

// prefixSourceMark starts the cache key of a prefix entry, so that the keys
// of a prefix source are never found by an exact subject lookup, even for a
// subject that is written like the prefix ("https://h/lists/*").
const prefixSourceMark = "\x00prefix:"

// canonicalID is the form an id takes for key lookups: the client_id_scheme
// rewrite RegistryManager applies to subjects (registry.NormalizeSubjectID,
// "x509_san_dns:host" -> "https://host"), then normalizeEntityID. Entries and
// subjects both go through it, so a binding is found whether the request came
// through the manager or not.
func canonicalID(id string) string {
	return normalizeEntityID(registry.NormalizeSubjectID(id))
}

// entryKey is the cache key of a list entry in keyHashes, fetchErrs, fetched
// and jwksURIs: the canonical id for an exact entry, and the canonical prefix
// behind prefixSourceMark for a prefix entry.
func entryKey(entry string) string {
	if strings.HasSuffix(entry, "*") {
		return prefixSourceMark + canonicalID(entry)
	}
	return canonicalID(entry)
}

// listed reports whether an entry (by entryKey) is written in any list.
func (r *WhitelistRegistry) listed(key string) bool {
	for _, entries := range r.resolvedLists {
		for _, entry := range entries {
			if entryKey(entry) == key {
				return true
			}
		}
	}
	return false
}

// legacyIssuerActions and legacyVerifierActions are the actions the legacy
// issuers and verifiers lists answer for when no explicit mapping does.
var (
	legacyIssuerActions   = []string{"issuer", "credential-issuer", "pid-provider", "issue"}
	legacyVerifierActions = []string{"verifier", "credential-verifier", "verify"}
)

// ListNames returns the names of the lists this configuration defines,
// including the legacy issuers, verifiers and trusted_subjects lists.
func (c WhitelistConfig) ListNames() map[string]bool {
	out := make(map[string]bool, len(c.Lists)+3)
	for name := range c.Lists {
		out[name] = true
	}
	if len(c.Issuers) > 0 {
		out["issuers"] = true
	}
	if len(c.Verifiers) > 0 {
		out["verifiers"] = true
	}
	if len(c.TrustedSubjects) > 0 {
		out["trusted_subjects"] = true
	}
	return out
}

// ResolvedActions returns the action-to-list mappings this configuration
// puts in force: the explicit actions (lower-cased) and, for actions not
// mapped explicitly, the defaults of the legacy issuers and verifiers
// lists. Startup validation uses it to see every action the registry
// routes, not only the explicit ones.
func (c WhitelistConfig) ResolvedActions() map[string]string {
	out := make(map[string]string, len(c.Actions))
	for action, listName := range c.Actions {
		out[strings.ToLower(action)] = listName
	}
	addDefaults := func(actions []string, list string) {
		for _, action := range actions {
			if _, exists := out[action]; !exists {
				out[action] = list
			}
		}
	}
	if len(c.Issuers) > 0 {
		addDefaults(legacyIssuerActions, "issuers")
	}
	if len(c.Verifiers) > 0 {
		addDefaults(legacyVerifierActions, "verifiers")
	}
	return out
}

// appendUnique appends items to a slice, skipping duplicates.
func appendUnique(existing, items []string) []string {
	seen := make(map[string]bool, len(existing))
	for _, e := range existing {
		seen[e] = true
	}
	for _, item := range items {
		if !seen[item] {
			existing = append(existing, item)
			seen[item] = true
		}
	}
	return existing
}

// NewWhitelistRegistryFromFile creates a whitelist registry from a config file.
// Supports JSON and YAML formats (detected by file extension).
// If watch is true, the registry will monitor the file for changes and reload automatically.
func NewWhitelistRegistryFromFile(path string, watch bool, opts ...WhitelistOption) (*WhitelistRegistry, error) {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolving path: %w", err)
	}

	cfg, err := loadWhitelistConfig(absPath)
	if err != nil {
		return nil, err
	}

	opts = append(opts, WithWhitelistConfig(cfg))
	r := NewWhitelistRegistry(opts...)
	r.configPath = absPath

	if watch {
		if err := r.startWatching(); err != nil {
			return nil, fmt.Errorf("starting file watcher: %w", err)
		}
	}

	return r, nil
}

// loadWhitelistConfig loads configuration from a file.
// LoadWhitelistConfig reads a whitelist registry config file. Exported so that
// startup validation can see the action mappings a config_file actually
// supplies, which are otherwise invisible to anything inspecting the inline
// config.
func LoadWhitelistConfig(path string) (WhitelistConfig, error) {
	return loadWhitelistConfig(path)
}

func loadWhitelistConfig(path string) (WhitelistConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return WhitelistConfig{}, fmt.Errorf("reading whitelist config: %w", err)
	}

	var cfg WhitelistConfig
	if strings.HasSuffix(path, ".yaml") || strings.HasSuffix(path, ".yml") {
		if err := yaml.Unmarshal(data, &cfg); err != nil {
			return WhitelistConfig{}, fmt.Errorf("parsing YAML config: %w", err)
		}
	} else {
		if err := json.Unmarshal(data, &cfg); err != nil {
			return WhitelistConfig{}, fmt.Errorf("parsing JSON config: %w", err)
		}
	}

	return cfg, nil
}

// startWatching begins monitoring the config file for changes.
func (r *WhitelistRegistry) startWatching() error {
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		return fmt.Errorf("creating watcher: %w", err)
	}

	// Watch the directory containing the config file (handles atomic renames)
	dir := filepath.Dir(r.configPath)
	if err := watcher.Add(dir); err != nil {
		_ = watcher.Close() // Best effort cleanup on error path
		return fmt.Errorf("watching directory %s: %w", dir, err)
	}

	r.watcher = watcher
	r.stopCh = make(chan struct{})

	// Capture references for the goroutine to avoid races with Close()
	stopCh := r.stopCh
	events := watcher.Events
	errors := watcher.Errors
	go r.watchLoop(stopCh, events, errors)

	r.logger.Info("started watching config file", "path", r.configPath)
	return nil
}

// watchLoop handles file system events.
// The channels are passed as arguments to avoid data races with Close().
func (r *WhitelistRegistry) watchLoop(stopCh <-chan struct{}, events <-chan fsnotify.Event, errors <-chan error) {
	for {
		select {
		case <-stopCh:
			return
		case event, ok := <-events:
			if !ok {
				return
			}
			// Check if this event is for our config file
			if filepath.Clean(event.Name) != r.configPath {
				continue
			}
			// Reload on write or create (create handles atomic replace via rename)
			if event.Op&(fsnotify.Write|fsnotify.Create) != 0 {
				r.logger.Info("config file changed, reloading", "path", r.configPath, "op", event.Op.String())
				if err := r.reloadConfig(); err != nil {
					r.logger.Error("failed to reload config", "error", err)
				}
			}
		case err, ok := <-errors:
			if !ok {
				return
			}
			r.logger.Error("file watcher error", "error", err)
		}
	}
}

// reloadConfig reloads the configuration from the file.
func (r *WhitelistRegistry) reloadConfig() error {
	cfg, err := loadWhitelistConfig(r.configPath)
	if err != nil {
		return err
	}

	r.mu.Lock()
	r.config = cfg
	r.resolveConfig()
	r.mu.Unlock()

	r.logger.Info("config reloaded",
		"lists", len(r.resolvedLists),
		"actions", len(r.resolvedActions))
	return nil
}

// Close stops the file watcher, refresh loop, and releases resources.
func (r *WhitelistRegistry) Close() error {
	// Use sync.Once to safely close channels without data races.
	// The goroutines reading from these channels will see the close
	// and exit cleanly.
	r.stopOnce.Do(func() {
		if r.stopCh != nil {
			close(r.stopCh)
		}
	})
	r.refreshOnce.Do(func() {
		if r.refreshStopCh != nil {
			close(r.refreshStopCh)
		}
	})

	r.mu.Lock()
	defer r.mu.Unlock()

	if r.watcher != nil {
		err := r.watcher.Close()
		r.watcher = nil
		return err
	}
	return nil
}

// StartRefreshLoop starts a background goroutine that periodically refreshes JWKS keys.
// This should be called after creation if background refresh is desired.
// The loop runs until Close() is called.
func (r *WhitelistRegistry) StartRefreshLoop(ctx context.Context) error {
	// Parse refresh interval from config if not set via option
	if r.refreshInterval == 0 && r.config.RefreshInterval != "" {
		duration, err := time.ParseDuration(r.config.RefreshInterval)
		if err != nil {
			return fmt.Errorf("invalid refresh_interval %q: %w", r.config.RefreshInterval, err)
		}
		r.refreshInterval = duration
	}

	// Apply default refresh interval if not explicitly configured
	if r.refreshInterval == 0 {
		r.refreshInterval = DefaultRefreshInterval
	}

	// Always perform initial refresh to load JWKS keys on startup
	if err := r.Refresh(ctx); err != nil {
		r.logger.Warn("initial refresh failed", "error", err)
		// Continue anyway - failed entities are retried shortly (below) and on
		// every tick of the background loop.
	}

	// Start background loop - capture channel reference to avoid races with Close()
	r.refreshStopCh = make(chan struct{})
	stopCh := r.refreshStopCh
	r.startRetry(stopCh)
	go r.refreshLoop(stopCh)

	r.logger.Info("started JWKS refresh loop", "interval", r.refreshInterval)
	return nil
}

// refreshLoop periodically refreshes JWKS keys.
// The stopCh is passed as argument to avoid data races with Close().
func (r *WhitelistRegistry) refreshLoop(stopCh <-chan struct{}) {
	ticker := time.NewTicker(r.refreshInterval)
	defer ticker.Stop()

	for {
		select {
		case <-stopCh:
			r.logger.Info("stopping JWKS refresh loop")
			return
		case <-ticker.C:
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			if err := r.Refresh(ctx); err != nil {
				r.logger.Warn("scheduled refresh failed", "error", err)
				r.startRetry(stopCh)
			} else {
				// Read the counts under the lock: a retry may publish at once.
				r.mu.RLock()
				entities, totalKeys := len(r.keyHashes), r.countTotalKeys()
				r.mu.RUnlock()
				r.logger.Debug("scheduled refresh completed",
					"entities", entities,
					"total_keys", totalKeys)
			}
			cancel()
		}
	}
}

// Evaluate checks if the name-to-key binding is trusted.
// The subject ID must be in the whitelist AND the provided key must match
// one of the entity's registered keys (fetched from their JWKS endpoint).
func (r *WhitelistRegistry) Evaluate(ctx context.Context, req *authzen.EvaluationRequest) (*authzen.EvaluationResponse, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	subjectID := req.Subject.ID
	role := r.extractRole(req)

	// Look up which list this action maps to
	var matchedList string
	var inWhitelist bool
	// keyEntries are the list entries whose prefix-bound JWKS keys may bind
	// the subject's key: the entries of every matching list.
	var keyEntries []string

	if policyLists := registry.PolicyStrings(req, registry.WhitelistListsContextKey); policyLists != nil {
		// Lists set by the request's policy replace the action lookup and
		// the trusted_subjects fallback. Every matching list counts, so list
		// order does not decide which prefix keys can bind the subject.
		var matched []string
		for _, listName := range policyLists {
			if entries, ok := r.resolvedLists[listName]; ok && r.matchesList(subjectID, entries) {
				matched = append(matched, listName)
				keyEntries = append(keyEntries, entries...)
			}
		}
		if len(matched) > 0 {
			inWhitelist = true
			matchedList = strings.Join(matched, ",")
		}
		if !inWhitelist {
			return r.deny(subjectID, fmt.Sprintf("subject not on the policy's whitelist lists %v", policyLists))
		}
	} else {
		if listName, ok := r.resolvedActions[role]; ok {
			if entries, ok := r.resolvedLists[listName]; ok {
				if r.matchesList(subjectID, entries) {
					inWhitelist = true
					matchedList = listName
				}
			}
		}

		// Fall back to trusted_subjects catch-all
		if !inWhitelist {
			if entries, ok := r.resolvedLists["trusted_subjects"]; ok {
				if r.matchesList(subjectID, entries) {
					inWhitelist = true
					matchedList = "trusted_subjects"
				}
			}
		}

		if !inWhitelist {
			return r.deny(subjectID, fmt.Sprintf("subject not in whitelist for action '%s'", role))
		}
		keyEntries = r.resolvedLists[matchedList]
	}

	// If this is a resolution-only request (no key provided), allow based on whitelist membership
	if req.IsResolutionOnlyRequest() {
		return r.allowResolutionOnly(subjectID, role, matchedList, req)
	}

	// Check if we have any keys cached for this entity via JWKS before even
	// trying to extract a key from the request - if there's nothing cached
	// to compare against, there's no point parsing the presented key yet.
	// Normalize the subject ID for lookup since keyHashes keys are normalized.
	normSubjectID := canonicalID(subjectID)
	var allowedKeys map[string]bool
	var bound bool
	if !strings.HasPrefix(normSubjectID, prefixSourceMark) {
		allowedKeys = r.keyHashes[normSubjectID]
		_, bound = r.jwksURIs[normSubjectID]
	}
	var prefixPending string
	// An exact entry's own JWKS URL is authoritative for it: while its keys
	// are unavailable, prefix keys do not stand in for them.
	if len(allowedKeys) == 0 && !bound {
		var prefixBound bool
		allowedKeys, prefixPending, prefixBound = r.prefixKeys(subjectID, keyEntries)
		bound = bound || prefixBound
	}
	if len(allowedKeys) == 0 {
		// No keys cached for this entity via JWKS. If this entity was never
		// JWKS-fetchable to begin with (a non-HTTP(S) scheme, e.g. OpenID4VP's
		// x509_san_dns:example.com client_id_scheme) and the registry is
		// configured to trust such entities via the system CA pool, fall
		// back to validating the presented x5c chain directly - this is
		// still gated by the whitelist-membership check above (subjectID
		// had to match an entry in this action's list), it is not a blanket
		// "trust any CA-signed cert" path. This must run before
		// extractKeyFingerprint below: evaluateViaSystemCA does its own x5c
		// parsing, and reaching it only after a successful fingerprint
		// extraction (which parses the same x5c bytes) would make its parse
		// error branch dead code.
		// isHTTPScheme (and the certificate-binding check inside
		// evaluateViaSystemCA) must see the claim as the client actually
		// asserted it - e.g. "x509_san_dns:host" - not the https://-rewritten
		// form RegistryManager.Evaluate produces for whitelist-matching
		// purposes. Recover it via OriginalSubjectID; this is a no-op (falls
		// back to subjectID) when Evaluate is called directly, as all of this
		// package's own tests do.
		originalSubjectID := registry.OriginalSubjectID(req)
		// A subject with keys bound through jwks_uris is decided by those
		// keys only, never by the certificate pool.
		if r.config.TrustX509ViaSystemCA && !bound && isCertificateArrayResourceType(req.Resource.Type) && !isHTTPScheme(originalSubjectID) {
			return r.evaluateViaSystemCA(ctx, subjectID, originalSubjectID, role, matchedList, req)
		}
		if msg, pending := r.keysPending(normSubjectID); pending {
			// The entity's keys could not be loaded (yet): a failure to
			// evaluate, not a verdict on the entity.
			return r.denyUnavailable(subjectID, msg)
		}
		if prefixPending != "" {
			return r.denyUnavailable(subjectID, prefixPending)
		}
		return r.deny(subjectID, "no keys cached for entity; call Refresh() to load keys")
	}

	// Verify key binding: extract the key from the request and check against cached hashes
	keyFingerprint, err := r.extractKeyFingerprint(req)
	if err != nil {
		return r.deny(subjectID, fmt.Sprintf("failed to extract key: %s", err))
	}

	if allowedKeys[keyFingerprint] {
		return r.allowWithKey(subjectID, role, matchedList, keyFingerprint, req)
	}
	if prefixPending != "" {
		// Another prefix source that covers the subject has not loaded: the
		// key may be one of its keys.
		return r.denyUnavailable(subjectID, prefixPending)
	}

	return r.deny(subjectID, "key fingerprint does not match any registered keys for this entity")
}

// prefixKeys returns the keys bound to subject through the prefix entries of
// entries that have a JWKS URL (WhitelistConfig.JWKSURIs): the union of the
// key sets of every such entry the subject falls under. When one of them is
// still loading or failed to load, pending is the cause. bound reports whether
// any such entry covers the subject at all. The caller holds r.mu.
func (r *WhitelistRegistry) prefixKeys(subject string, entries []string) (keys map[string]bool, pending string, bound bool) {
	normSubject := canonicalID(subject)
	for _, entry := range entries {
		if !strings.HasSuffix(entry, "*") {
			continue
		}
		norm := entryKey(entry)
		if _, ok := r.jwksURIs[norm]; !ok {
			continue
		}
		if entry != "*" && !prefixMatchesWith(normSubject, entry, canonicalID) {
			continue
		}
		bound = true
		if set := r.keyHashes[norm]; len(set) > 0 {
			if keys == nil {
				keys = make(map[string]bool, len(set))
			}
			for fp := range set {
				keys[fp] = true
			}
		} else if msg, p := r.keysPending(norm); p && pending == "" {
			pending = msg
		}
	}
	return keys, pending, bound
}

// isHTTPScheme reports whether id parses as a URL with an http/https scheme -
// i.e. whether it was ever a candidate for JWKS discovery at all. Entities
// using a non-fetchable scheme (OpenID4VP's x509_san_dns:..., x509_hash:...,
// did:..., etc.) never had keys loaded via Refresh() and are the only ones
// eligible for the TrustX509ViaSystemCA fallback.
func isHTTPScheme(id string) bool {
	u, err := url.Parse(id)
	return err == nil && (u.Scheme == "https" || u.Scheme == "http")
}

// isCertificateArrayResourceType reports whether resourceType carries an x5c
// certificate array as its payload, whichever of the equivalent resource
// type names is used for it. "x5c" is what real callers (e.g.
// go-wallet-backend) always send, encoding the client_id_scheme in
// Subject.ID instead (see registry.ParseClientIDScheme); "x509_san_dns" /
// "x509_san_uri" are an alternative convention - used by
// ExtractPublicKeyFromRequest and SupportedResourceTypes below - where the
// scheme is signaled via Resource.Type instead. Both must be accepted here:
// previously this gate only matched "x5c" while SupportedResourceTypes
// advertised "x509_san_dns" as routable, so a request legitimately arriving
// with that resource type and no cached JWKS was denied even with
// TrustX509ViaSystemCA enabled.
func isCertificateArrayResourceType(resourceType string) bool {
	switch resourceType {
	case "x5c", "x509_san_dns", "x509_san_uri":
		return true
	default:
		return false
	}
}

// loadSystemCertPool lazily loads and caches the OS root CA pool merged with
// any AdditionalTrustedRoots, used by evaluateViaSystemCA. Loading is
// one-time for the registry's lifetime - x509.SystemCertPool() re-reads the
// OS trust store on every call otherwise, which is unnecessary work on the
// hot Evaluate() path.
func (r *WhitelistRegistry) loadSystemCertPool() (*x509.CertPool, error) {
	r.systemCertPoolOnce.Do(func() {
		r.systemCertPool, r.systemCertPoolErr = x509.SystemCertPool()
		if r.systemCertPoolErr == nil && r.systemCertPool == nil {
			r.systemCertPoolErr = fmt.Errorf("system cert pool is nil (unsupported on this platform)")
		}
		if r.systemCertPoolErr == nil {
			for i, pemCert := range r.config.AdditionalTrustedRoots {
				// Uses registry.ParseCertificatesPEM (r.cryptoExt-aware,
				// same helper mdocrical/vical/etc. use) rather than
				// x509.CertPool.AppendCertsFromPEM directly - the stdlib
				// method can't parse curves it doesn't recognize (e.g.
				// brainpool, a real ISO 18013-5 reader-CA root curve) and
				// silently drops the whole PEM rather than reporting which
				// certificate failed.
				certs, err := registry.ParseCertificatesPEM([]byte(pemCert), r.cryptoExt)
				if err != nil || len(certs) == 0 {
					r.systemCertPoolErr = fmt.Errorf("additional_trusted_roots[%d]: failed to parse PEM certificate", i)
					return
				}
				for _, cert := range certs {
					r.systemCertPool.AddCert(cert)
					r.additionalTrustedRootCerts = append(r.additionalTrustedRootCerts, cert)
				}
			}
		}
	})
	return r.systemCertPool, r.systemCertPoolErr
}

// evaluateViaSystemCA validates the request's presented certificate for a
// whitelisted entity that has no JWKS to check key fingerprints against
// (see the TrustX509ViaSystemCA doc comment). The caller has already
// confirmed subjectID matched an entry in the relevant action's list, but
// that only proves the CLAIMED identity string is allowed - not that the
// PRESENTED certificate actually belongs to it. Chaining to a public CA is
// trivial for anyone to obtain for any domain, so before trusting anything
// else, evaluateViaSystemCA first verifies the certificate is bound to the
// claimed identity per the OpenID4VP client_id_scheme semantics (DNS/URI
// SAN match, or cert hash match - see registry.VerifyLeafBinding). Without
// this check, any whitelisted x509_san_dns/x509_san_uri/x509_hash identity
// could be impersonated by anyone holding an unrelated, publicly-issued
// certificate. For x509_san_dns/x509_san_uri, that binding check is then
// followed by full chain validation against the OS root CA pool (a SAN
// claim alone is forgeable); for x509_hash the binding check alone is
// treated as sufficient (see allowViaPinnedHash).
func (r *WhitelistRegistry) evaluateViaSystemCA(ctx context.Context, subjectID, originalSubjectID, role, matchedList string, req *authzen.EvaluationRequest) (*authzen.EvaluationResponse, error) {
	pool, err := r.loadSystemCertPool()
	if err != nil {
		return r.deny(subjectID, fmt.Sprintf("system CA pool unavailable: %s", err))
	}

	// ParseX5CFromArray returns an error for an empty/malformed input and
	// otherwise one *x509.Certificate per input entry, so certs is
	// guaranteed non-empty here - no separate "no certificates" check needed.
	certs, err := x509util.ParseX5CFromArray(req.Resource.Key)
	if err != nil {
		return r.deny(subjectID, fmt.Sprintf("failed to parse x5c chain: %s", err))
	}

	// Only the three OpenID4VP schemes below have defined certificate-binding
	// semantics. Anything else (e.g. a "did:..." identity reaching this
	// fallback because it's a non-http(s) scheme) cannot be verified against
	// an x5c chain at all, so it is denied rather than silently accepted on
	// chain-validity alone.
	scheme, value, ok := registry.ParseClientIDScheme(originalSubjectID)
	if !ok {
		return r.deny(subjectID, fmt.Sprintf(
			"cannot verify certificate binding for %q: not a recognized x509 client_id_scheme (x509_san_dns/x509_san_uri/x509_hash)",
			originalSubjectID))
	}
	if bindErr := registry.VerifyLeafBinding(scheme, value, certs[0]); bindErr != nil {
		return r.deny(subjectID, fmt.Sprintf("certificate binding check failed: %s", bindErr))
	}

	// x509_hash pins the exact leaf certificate's bytes, so a successful
	// binding check above already proves the presented certificate IS the
	// one the whitelist entry names - which CA (if any) issued it adds no
	// further trust information once that's established, so chain
	// validation is skipped unconditionally for this scheme. x509_san_dns/
	// x509_san_uri claims, by contrast, are forgeable by any self-signed
	// certificate (anyone can mint a cert claiming any SAN), so those two
	// schemes always fall through to full chain validation below.
	if scheme == "x509_hash" {
		return r.allowViaPinnedHash(subjectID, role, matchedList, req)
	}

	opts := x509.VerifyOptions{
		Roots: pool,
		// ExtKeyUsageAny: relying-party/verifier leaf certs commonly carry
		// only id-kp-clientAuth (or no EKU at all); Go's zero-value
		// KeyUsages defaults to ExtKeyUsageServerAuth, which would reject
		// them even though the chain itself is otherwise valid.
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}
	if len(certs) > 1 {
		intermediates := x509.NewCertPool()
		for _, cert := range certs[1:] {
			intermediates.AddCert(cert)
		}
		opts.Intermediates = intermediates
	}

	chains, err := certs[0].Verify(opts)
	if err != nil && r.cryptoExt != nil && len(r.additionalTrustedRootCerts) > 0 {
		// stdlib's Verify() failed - possibly because the true issuer uses a
		// curve stdlib can't do signature verification with at all (e.g.
		// brainpoolP256r1), which surfaces as the same "signed by unknown
		// authority" error as an actually-untrusted chain. Retry with a
		// cryptoExt-aware manual walk before giving up - see
		// verifyChainWithCryptoExt's doc comment for why this can't just be
		// "parse the root correctly" (that part already works).
		var intermediates []*x509.Certificate
		if len(certs) > 1 {
			intermediates = certs[1:]
		}
		if extChain, extErr := verifyChainWithCryptoExt(certs[0], intermediates, r.additionalTrustedRootCerts, r.cryptoExt); extErr == nil {
			chains = [][]*x509.Certificate{extChain}
			err = nil
		}
	}
	if err != nil {
		return r.deny(subjectID, fmt.Sprintf("x509 chain validation against system CA pool failed: %s", err))
	}

	reason := map[string]interface{}{
		"user":         fmt.Sprintf("trusted via whitelist (%s, system CA chain validation)", matchedList),
		"registry":     r.name,
		"type":         "whitelist",
		"role":         role,
		"matched_list": matchedList,
		"trust_path":   "system_ca",
		"chain_length": len(chains),
	}
	if credTypes := r.extractCredentialTypes(req); len(credTypes) > 0 {
		reason["requested_credential_types"] = credTypes
	}

	resp := &authzen.EvaluationResponse{
		Decision: true,
		Context: &authzen.EvaluationResponseContext{
			Reason: reason,
			TrustMetadata: map[string]interface{}{
				"trust_framework": "whitelist",
				"registry":        r.name,
				"matched_list":    matchedList,
				"trust_path":      "system_ca",
			},
		},
	}
	// The chain validated to the OS pool and the leaf is bound to the claimed
	// client_id (VerifyLeafBinding above), so the certificate's content is
	// authenticated: every enabled verifier identifier may be derived.
	registry.AddVerifierIDs(resp, req, registry.DeriveCertVerifierIDs(req, certs[0], true))
	return registry.ApplyRevocation(resp, r.name, r.checkRevocation(ctx, chains)), nil
}

// verifyChainWithCryptoExt validates a certificate chain from leaf to one of
// roots using ext's signature checking, for the case where Go's stdlib
// x509.Certificate.Verify() cannot build a chain at all because a
// participant's public key uses a curve stdlib doesn't natively support
// (confirmed live: brainpoolP256r1, used by a real ISO 18013-5/eIDAS
// reader-CA root - the root parses fine via cryptoExt, and
// cryptoExt.CheckSignature confirms the leaf's signature over it is
// genuinely valid, but stdlib's own Verify() has no extension point for
// this and fails with the same "certificate signed by unknown authority"
// error an actually-untrusted chain would produce).
//
// This only walks issuer/signature links (AKI/SKI or Issuer/Subject DN
// match, then a real signature check) and validity periods - it doesn't
// evaluate BasicConstraints/PathLen/KeyUsage the way stdlib's Verify() does,
// matching the reduced assurance this whole fallback already implies: it
// only ever runs for identities relying on AdditionalTrustedRoots, which
// this package's own doc comments already treat as an out-of-band, "we
// vouch for this specific root" trust decision rather than public-CA-grade
// path validation.
func verifyChainWithCryptoExt(leaf *x509.Certificate, intermediates, roots []*x509.Certificate, ext *gocryptoutil.Extensions) ([]*x509.Certificate, error) {
	now := time.Now()
	candidates := make([]*x509.Certificate, 0, len(intermediates)+len(roots))
	candidates = append(candidates, intermediates...)
	candidates = append(candidates, roots...)

	isRoot := func(cert *x509.Certificate) bool {
		for _, r := range roots {
			if r == cert {
				return true
			}
		}
		return false
	}

	chain := []*x509.Certificate{leaf}
	current := leaf
	const maxDepth = 8
	for i := 0; i < maxDepth; i++ {
		if now.Before(current.NotBefore) || now.After(current.NotAfter) {
			return nil, fmt.Errorf("certificate %q is not valid at %s", current.Subject, now.Format(time.RFC3339))
		}

		var parent *x509.Certificate
		for _, cand := range candidates {
			if len(current.AuthorityKeyId) > 0 && len(cand.SubjectKeyId) > 0 {
				if !bytes.Equal(current.AuthorityKeyId, cand.SubjectKeyId) {
					continue
				}
			} else if current.Issuer.String() != cand.Subject.String() {
				continue
			}
			if err := ext.CheckSignature(cand, current.SignatureAlgorithm, current.RawTBSCertificate, current.Signature); err != nil {
				continue
			}
			parent = cand
			break
		}
		if parent == nil {
			return nil, fmt.Errorf("no trusted issuer found for %q", current.Subject)
		}
		chain = append(chain, parent)
		if isRoot(parent) {
			return chain, nil
		}
		current = parent
	}
	return nil, fmt.Errorf("certificate chain for %q exceeds maximum depth", leaf.Subject)
}

// allowViaPinnedHash builds the allow response for an x509_hash-identified
// entity once the caller has already confirmed the certificate-binding
// (hash) check passed - see
// evaluateViaSystemCA's call site for the security reasoning on why this is
// sufficient trust evidence for x509_hash specifically, unlike
// x509_san_dns/x509_san_uri. trust_path is deliberately distinct from the
// full-chain-validation path's "system_ca" so downstream consumers (audit
// logs, TrustMetadata readers) can tell the two apart.
func (r *WhitelistRegistry) allowViaPinnedHash(subjectID, role, matchedList string, req *authzen.EvaluationRequest) (*authzen.EvaluationResponse, error) {
	reason := map[string]interface{}{
		"user":         fmt.Sprintf("trusted via whitelist (%s, pinned certificate hash, no chain validation)", matchedList),
		"registry":     r.name,
		"type":         "whitelist",
		"role":         role,
		"matched_list": matchedList,
		"trust_path":   "system_ca_pinned_hash",
	}
	if credTypes := r.extractCredentialTypes(req); len(credTypes) > 0 {
		reason["requested_credential_types"] = credTypes
	}

	return &authzen.EvaluationResponse{
		Decision: true,
		Context: &authzen.EvaluationResponseContext{
			Reason: reason,
			TrustMetadata: map[string]interface{}{
				"trust_framework": "whitelist",
				"registry":        r.name,
				"matched_list":    matchedList,
				"trust_path":      "system_ca_pinned_hash",
			},
		},
	}, nil
}

// extractKeyFingerprint extracts and computes fingerprint of the key from the request.
func (r *WhitelistRegistry) extractKeyFingerprint(req *authzen.EvaluationRequest) (string, error) {
	pubKey, err := ExtractPublicKeyFromRequest(req.Resource.Type, req.Resource.Key)
	if err != nil {
		return "", fmt.Errorf("extracting public key: %w", err)
	}

	fingerprint, err := KeyFingerprint(pubKey)
	if err != nil {
		return "", fmt.Errorf("computing fingerprint: %w", err)
	}

	return fingerprint, nil
}

// extractRole extracts the role from the request action.
func (r *WhitelistRegistry) extractRole(req *authzen.EvaluationRequest) string {
	if req.Action != nil && req.Action.Name != "" {
		return strings.ToLower(req.Action.Name)
	}
	return "any"
}

// normalizeEntityID strips the URL scheme (https://, http://) from an entity
// identifier so that comparisons are scheme-agnostic. This allows matching
// regardless of whether the scheme is present in the config or in the request.
func normalizeEntityID(id string) string {
	if u, err := url.Parse(id); err == nil && (u.Scheme == "https" || u.Scheme == "http") {
		// Rebuild without scheme: host + path (+ query/fragment if any)
		normalized := u.Host + u.Path
		if u.RawQuery != "" {
			normalized += "?" + u.RawQuery
		}
		if u.Fragment != "" {
			normalized += "#" + u.Fragment
		}
		return strings.TrimRight(normalized, "/")
	}
	return strings.TrimRight(id, "/")
}

// matchesList checks if subject matches any entry in the list.
// Supports exact match and prefix match (entries ending with *).
// Comparison is scheme-agnostic: https:// is stripped before comparing.
// prefixMatches reports whether a normalized subject falls under a prefix
// entry (one ending in *). A prefix that ends in "/" before the * matches only
// below that path or host: "https://h/lists/*" does not match
// "https://h/lists-x/1", and "https://h/*" does not match "https://h.evil/1".
func prefixMatches(normSubject, entry string) bool {
	return prefixMatchesWith(normSubject, entry, normalizeEntityID)
}

// prefixMatchesWith is prefixMatches with the prefix normalized by norm.
func prefixMatchesWith(normSubject, entry string, norm func(string) string) bool {
	prefix := strings.TrimSuffix(entry, "*")
	normPrefix := norm(prefix)
	if !strings.HasSuffix(prefix, "/") {
		return strings.HasPrefix(normSubject, normPrefix)
	}
	return normSubject == normPrefix || strings.HasPrefix(normSubject, normPrefix+"/")
}

func (r *WhitelistRegistry) matchesList(subject string, list []string) bool {
	normSubject := normalizeEntityID(subject)
	for _, entry := range list {
		if entry == "*" {
			return true // Wildcard matches all
		}
		if strings.HasSuffix(entry, "*") {
			if prefixMatches(normSubject, entry) {
				return true
			}
		} else if normalizeEntityID(entry) == normSubject {
			return true
		}
	}
	return false
}

func (r *WhitelistRegistry) allowWithKey(subject, role, matchedList, keyFingerprint string, req *authzen.EvaluationRequest) (*authzen.EvaluationResponse, error) {
	reason := map[string]interface{}{
		"user":            fmt.Sprintf("trusted via whitelist (%s)", matchedList),
		"registry":        r.name,
		"type":            "whitelist",
		"role":            role,
		"matched_list":    matchedList,
		"key_fingerprint": keyFingerprint,
	}

	// Include credential_types if specified in request context (from action.parameters or policy)
	if credTypes := r.extractCredentialTypes(req); len(credTypes) > 0 {
		reason["requested_credential_types"] = credTypes
	}

	resp := &authzen.EvaluationResponse{
		Decision: true,
		Context: &authzen.EvaluationResponseContext{
			Reason: reason,
			TrustMetadata: map[string]interface{}{
				"trust_framework": "whitelist",
				"registry":        r.name,
				"matched_list":    matchedList,
			},
		},
	}
	// Trust here rests on the pinned key, not on the certificate: the
	// certificate's own claims are unauthenticated, so only the SAN identifiers
	// bound to the whitelisted client_id are offered (see DeriveCertVerifierIDs).
	// A key-only presentation (no certificate) carries no verifier identifier.
	if isCertificateArrayResourceType(req.Resource.Type) {
		if certs, err := x509util.ParseX5CFromArray(req.Resource.Key); err == nil && len(certs) > 0 {
			registry.AddVerifierIDs(resp, req, registry.DeriveCertVerifierIDs(req, certs[0], false))
		}
	}
	return resp, nil
}

func (r *WhitelistRegistry) allowResolutionOnly(subject, role, matchedList string, req *authzen.EvaluationRequest) (*authzen.EvaluationResponse, error) {
	reason := map[string]interface{}{
		"user":            fmt.Sprintf("trusted via whitelist (%s, resolution only)", matchedList),
		"registry":        r.name,
		"type":            "whitelist",
		"role":            role,
		"matched_list":    matchedList,
		"resolution_only": true,
	}

	// Include credential_types if specified in request context (from action.parameters or policy)
	if credTypes := r.extractCredentialTypes(req); len(credTypes) > 0 {
		reason["requested_credential_types"] = credTypes
	}

	return &authzen.EvaluationResponse{
		Decision: true,
		Context: &authzen.EvaluationResponseContext{
			Reason: reason,
			TrustMetadata: map[string]interface{}{
				"trust_framework": "whitelist",
				"registry":        r.name,
				"matched_list":    matchedList,
			},
		},
	}, nil
}

// extractCredentialTypes extracts credential_types from the request context.
func (r *WhitelistRegistry) extractCredentialTypes(req *authzen.EvaluationRequest) []string {
	if req.Context == nil {
		return nil
	}
	v, ok := req.Context["credential_types"]
	if !ok {
		return nil
	}
	switch ct := v.(type) {
	case []string:
		return ct
	case []interface{}:
		result := make([]string, 0, len(ct))
		for _, item := range ct {
			if s, ok := item.(string); ok {
				result = append(result, s)
			}
		}
		return result
	}
	return nil
}

// keysPending reports whether the absence of cached keys for the entity (a
// normalized id) is an outstanding load rather than a settled state: its last
// fetch failed, or it is a fetchable list entry that no refresh has fetched yet
// (tracked per entity: an entry added after the last refresh is pending too).
// It returns the cause. Entities that were never fetchable (other schemes,
// wildcard entries) and entities whose fetch succeeded with no usable keys are
// not pending: for them "no keys" is the answer. The caller holds r.mu.
func (r *WhitelistRegistry) keysPending(norm string) (string, bool) {
	if f, failed := r.fetchErrs[norm]; failed {
		// The "no keys cached for entity" prefix is kept: wallet clients and the
		// walletcompat vectors match it.
		return "no keys cached for entity; keys could not be loaded: " + f.msg, true
	}
	if r.fetched[norm] {
		return "", false
	}
	for _, entries := range r.resolvedLists {
		for _, entry := range entries {
			if r.fetchable(entry) && entryKey(entry) == norm {
				return "no keys cached for entity; keys have not been loaded yet", true
			}
		}
	}
	return "", false
}

// fetchable reports whether a list entry is one whose JWKS can be fetched: one
// with an http(s) JWKS URL in JWKSURIs (prefix entries included), or not a
// wildcard, and either an http(s) id or, with an explicit JWKSEndpointPattern,
// an id that the pattern turns into an http(s) URL (so scheme-less ids keep
// working with a pattern). Other ids (x509_hash:, did:, x509_san_dns:) never had
// keys loaded here. The caller holds r.mu.
func (r *WhitelistRegistry) fetchable(entry string) bool {
	if _, ok := r.jwksURIs[entryKey(entry)]; ok {
		// Refreshed even when its URL is invalid, so the error is recorded.
		return true
	}
	if entry == "*" || strings.HasSuffix(entry, "*") {
		return false
	}
	if r.config.JWKSEndpointPattern != "" {
		return isHTTPScheme(r.buildJWKSURL(entry))
	}
	return isHTTPScheme(entry)
}

// denyUnavailable is a denial that is not a trust verdict: the registry could
// not evaluate because the entity's keys are not available. It carries the
// machine-readable could-not-evaluate marker (see authzen.ReasonKeyEvaluationStatus)
// and "incomplete", which RegistryManager reads to mark the aggregated denial.
func (r *WhitelistRegistry) denyUnavailable(subject, reason string) (*authzen.EvaluationResponse, error) {
	resp, err := r.deny(subject, reason)
	if err != nil {
		return nil, err
	}
	resp.Context.Reason["incomplete"] = true
	resp.Context.Reason[authzen.ReasonKeyEvaluationStatus] = authzen.EvaluationStatusError
	resp.Context.Reason[authzen.ReasonKeyEvaluationErrors] = []map[string]interface{}{
		{"registry": r.name, "error": reason},
	}
	return resp, nil
}

func (r *WhitelistRegistry) deny(subject, reason string) (*authzen.EvaluationResponse, error) {
	// The detailed reason is only ever returned in the AuthZEN response
	// body's Context.Reason today - callers (go-wallet-backend included)
	// don't currently log it, so a denial's specific cause (not-in-list vs.
	// certificate-binding-check failure vs. chain-validation failure) was
	// otherwise unobservable from server-side logs alone. Log it here once,
	// at the single choke point every denial in this registry passes
	// through, rather than at each call site.
	r.logger.Info("whitelist denied request", "registry", r.name, "subject", subject, "reason", reason)
	return &authzen.EvaluationResponse{
		Decision: false,
		Context: &authzen.EvaluationResponseContext{
			Reason: map[string]interface{}{
				"user":     reason,
				"admin":    reason,
				"registry": r.name,
				"type":     "whitelist",
				"error":    reason,
			},
			TrustMetadata: map[string]interface{}{
				"trust_framework": "whitelist",
				"registry":        r.name,
			},
		},
	}, nil
}

// SupportedResourceTypes returns the resource types this registry can validate.
func (r *WhitelistRegistry) SupportedResourceTypes() []string {
	return []string{"jwk", "x5c", "x509_san_dns", "x509_san_uri"}
}

// SupportsResolutionOnly returns true since whitelist supports resolution-only requests
// (checking if entity is whitelisted without validating a specific key).
func (r *WhitelistRegistry) SupportsResolutionOnly() bool {
	return true
}

// Info returns metadata about this registry.
func (r *WhitelistRegistry) Info() registry.RegistryInfo {
	r.mu.RLock()
	defer r.mu.RUnlock()

	info := registry.RegistryInfo{
		Name:        r.name,
		Type:        "static_whitelist",
		Description: r.description,
		Version:     "2.0.0",
		// Reuse SupportedResourceTypes() instead of a second hardcoded list -
		// the two had drifted (this list was missing "x509_san_dns").
		ResourceTypes:  r.SupportedResourceTypes(),
		ResolutionOnly: true,
		Healthy:        r.keysLoaded,
	}
	if !r.lastRefresh.IsZero() {
		lastRefresh := r.lastRefresh
		info.LastUpdated = &lastRefresh
	}
	return info
}

// Healthy returns true when the most recent JWKS refresh loaded keys for
// all configured entities without errors. Starts false, becomes true after
// first successful refresh, drops back to false if any refresh fails.
func (r *WhitelistRegistry) Healthy() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.keysLoaded
}

// Refresh fetches JWKS for all whitelisted entities and caches their key fingerprints.
//
// Entities are fetched concurrently (bounded by refreshConcurrency), each under
// its own timeout, and each entity's keys are published as soon as they arrive,
// so one slow or dead entity never delays the keys of the others. Only entities
// that can be fetched at all (see fetchable) are attempted; ids with other
// schemes (x509_hash:..., did:..., x509_san_dns:...) never had keys loaded here.
//
// On partial failure, previously cached keys for entities that failed to refresh
// are preserved (stale-cache fallback). The registry remains healthy as long as
// at least some keys were loaded, allowing continued operation during transient
// outages of individual issuers.
func (r *WhitelistRegistry) Refresh(ctx context.Context) error {
	entities := make(map[string]string) // normalized id -> id as configured
	r.mu.RLock()
	for _, entries := range r.resolvedLists {
		for _, entry := range entries {
			if r.fetchable(entry) {
				entities[entryKey(entry)] = entry
			}
		}
	}
	r.mu.RUnlock()

	failed := r.refreshEntities(ctx, entities, true)
	if len(failed) > 0 {
		return fmt.Errorf("failed to fetch keys for %d entities", len(failed))
	}
	return nil
}

// refreshEntities fetches the given entities (normalized id -> configured id)
// and publishes the result per entity. With prune set, cached entries for
// entities no longer configured are dropped (the full-refresh case). It returns
// the entities whose fetch failed, with the error.
func (r *WhitelistRegistry) refreshEntities(ctx context.Context, entities map[string]string, prune bool) map[string]error {
	// Serialize refreshes: the periodic tick and the startup retry must not
	// interleave their publishes.
	r.refreshMu.Lock()
	defer r.refreshMu.Unlock()

	// Deliberately NOT holding r.mu across the fetches: fetchEntityKeys does
	// real network I/O (JWKS discovery across several well-known endpoint
	// patterns, each with its own retries/timeouts) that can take a long time
	// when an entity is slow or unreachable, e.g. an mdoc-only issuer with no
	// JWKS endpoint at all. Evaluate() only needs a read lock, so each entity's
	// result is swapped in under a brief write lock after its fetch.
	var (
		wg     sync.WaitGroup
		failMu sync.Mutex
		failed = make(map[string]error)
		sem    = make(chan struct{}, refreshConcurrency)
	)
	for norm, entity := range entities {
		sem <- struct{}{}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			if err := r.refreshEntity(ctx, norm, entity); err != nil {
				failMu.Lock()
				failed[norm] = err
				failMu.Unlock()
			}
		}()
	}
	wg.Wait()

	r.mu.Lock()
	if prune {
		for norm := range r.keyHashes {
			if _, configured := entities[norm]; !configured {
				delete(r.keyHashes, norm)
			}
		}
		for norm := range r.fetchErrs {
			if _, configured := entities[norm]; !configured {
				delete(r.fetchErrs, norm)
			}
		}
		for norm := range r.fetched {
			if _, configured := entities[norm]; !configured {
				delete(r.fetched, norm)
			}
		}
	}
	r.lastRefresh = time.Now()
	// Healthy when nothing is outstanding, or at least some keys are loaded.
	r.keysLoaded = len(r.fetchErrs) == 0 || len(r.keyHashes) > 0
	entityCount := len(r.keyHashes)
	totalKeys := r.countTotalKeys()
	r.mu.Unlock()

	if len(failed) == 0 {
		r.logger.Info("whitelist keys refreshed",
			"entities", entityCount,
			"total_keys", totalKeys)
	}
	return failed
}

// refreshEntity fetches one entity under its own timeout and publishes the
// outcome: fresh keys replace the cached set, a failure keeps whatever was
// cached (stale fallback) and records the error so Evaluate can tell "could
// not load keys" from "not trusted".
func (r *WhitelistRegistry) refreshEntity(ctx context.Context, norm, entity string) error {
	fctx, cancel := context.WithTimeout(ctx, r.entityTimeout)
	defer cancel()

	r.mu.RLock()
	src, gen, cfgErr := r.jwksURIs[norm], r.sourceGen[norm], r.jwksURIErrs[norm]
	current := r.configured(norm, entity)
	r.mu.RUnlock()
	if !current {
		// The configuration changed while this refresh was queued.
		return nil
	}

	var (
		keys  []crypto.PublicKey
		stale bool
		err   error
	)
	if cfgErr != "" {
		err = errors.New(cfgErr)
	} else {
		keys, stale, err = r.fetchEntityKeys(fctx, entity, src)
	}
	if err != nil {
		r.logger.Warn("failed to fetch keys for entity",
			"entity", entity,
			"error", err)
		r.mu.Lock()
		if r.sourceGen[norm] != gen || !r.configured(norm, entity) {
			// The entry's JWKS URL changed, or the entry was removed, during
			// the fetch.
			r.mu.Unlock()
			return nil
		}
		r.fetchErrs[norm] = fetchFailure{msg: err.Error(), retryable: retryableFetchError(err)}
		old := len(r.keyHashes[norm])
		r.mu.Unlock()
		if old > 0 {
			r.logger.Info("preserving stale keys for entity",
				"entity", entity,
				"stale_key_count", old)
		}
		return err
	}

	keySet := make(map[string]bool)
	for _, key := range keys {
		fingerprint, err := KeyFingerprint(key)
		if err != nil {
			r.logger.Warn("failed to compute key fingerprint",
				"entity", entity,
				"error", err)
			continue
		}
		keySet[fingerprint] = true
	}

	r.mu.Lock()
	if r.sourceGen[norm] != gen || !r.configured(norm, entity) {
		// The entry's JWKS URL changed, or the entry was removed, during the
		// fetch.
		r.mu.Unlock()
		return nil
	}
	delete(r.fetchErrs, norm)
	r.fetched[norm] = true
	if len(keySet) > 0 {
		r.keyHashes[norm] = keySet
	} else {
		delete(r.keyHashes, norm)
	}
	r.mu.Unlock()

	if len(keySet) > 0 {
		if stale {
			r.logger.Info("using stale-cached keys for entity",
				"entity", entity,
				"key_count", len(keySet))
		} else {
			r.logger.Info("loaded fresh keys for entity",
				"entity", entity,
				"key_count", len(keySet))
		}
	}
	return nil
}

// configured reports whether entity is still a fetchable list entry with the
// cache key norm. The caller holds r.mu.
func (r *WhitelistRegistry) configured(norm, entity string) bool {
	for _, entries := range r.resolvedLists {
		for _, entry := range entries {
			if entry == entity && entryKey(entry) == norm && r.fetchable(entry) {
				return true
			}
		}
	}
	return false
}

// retryableFetchError reports whether a failed fetch is worth retrying soon:
// a transport error, a 5xx response or a timeout can clear on its own (the
// issuer is restarting, DNS is not warm yet); a 4xx response or an unparsable
// body will not.
func retryableFetchError(err error) bool {
	var tf *transientFailure
	return errors.As(err, &tf) || resilience.IsRetryable(err) || errors.Is(err, context.DeadlineExceeded)
}

// transientFailure marks an error as transient inside an error chain whose
// first match for the usual typed errors (a later 404) would say otherwise.
type transientFailure struct{ err error }

func (t *transientFailure) Error() string { return t.err.Error() }
func (t *transientFailure) Unwrap() error { return t.err }

// retryTargets returns the entities whose last fetch failed in a way that may
// clear by itself (normalized id -> configured id).
func (r *WhitelistRegistry) retryTargets() map[string]string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	targets := make(map[string]string)
	for norm, f := range r.fetchErrs {
		if !f.retryable {
			continue
		}
		for _, entries := range r.resolvedLists {
			for _, entry := range entries {
				if r.fetchable(entry) && entryKey(entry) == norm {
					targets[norm] = entry
				}
			}
		}
	}
	return targets
}

// startRetry re-fetches the entities that failed transiently, on a short
// backoff (retryBackoff), instead of leaving them closed until the next
// periodic refresh. At most one retry sequence runs at a time; it stops when
// nothing is left to retry, the backoff is exhausted, or Close is called.
func (r *WhitelistRegistry) startRetry(stopCh <-chan struct{}) {
	if len(r.retryBackoff) == 0 || len(r.retryTargets()) == 0 {
		return
	}
	if !r.retrying.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer r.retrying.Store(false)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go func() {
			select {
			case <-stopCh:
				cancel()
			case <-ctx.Done():
			}
		}()
		for _, delay := range r.retryBackoff {
			timer := time.NewTimer(delay)
			select {
			case <-stopCh:
				timer.Stop()
				return
			case <-timer.C:
			}
			targets := r.retryTargets()
			if len(targets) == 0 {
				return
			}
			r.logger.Info("retrying failed JWKS fetches", "entities", len(targets))
			r.refreshEntities(ctx, targets, false)
		}
	}()
}

// countTotalKeys returns the total number of cached key fingerprints.
func (r *WhitelistRegistry) countTotalKeys() int {
	count := 0
	for _, keys := range r.keyHashes {
		count += len(keys)
	}
	return count
}

// fetchEntityKeys fetches JWKS from an entity's endpoint. A jwksURI (the
// entry's jwks_uris source, read by the caller with its generation) is
// fetched directly.
// When JWKSEndpointPattern is explicitly configured, it is used directly.
// Otherwise, standard metadata discovery is attempted first:
//  1. SD-JWT VC §5.3 JWT VC Issuer Metadata (.well-known/jwt-vc-issuer) — supports inline JWKS
//  2. RFC 8414 OAuth AS Metadata (.well-known/oauth-authorization-server)
//  3. OIDC Discovery (.well-known/openid-configuration)
//  4. OpenID4VCI Metadata (.well-known/openid-credential-issuer)
//
// Falls back to {entity}/.well-known/jwks.json if discovery yields nothing.
func (r *WhitelistRegistry) fetchEntityKeys(ctx context.Context, entity, jwksURI string) ([]crypto.PublicKey, bool, error) {
	if jwksURI != "" {
		return r.fetchJWKSFromURL(ctx, jwksURI)
	}
	if r.config.JWKSEndpointPattern != "" {
		// Explicit pattern configured — use it directly (backward compat)
		return r.fetchJWKSFromURL(ctx, r.buildJWKSURL(entity))
	}

	// 1. Try SD-JWT VC §5.3 (.well-known/jwt-vc-issuer) — may return inline JWKS
	keys, stale, err := r.tryJWTVCIssuerMetadata(ctx, entity)
	if err == nil {
		r.logger.Info("discovered keys via jwt-vc-issuer metadata",
			"entity", entity,
			"discovery_endpoint", buildWellKnownURL(entity, "jwt-vc-issuer"),
			"key_count", len(keys), "stale", stale)
		return keys, stale, nil
	}
	r.logger.Debug("jwt-vc-issuer discovery failed", "entity", entity, "error", err)

	// A discovery step that failed transiently (transport error, 5xx) must not
	// be hidden by a later step's 404: the entity may simply not be up yet.
	var transient error
	if retryableFetchError(err) {
		transient = err
	}

	// 2-4. Try metadata endpoints that expose jwks_uri
	discovered, dErr := r.discoverJWKSURI(ctx, entity)
	if discovered != "" {
		return r.fetchJWKSFromURL(ctx, discovered)
	}
	if transient == nil {
		transient = dErr
	}

	// 5. Fallback to default well-known endpoint
	fallbackURL := r.buildJWKSURL(entity)
	r.logger.Debug("metadata discovery failed, falling back to default",
		"entity", entity, "fallback_url", fallbackURL)
	keys, stale, err = r.fetchJWKSFromURL(ctx, fallbackURL)
	if err != nil && transient != nil && !retryableFetchError(err) {
		err = fmt.Errorf("%w; an earlier discovery step failed transiently: %w", err, &transientFailure{transient})
	}
	return keys, stale, err
}

// parseJWKSPublicKeys parses a JWKS JSON body into public keys.
func parseJWKSPublicKeys(body []byte) ([]crypto.PublicKey, error) {
	var jwks map[string]interface{}
	if err := json.Unmarshal(body, &jwks); err != nil {
		return nil, fmt.Errorf("parsing JWKS: %w", err)
	}
	return ExtractPublicKeysFromJWKS(jwks)
}

// fetchJWKSFromURL fetches and parses a JWKS from the given URL, using the
// resilience fetcher for retry and stale-cache fallback.
// Returns the parsed keys, whether the result was stale (from cache), and any error.
func (r *WhitelistRegistry) fetchJWKSFromURL(ctx context.Context, jwksURL string) ([]crypto.PublicKey, bool, error) {
	// Validate URL scheme
	if !r.config.AllowHTTP && !strings.HasPrefix(jwksURL, "https://") {
		return nil, false, fmt.Errorf("HTTPS required for JWKS fetch (got %s)", jwksURL)
	}

	result, stale, err := r.jwksFetcher.Fetch(ctx, jwksURL)
	if err != nil {
		return nil, false, fmt.Errorf("fetching JWKS from %s: %w", jwksURL, err)
	}
	return result, stale, nil
}

// statusError describes a non-200 discovery response. A 5xx is returned as a
// resilience.HTTPStatusError (wrapped, keeping the message) so a transient
// failure is recognisable later; other statuses stay plain errors.
func statusError(what, url string, code int) error {
	msg := fmt.Errorf("%s returned status %d", what, code)
	if code >= http.StatusInternalServerError {
		return fmt.Errorf("%w: %w", msg, &resilience.HTTPStatusError{StatusCode: code, URL: url})
	}
	return msg
}

// tryJWTVCIssuerMetadata attempts SD-JWT VC §5.3 JWT VC Issuer Metadata discovery.
// The well-known URL is constructed per RFC 8615: the well-known string is inserted
// between the host component and the path component of the entity URL.
// The metadata may contain inline "jwks" or a "jwks_uri" reference.
func (r *WhitelistRegistry) tryJWTVCIssuerMetadata(ctx context.Context, entity string) ([]crypto.PublicKey, bool, error) {
	metadataURL := buildWellKnownURL(entity, "jwt-vc-issuer")

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, metadataURL, nil)
	if err != nil {
		return nil, false, fmt.Errorf("creating request: %w", err)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := r.httpClient.Do(req)
	if err != nil {
		return nil, false, &resilience.TransportError{Err: fmt.Errorf("fetching jwt-vc-issuer metadata: %w", err)}
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, false, statusError("jwt-vc-issuer metadata", metadataURL, resp.StatusCode)
	}

	body, err := registry.ReadLimitedBody(resp.Body)
	if err != nil {
		return nil, false, fmt.Errorf("reading jwt-vc-issuer metadata: %w", err)
	}

	var metadata struct {
		Issuer  string                 `json:"issuer"`
		JWKSURI string                 `json:"jwks_uri,omitempty"`
		JWKS    map[string]interface{} `json:"jwks,omitempty"`
	}
	if err := json.Unmarshal(body, &metadata); err != nil {
		return nil, false, fmt.Errorf("parsing jwt-vc-issuer metadata: %w", err)
	}

	// Prefer inline JWKS if present
	if metadata.JWKS != nil {
		keys, err := ExtractPublicKeysFromJWKS(metadata.JWKS)
		return keys, false, err
	}

	// Fall back to jwks_uri
	if metadata.JWKSURI != "" {
		if !r.config.AllowHTTP && !strings.HasPrefix(metadata.JWKSURI, "https://") {
			return nil, false, fmt.Errorf("jwks_uri must use HTTPS: %s", metadata.JWKSURI)
		}
		return r.fetchJWKSFromURL(ctx, metadata.JWKSURI)
	}

	return nil, false, fmt.Errorf("jwt-vc-issuer metadata has neither jwks nor jwks_uri")
}

// discoverJWKSURI attempts to discover the JWKS URI for an entity using standard
// metadata discovery endpoints. It tries, in order:
//  1. RFC 8414 OAuth Authorization Server Metadata (.well-known/oauth-authorization-server)
//  2. OpenID Connect Discovery (.well-known/openid-configuration)
//  3. OpenID4VCI Credential Issuer Metadata (.well-known/openid-credential-issuer)
//
// Returns the discovered jwks_uri, or empty string if all attempts fail.
func (r *WhitelistRegistry) discoverJWKSURI(ctx context.Context, entity string) (string, error) {
	entity = strings.TrimSuffix(entity, "/")

	discoveryEndpoints := []string{
		entity + "/.well-known/oauth-authorization-server",
		entity + "/.well-known/openid-configuration",
		entity + "/.well-known/openid-credential-issuer",
	}

	// transient is the first failure that may clear by itself, so the caller can
	// tell "not there" (404) from "not up yet" (transport error, 5xx).
	var transient error
	for _, endpoint := range discoveryEndpoints {
		jwksURI, err := r.fetchMetadataJWKSURI(ctx, endpoint)
		if err != nil {
			r.logger.Debug("metadata discovery attempt failed",
				"endpoint", endpoint,
				"error", err)
			if transient == nil && retryableFetchError(err) {
				transient = err
			}
			continue
		}
		if jwksURI != "" {
			r.logger.Info("discovered JWKS URI via metadata",
				"entity", entity,
				"discovery_endpoint", endpoint,
				"jwks_uri", jwksURI)
			return jwksURI, nil
		}
	}

	return "", transient
}

// fetchMetadataJWKSURI fetches a metadata document and extracts the jwks_uri field.
func (r *WhitelistRegistry) fetchMetadataJWKSURI(ctx context.Context, metadataURL string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, metadataURL, nil)
	if err != nil {
		return "", fmt.Errorf("creating request: %w", err)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := r.httpClient.Do(req)
	if err != nil {
		return "", &resilience.TransportError{Err: fmt.Errorf("fetching metadata: %w", err)}
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return "", statusError("metadata fetch", metadataURL, resp.StatusCode)
	}

	body, err := registry.ReadLimitedBody(resp.Body)
	if err != nil {
		return "", fmt.Errorf("reading metadata: %w", err)
	}

	var metadata struct {
		JWKSURI string `json:"jwks_uri"`
	}
	if err := json.Unmarshal(body, &metadata); err != nil {
		return "", fmt.Errorf("parsing metadata: %w", err)
	}

	if metadata.JWKSURI == "" {
		return "", fmt.Errorf("no jwks_uri in metadata document at %s", metadataURL)
	}

	// Validate that jwks_uri uses HTTPS (unless AllowHTTP is set)
	if !r.config.AllowHTTP && !strings.HasPrefix(metadata.JWKSURI, "https://") {
		return "", fmt.Errorf("jwks_uri must use HTTPS: %s", metadata.JWKSURI)
	}

	return metadata.JWKSURI, nil
}

// buildWellKnownURL constructs a well-known URL per RFC 8615 §3.
// The well-known suffix is inserted between the host and path components of the entity URL.
// For example, with suffix "jwt-vc-issuer":
//
//	https://example.com           → https://example.com/.well-known/jwt-vc-issuer
//	https://example.com/tenant/1  → https://example.com/.well-known/jwt-vc-issuer/tenant/1
func buildWellKnownURL(entity, suffix string) string {
	entity = strings.TrimSuffix(entity, "/")

	parsed, err := url.Parse(entity)
	if err != nil || parsed.Host == "" {
		// Best-effort fallback: just append
		return entity + "/.well-known/" + suffix
	}

	path := strings.TrimPrefix(parsed.Path, "/")
	base := parsed.Scheme + "://" + parsed.Host

	if path == "" {
		return base + "/.well-known/" + suffix
	}
	return base + "/.well-known/" + suffix + "/" + path
}

// buildJWKSURL constructs the JWKS URL for an entity.
func (r *WhitelistRegistry) buildJWKSURL(entity string) string {
	pattern := r.config.JWKSEndpointPattern
	if pattern == "" {
		pattern = "{entity}/.well-known/jwks.json"
	}

	// Ensure entity has no trailing slash
	entity = strings.TrimSuffix(entity, "/")

	// Replace placeholder
	return strings.ReplaceAll(pattern, "{entity}", entity)
}

// --- Runtime configuration methods ---

// GetConfig returns a copy of the current configuration.
func (r *WhitelistRegistry) GetConfig() WhitelistConfig {
	r.mu.RLock()
	defer r.mu.RUnlock()

	return WhitelistConfig{
		Issuers:         append([]string{}, r.config.Issuers...),
		Verifiers:       append([]string{}, r.config.Verifiers...),
		TrustedSubjects: append([]string{}, r.config.TrustedSubjects...),
	}
}

// SetConfig replaces the entire configuration.
func (r *WhitelistRegistry) SetConfig(cfg WhitelistConfig) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.config = cfg
	r.resolveConfig()
}

// AddIssuer adds an issuer to the whitelist (legacy issuers list).
func (r *WhitelistRegistry) AddIssuer(issuer string) {
	r.mu.Lock()
	defer r.mu.Unlock()

	// Avoid duplicates
	for _, existing := range r.config.Issuers {
		if existing == issuer {
			return
		}
	}
	r.config.Issuers = append(r.config.Issuers, issuer)
	r.resolveConfig()
}

// RemoveIssuer removes an issuer from the whitelist (legacy issuers list).
func (r *WhitelistRegistry) RemoveIssuer(issuer string) {
	r.mu.Lock()
	defer r.mu.Unlock()

	for i, existing := range r.config.Issuers {
		if existing == issuer {
			r.config.Issuers = append(r.config.Issuers[:i], r.config.Issuers[i+1:]...)
			r.resolveConfig()
			return
		}
	}
}

// AddVerifier adds a verifier to the whitelist (legacy verifiers list).
func (r *WhitelistRegistry) AddVerifier(verifier string) {
	r.mu.Lock()
	defer r.mu.Unlock()

	// Avoid duplicates
	for _, existing := range r.config.Verifiers {
		if existing == verifier {
			return
		}
	}
	r.config.Verifiers = append(r.config.Verifiers, verifier)
	r.resolveConfig()
}

// RemoveVerifier removes a verifier from the whitelist (legacy verifiers list).
func (r *WhitelistRegistry) RemoveVerifier(verifier string) {
	r.mu.Lock()
	defer r.mu.Unlock()

	for i, existing := range r.config.Verifiers {
		if existing == verifier {
			r.config.Verifiers = append(r.config.Verifiers[:i], r.config.Verifiers[i+1:]...)
			r.resolveConfig()
			return
		}
	}
}

// Compile-time check that WhitelistRegistry implements TrustRegistry
var _ registry.TrustRegistry = (*WhitelistRegistry)(nil)

// checkRevocation runs CheckPathRevocation with r.mu released: the check
// may fetch CRLs and OCSP responses, and a read lock held through it would
// stall a refresh and, behind the waiting refresh, every other evaluation. Callers hold r.mu.RLock, which is held again on return.
func (r *WhitelistRegistry) checkRevocation(ctx context.Context, chains [][]*x509.Certificate) registry.PathRevocation {
	settings := r.revocation
	r.mu.RUnlock()
	defer r.mu.RLock()
	return registry.CheckPathRevocation(ctx, settings, chains)
}
