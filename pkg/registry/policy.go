// Package registry provides trust registry management.
// This file defines policy types for action-based routing.
package registry

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/sirosfoundation/go-trust/pkg/authzen"
)

// maxWarnedUnknownActions bounds the warning-deduplication set. action.name is
// client-controlled, so the set must not grow with attacker-chosen values; once
// full, further unknown names are not individually warned about.
const maxWarnedUnknownActions = 256

// Policy defines a trust evaluation policy that can be selected via action.name.
// Policies allow server-side configuration of trust requirements without
// clients needing to know about underlying trust infrastructure.
type Policy struct {
	// Name is the policy identifier. It is also the action.name the policy
	// answers for, unless Action says otherwise.
	Name string `json:"name" yaml:"name"`

	// Action is the action.name this policy answers for. Empty means Name, so
	// a policy keyed by its action needs no Action.
	Action string `json:"action,omitempty" yaml:"action,omitempty"`

	// CredentialTypes are the credential types (SD-JWT VC vct values and mdoc
	// doctypes alike) this policy covers for its action. A request naming one
	// of them in credential_types (a string or a list) or doc_type (a string)
	// is judged by this policy.
	// Empty makes the policy the catch-all for its action: it judges requests
	// that name no credential type, or none that a typed policy covers.
	CredentialTypes []string `json:"credential_types,omitempty" yaml:"credential_types,omitempty"`

	// Description provides human-readable documentation
	Description string `json:"description,omitempty" yaml:"description,omitempty"`

	// Registries limits evaluation to specific registry names.
	// If empty, all registries are considered.
	Registries []string `json:"registries,omitempty" yaml:"registries,omitempty"`

	// Constraints contains registry-agnostic constraints
	Constraints PolicyConstraints `json:"constraints,omitempty" yaml:"constraints,omitempty"`

	// OIDFed contains OpenID Federation-specific constraints
	OIDFed *OIDFedPolicyConstraints `json:"oidfed,omitempty" yaml:"oidfed,omitempty"`

	// ETSI contains ETSI TSL-specific constraints
	ETSI *ETSIPolicyConstraints `json:"etsi,omitempty" yaml:"etsi,omitempty"`

	// DID contains DID method-specific constraints (did:web, did:webvh)
	DID *DIDPolicyConstraints `json:"did,omitempty" yaml:"did,omitempty"`

	// MDOCIACA contains mDOC IACA-specific constraints
	MDOCIACA *MDOCIACAPolicyConstraints `json:"mdociaca,omitempty" yaml:"mdociaca,omitempty"`

	// FIDOMDS3 contains FIDO Alliance MDS3-specific constraints
	FIDOMDS3 *FIDOMDS3PolicyConstraints `json:"fidomds3,omitempty" yaml:"fidomds3,omitempty"`

	// EMRTD contains eMRTD document-signer registry constraints
	EMRTD *EMRTDPolicyConstraints `json:"emrtd,omitempty" yaml:"emrtd,omitempty"`

	// LoTE contains LoTE registry constraints
	LoTE *LoTEPolicyConstraints `json:"lote,omitempty" yaml:"lote,omitempty"`

	// Whitelist contains whitelist registry constraints
	Whitelist *WhitelistPolicyConstraints `json:"whitelist,omitempty" yaml:"whitelist,omitempty"`
}

// LoTEPolicyConstraints scopes the LoTE registry for requests this policy
// judges.
type LoTEPolicyConstraints struct {
	// SchemeTypes are the LoTE types whose entities may act for requests this
	// policy judges. When set, they replace the registry's role_scheme_types
	// lookup by action name, and they count as a role for require_role.
	SchemeTypes []string `json:"scheme_types,omitempty" yaml:"scheme_types,omitempty"`
}

// WhitelistPolicyConstraints scopes the whitelist registry for requests this
// policy judges.
type WhitelistPolicyConstraints struct {
	// Lists are the whitelist lists a subject must be on for requests this
	// policy judges. When set, they replace the registry's action-to-list
	// lookup, and the trusted_subjects list counts only if it is named.
	Lists []string `json:"lists,omitempty" yaml:"lists,omitempty"`
}

// Request context keys through which a policy scopes registries. They are
// server-controlled: sanitizeRequestContext removes them from client input.
const (
	// LoTESchemeTypesContextKey carries LoTEPolicyConstraints.SchemeTypes.
	LoTESchemeTypesContextKey = "_lote_scheme_types"
	// WhitelistListsContextKey carries WhitelistPolicyConstraints.Lists.
	WhitelistListsContextKey = "_whitelist_lists"
)

// PolicyStrings returns the []string a policy stored in req.Context under
// key, or nil.
func PolicyStrings(req *authzen.EvaluationRequest, key string) []string {
	if req == nil || req.Context == nil {
		return nil
	}
	v, _ := req.Context[key].([]string)
	return v
}

// PolicyConstraints contains registry-agnostic trust constraints.
type PolicyConstraints struct {
	// AllowedKeyTypes restricts accepted resource types (e.g., ["jwk", "x5c"]).
	// If non-empty, requests with a resource.type not in this list are rejected.
	AllowedKeyTypes []string `json:"allowed_key_types,omitempty" yaml:"allowed_key_types,omitempty"`

	// RequireKeyBinding requires that key material actually be presented and
	// validated. When true, resolution-only requests (no resource.type or no
	// resource.key) are rejected rather than answered with resolved metadata.
	RequireKeyBinding bool `json:"require_key_binding,omitempty" yaml:"require_key_binding,omitempty"`

	// ReturnVerifierIDs lists the verifier identifier types to return in
	// response.Context.VerifierIDs (see authzen.SupportedVerifierIDTypes).
	// Empty (the default) returns none, so existing responses are unchanged.
	// Entries are emitted only for an allow decision whose identifier was
	// verified; unknown type names are rejected at config load.
	ReturnVerifierIDs []string `json:"return_verifier_ids,omitempty" yaml:"return_verifier_ids,omitempty"`

	// ReturnTrustAnchors lists the trust anchor list types (vical, rical) to
	// return in response.Context.TrustAnchors, for offline (proximity)
	// validation. Empty (the default) returns none. Only the VICAL and RICAL
	// registries produce them, only for an allow decision or a resolution-only
	// preload; unknown type names are rejected at config load.
	ReturnTrustAnchors []string `json:"return_trust_anchors,omitempty" yaml:"return_trust_anchors,omitempty"`
}

// Validate rejects unknown return_verifier_ids type names.
func (c PolicyConstraints) Validate() error {
	for _, t := range c.ReturnVerifierIDs {
		if !authzen.IsSupportedVerifierIDType(t) {
			return fmt.Errorf("return_verifier_ids: unknown verifier id type %q (supported: %s)",
				t, strings.Join(authzen.SupportedVerifierIDTypes(), ", "))
		}
	}
	for _, t := range c.ReturnTrustAnchors {
		if !authzen.IsSupportedTrustAnchorType(t) {
			return fmt.Errorf("return_trust_anchors: unknown trust anchor type %q (supported: %s)",
				t, strings.Join(authzen.SupportedTrustAnchorTypes(), ", "))
		}
	}
	return nil
}

// OIDFedPolicyConstraints contains OpenID Federation-specific constraints.
type OIDFedPolicyConstraints struct {
	// RequiredTrustMarks specifies trust mark types that MUST be present
	RequiredTrustMarks []string `json:"required_trust_marks,omitempty" yaml:"required_trust_marks,omitempty"`

	// EntityTypes filters by OpenID Federation entity types
	EntityTypes []string `json:"entity_types,omitempty" yaml:"entity_types,omitempty"`

	// MaxChainDepth limits trust chain resolution depth
	MaxChainDepth int `json:"max_chain_depth,omitempty" yaml:"max_chain_depth,omitempty"`

	// CredentialTypeTrustMarks maps credential type identifiers (VCT) to required trust marks.
	// When a request includes credential_types, the corresponding trust marks are added
	// to the required_trust_marks for validation.
	// Example: {"eu.europa.ec.eudi.pid.1": ["https://trust.eu/wallet/pid-issuer"]}
	CredentialTypeTrustMarks map[string][]string `json:"credential_type_trust_marks,omitempty" yaml:"credential_type_trust_marks,omitempty"`
}

// ETSIPolicyConstraints contains ETSI TSL-specific constraints.
//
// These are policy controls, not request data: they are set from server-side
// configuration and written into request.Context by the RegistryManager for
// registries to read. A client cannot supply them — RegistryManager.Evaluate
// strips every non-data key from an inbound request.Context.
type ETSIPolicyConstraints struct {
	// ServiceTypes filters by ETSI service type URIs
	ServiceTypes []string `json:"service_types,omitempty" yaml:"service_types,omitempty"`

	// ServiceStatuses filters by ETSI service status URIs
	ServiceStatuses []string `json:"service_statuses,omitempty" yaml:"service_statuses,omitempty"`

	// Countries filters by country codes (e.g., ["DE", "FR"])
	Countries []string `json:"countries,omitempty" yaml:"countries,omitempty"`

	// CredentialTypes specifies credential type identifiers (e.g., SD-JWT VCT values).
	// When specified, these values are included in the evaluation response for audit
	// purposes and may be used for filtering when supported by the registry
	// implementation (e.g., validated against TSL extensions or service metadata).
	CredentialTypes []string `json:"credential_types,omitempty" yaml:"credential_types,omitempty"`

	// RequiredCertPolicyOIDs specifies certificate policy OIDs that MUST appear
	// in the leaf certificate's Certificate Policies extension. Used to distinguish
	// access certificates (per ETSI TS 119 411-8) from generic TLS certificates.
	// If non-empty, the leaf certificate must contain at least one of these OIDs.
	RequiredCertPolicyOIDs []string `json:"required_cert_policy_oids,omitempty" yaml:"required_cert_policy_oids,omitempty"`

	// ExtractRPIdentity controls whether RP identity information (Subject DN,
	// SANs, serial number) is extracted from the leaf certificate and returned
	// in response.Context.TrustMetadata["rp_identity"]. Defaults to false.
	ExtractRPIdentity bool `json:"extract_rp_identity,omitempty" yaml:"extract_rp_identity,omitempty"`

	// AllowedAttributes lists attribute names the RP is entitled to request.
	// Used for over-request detection per TS 119 475. When both this and
	// requested_attributes are present, the enrichment pipeline compares them
	// and surfaces warnings (or rejects in strict mode).
	AllowedAttributes []string `json:"allowed_attributes,omitempty" yaml:"allowed_attributes,omitempty"`

	// StrictEntitlementCheck controls whether over-requesting attributes results
	// in rejection (true) or just warnings in the response (false). Defaults to false.
	StrictEntitlementCheck bool `json:"strict_entitlement_check,omitempty" yaml:"strict_entitlement_check,omitempty"`

	// AllowIntermediaries controls whether intermediary/broker presentation
	// requests are accepted. When true, the enrichment pipeline will check
	// for an intermediary certificate chain in request.Context["intermediary_x5c"]
	// and surface intermediary metadata in the response. Note: full intermediary
	// chain validation is not yet implemented — this currently controls whether
	// intermediary requests are allowed and metadata is surfaced.
	// Defaults to false (intermediary presentations rejected).
	AllowIntermediaries bool `json:"allow_intermediaries,omitempty" yaml:"allow_intermediaries,omitempty"`
}

// DIDPolicyConstraints contains DID method-specific constraints.
// These apply to both did:web and did:webvh registries.
type DIDPolicyConstraints struct {
	// AllowedDomains restricts DIDs to specific domains.
	// Supports wildcards: "*.example.com" matches "sub.example.com"
	// If empty, all domains are allowed.
	AllowedDomains []string `json:"allowed_domains,omitempty" yaml:"allowed_domains,omitempty"`

	// RequiredVerificationMethods requires the DID document to contain every
	// listed verification method type (exact, case-sensitive match on the
	// top-level verificationMethod[].type values). Enforced by the did:web,
	// did:webvh, did:jwks and generic DID registries; a DID that lacks any
	// listed type is denied.
	// E.g., ["Ed25519VerificationKey2020", "JsonWebKey2020"]
	RequiredVerificationMethods []string `json:"required_verification_methods,omitempty" yaml:"required_verification_methods,omitempty"`

	// RequiredServices requires specific service types in the DID document.
	// E.g., ["LinkedDomains", "CredentialRegistry"]
	RequiredServices []string `json:"required_services,omitempty" yaml:"required_services,omitempty"`

	// RequireVerifiableHistory (did:webvh only) requires valid verifiable history.
	// When true, DIDs without valid cryptographic history are rejected.
	RequireVerifiableHistory bool `json:"require_verifiable_history,omitempty" yaml:"require_verifiable_history,omitempty"`
}

// MDOCIACAPolicyConstraints contains mDOC IACA-specific constraints.
type MDOCIACAPolicyConstraints struct {
	// IssuerAllowlist restricts to specific credential issuers.
	// If empty, all issuers with valid IACAs are trusted.
	IssuerAllowlist []string `json:"issuer_allowlist,omitempty" yaml:"issuer_allowlist,omitempty"`

	// RequireIACAEndpoint requires the issuer to publish mdoc_iacas_uri.
	// When true, issuers without IACA endpoints are rejected.
	RequireIACAEndpoint bool `json:"require_iaca_endpoint,omitempty" yaml:"require_iaca_endpoint,omitempty"`
}

// EMRTDPolicyConstraints contains eMRTD document-signer constraints.
//
// By default the emrtd registry ignores the basicConstraints
// pathLenConstraint of CSCAs and link certificates (real CSCAs often carry
// pathLen=0 yet sign link certificates for their successors). These settings
// opt in to enforcing it. They are policy controls: clients cannot set them.
type EMRTDPolicyConstraints struct {
	// PathLenMode is "ignore" (default, also when empty) or "enforce".
	PathLenMode string `json:"path_len_mode,omitempty" yaml:"path_len_mode,omitempty"`

	// PathLenOverride, when set, replaces the pathLenConstraint of every
	// issuer on the path (CSCA and link certificates, including one with none)
	// and implies "enforce". Must be >= 0.
	PathLenOverride *int `json:"path_len_override,omitempty" yaml:"path_len_override,omitempty"`

	// CRLMode is "best-effort" (default, also when empty) or
	// "require-current". With "require-current" every issuing CA on the
	// path needs a verified, current CRL, otherwise the document signer is
	// denied as crl_unavailable or crl_stale.
	CRLMode string `json:"crl_mode,omitempty" yaml:"crl_mode,omitempty"`

	// CRLMaxAge, for "require-current", is the longest time since a CRL's
	// thisUpdate that still counts as current (a CRL past nextUpdate is never
	// current). Zero means only nextUpdate applies.
	CRLMaxAge time.Duration `json:"crl_max_age,omitempty" yaml:"crl_max_age,omitempty"`

	// CRLCountries limits "require-current" to these issuing states
	// (ISO 3166-1 alpha-3, upper case). Empty means every state.
	CRLCountries []string `json:"crl_countries,omitempty" yaml:"crl_countries,omitempty"`

	// CRLExemptCountries are states for which "require-current" is not
	// applied, for example states that publish no CRL.
	CRLExemptCountries []string `json:"crl_exempt_countries,omitempty" yaml:"crl_exempt_countries,omitempty"`
}

// Validate rejects unknown modes, a negative override, and an explicit
// "ignore" combined with an override (which would be contradictory).
func (c *EMRTDPolicyConstraints) Validate() error {
	if c == nil {
		return nil
	}
	switch c.PathLenMode {
	case "", "ignore", "enforce":
	default:
		return fmt.Errorf("emrtd.path_len_mode %q is invalid: must be \"ignore\" or \"enforce\"", c.PathLenMode)
	}
	if c.PathLenOverride != nil {
		if *c.PathLenOverride < 0 {
			return fmt.Errorf("emrtd.path_len_override must be >= 0, got %d", *c.PathLenOverride)
		}
		if c.PathLenMode == "ignore" {
			return fmt.Errorf("emrtd.path_len_override implies enforcement and conflicts with path_len_mode \"ignore\"")
		}
	}
	return ValidateEMRTDCRL(c.CRLMode, c.CRLMaxAge, c.CRLCountries, c.CRLExemptCountries)
}

// ValidateEMRTDCRL checks the eMRTD CRL settings shared by the policy and
// config layers: the mode must be known, the other CRL settings need
// "require-current", the max age must not be negative, and the country lists
// must hold upper-case alpha-3 shaped codes without overlap.
func ValidateEMRTDCRL(mode string, maxAge time.Duration, countries, exempt []string) error {
	switch mode {
	case "", "best-effort", "require-current":
	default:
		return fmt.Errorf("emrtd.crl_mode %q is invalid: must be \"best-effort\" or \"require-current\"", mode)
	}
	if maxAge < 0 {
		return fmt.Errorf("emrtd.crl_max_age must be >= 0, got %s", maxAge)
	}
	if mode != "require-current" && (maxAge != 0 || len(countries) > 0 || len(exempt) > 0) {
		return fmt.Errorf("emrtd.crl_max_age, crl_countries and crl_exempt_countries need crl_mode \"require-current\"")
	}
	in := map[string]bool{}
	for _, c := range countries {
		if !isAlpha3Shape(c) {
			return fmt.Errorf("emrtd.crl_countries: %q is not an upper-case alpha-3 code", c)
		}
		in[c] = true
	}
	for _, c := range exempt {
		if !isAlpha3Shape(c) {
			return fmt.Errorf("emrtd.crl_exempt_countries: %q is not an upper-case alpha-3 code", c)
		}
		if in[c] {
			return fmt.Errorf("emrtd.crl_countries and crl_exempt_countries both list %q", c)
		}
	}
	return nil
}

func isAlpha3Shape(s string) bool {
	if len(s) != 3 {
		return false
	}
	for i := 0; i < 3; i++ {
		if s[i] < 'A' || s[i] > 'Z' {
			return false
		}
	}
	return true
}

// FIDOMDS3PolicyConstraints contains FIDO Alliance MDS3-specific constraints,
// applied on top of (never instead of) the registry's own MDS3 status-report
// and x5c chain verification.
//
// If AllowedAAGUIDs is non-empty, only those AAGUIDs are trusted regardless
// of MDS3 certification status ("allowlist_only" semantics). Otherwise, if
// BlockedAAGUIDs is non-empty, all MDS3-certified AAGUIDs are trusted except
// those listed ("allow_except_blocklist" semantics). If both are non-empty,
// AllowedAAGUIDs takes precedence and BlockedAAGUIDs is ignored. If neither
// is set — including when no policy matches the request's action at all —
// behavior is unchanged: MDS3 status/chain verification only.
type FIDOMDS3PolicyConstraints struct {
	// AllowedAAGUIDs restricts trust to specific AAGUIDs, regardless of MDS3
	// certification status. If empty, this constraint has no effect.
	AllowedAAGUIDs []string `json:"allowed_aaguids,omitempty" yaml:"allowed_aaguids,omitempty"`

	// BlockedAAGUIDs denies specific AAGUIDs even if MDS3 certifies them.
	// Only applied when AllowedAAGUIDs is empty.
	BlockedAAGUIDs []string `json:"blocked_aaguids,omitempty" yaml:"blocked_aaguids,omitempty"`
}

// ActionName returns the action.name the policy answers for.
func (p *Policy) ActionName() string {
	if p.Action != "" {
		return p.Action
	}
	return p.Name
}

// actionPolicies are the policies that answer for one action.
type actionPolicies struct {
	// catchAll is the policy that declares no credential types, if any.
	catchAll *Policy
	// byType maps each declared credential type to the policy declaring it.
	byType map[string]*Policy
}

// PolicyResolution says how a request's policy was found, or why none was.
type PolicyResolution int

const (
	// PolicyMatched: a policy answers for the action (and, when the request
	// names credential types, covers them), or the action is empty and the
	// default policy applies.
	PolicyMatched PolicyResolution = iota
	// PolicyActionUnknown: no policy answers for the action. Policy is the
	// default policy; fail_closed_on_unknown_action decides whether it is used.
	PolicyActionUnknown
	// PolicyNoneForCredentialTypes: policies answer for the action, but none
	// covers the request's credential types and none is a catch-all. The
	// request is denied: judging it by another type's policy would apply
	// anchors chosen for other credentials.
	PolicyNoneForCredentialTypes
	// PolicyCredentialTypesConflict: the request's credential types are
	// covered by more than one policy for the action. The request is denied.
	PolicyCredentialTypesConflict
)

// SelectedCredentialTypesContextKey carries PolicyContext.SelectedTypes to
// registries, which may require the presented key to be authorised for one
// of them (VICAL does, when the request names no doc_type). Server-controlled:
// sanitizeRequestContext removes it from client input.
const SelectedCredentialTypesContextKey = "_selected_credential_types"

// PolicyManager manages trust policies and routes requests based on
// action.name and the request's credential types.
type PolicyManager struct {
	policies       map[string]*Policy
	policyActions  map[string]string          // policy name -> action indexed for it
	actions        map[string]*actionPolicies // action name -> its policies
	defaultPolicy  *Policy
	registryFilter map[string][]string // policy name -> allowed registry names

	// failClosedOnUnknownAction makes IsUnknownAction-matching requests be
	// denied rather than judged by the default policy.
	failClosedOnUnknownAction bool
	// warnedUnknown records unknown action names already reported, so the
	// warning is emitted once per name rather than once per request. Bounded
	// by maxWarnedUnknownActions.
	warnedMu      sync.Mutex
	warnedUnknown map[string]struct{}
}

// SetFailClosedOnUnknownAction controls what happens when a request names an
// action with no registered policy. When true (the default) the request is
// denied; when false the default policy applies.
func (pm *PolicyManager) SetFailClosedOnUnknownAction(v bool) {
	pm.failClosedOnUnknownAction = v
}

// FailClosedOnUnknownAction reports whether unknown action names are denied.
func (pm *PolicyManager) FailClosedOnUnknownAction() bool {
	return pm.failClosedOnUnknownAction
}

// IsUnknownAction reports whether actionName is non-empty and no registered
// policy answers for it.
func (pm *PolicyManager) IsUnknownAction(actionName string) bool {
	if actionName == "" {
		return false
	}
	_, ok := pm.actions[actionName]
	return !ok
}

// firstUnknownWarning returns true only the first time it is called for
// actionName, and never once the bounded set is full.
func (pm *PolicyManager) firstUnknownWarning(actionName string) bool {
	pm.warnedMu.Lock()
	defer pm.warnedMu.Unlock()
	if _, seen := pm.warnedUnknown[actionName]; seen {
		return false
	}
	if len(pm.warnedUnknown) >= maxWarnedUnknownActions {
		return false
	}
	if pm.warnedUnknown == nil {
		pm.warnedUnknown = make(map[string]struct{})
	}
	pm.warnedUnknown[actionName] = struct{}{}
	return true
}

// NewPolicyManager creates a new PolicyManager.
func NewPolicyManager() *PolicyManager {
	return &PolicyManager{
		policies:       make(map[string]*Policy),
		policyActions:  make(map[string]string),
		actions:        make(map[string]*actionPolicies),
		registryFilter: make(map[string][]string),
		// Fail closed by default: an action with no policy is a configuration
		// error, and judging it by the default policy applies constraints the
		// operator never chose for it. Callers that want the fallback ask for
		// it with SetFailClosedOnUnknownAction(false).
		failClosedOnUnknownAction: true,
	}
}

// RegisterPolicy adds a policy to the manager, replacing one of the same name.
// A policy is not registered, and the error is returned, when its constraints
// fail validation (an unknown return_verifier_ids type), when it lists an
// empty or repeated credential type, or when it would make the policy for a
// request ambiguous: a credential type another policy already covers for the
// same action, or a second catch-all for an action.
func (pm *PolicyManager) RegisterPolicy(policy *Policy) error {
	if err := policy.Constraints.Validate(); err != nil {
		return fmt.Errorf("policy %q: %w", policy.Name, err)
	}
	if err := ValidatePolicyCredentialTypes(policy.CredentialTypes); err != nil {
		return fmt.Errorf("policy %q: %w", policy.Name, err)
	}
	if err := validatePolicyScoping(policy); err != nil {
		return fmt.Errorf("policy %q: %w", policy.Name, err)
	}
	action := policy.ActionName()
	types := append([]string(nil), policy.CredentialTypes...)
	if ap := pm.actions[action]; ap != nil {
		if len(policy.CredentialTypes) == 0 {
			if ap.catchAll != nil && ap.catchAll.Name != policy.Name {
				return fmt.Errorf("policies %q and %q both answer for action %q without credential_types; "+
					"at most one policy per action may leave credential_types empty", ap.catchAll.Name, policy.Name, action)
			}
		}
		for _, t := range policy.CredentialTypes {
			if other := ap.byType[t]; other != nil && other.Name != policy.Name {
				return fmt.Errorf("policies %q and %q both cover credential type %q for action %q",
					other.Name, policy.Name, t, action)
			}
		}
	}

	pm.unindex(policy.Name)
	pm.policies[policy.Name] = policy
	if len(policy.Registries) > 0 {
		pm.registryFilter[policy.Name] = policy.Registries
	}
	pm.policyActions[policy.Name] = action
	ap := pm.actions[action]
	if ap == nil {
		ap = &actionPolicies{byType: make(map[string]*Policy)}
		pm.actions[action] = ap
	}
	if len(types) == 0 {
		ap.catchAll = policy
	}
	for _, t := range types {
		ap.byType[t] = policy
	}
	return nil
}

// unindex removes the policy registered under name, if any. It uses the
// action recorded at registration: the Policy may have been changed since.
func (pm *PolicyManager) unindex(name string) {
	old, ok := pm.policies[name]
	if !ok {
		return
	}
	action := pm.policyActions[name]
	delete(pm.policies, name)
	delete(pm.policyActions, name)
	delete(pm.registryFilter, name)
	ap := pm.actions[action]
	if ap == nil {
		return
	}
	if ap.catchAll == old {
		ap.catchAll = nil
	}
	for t, p := range ap.byType {
		if p == old {
			delete(ap.byType, t)
		}
	}
	if ap.catchAll == nil && len(ap.byType) == 0 {
		delete(pm.actions, action)
	}
}

// hasTypedPolicies reports whether any policy for action declares
// credential types.
func (pm *PolicyManager) hasTypedPolicies(action string) bool {
	ap := pm.actions[action]
	return ap != nil && len(ap.byType) > 0
}

// DeclaredActions returns the action names policies answer for, sorted.
func (pm *PolicyManager) DeclaredActions() []string {
	out := make([]string, 0, len(pm.actions))
	for a := range pm.actions {
		out = append(out, a)
	}
	sort.Strings(out)
	return out
}

// validatePolicyScoping rejects an empty LoTE or whitelist block, or an empty
// entry in one. An empty block would scope nothing, so the registry would
// fall back to its action-name scoping: a restriction written down but not
// applied.
func validatePolicyScoping(policy *Policy) error {
	check := func(setting string, entries []string) error {
		if len(entries) == 0 {
			return fmt.Errorf("%s is empty; remove it or name at least one", setting)
		}
		for _, e := range entries {
			if strings.TrimSpace(e) == "" {
				return fmt.Errorf("%s has an empty entry", setting)
			}
		}
		return nil
	}
	if policy.LoTE != nil {
		if err := check("lote.scheme_types", policy.LoTE.SchemeTypes); err != nil {
			return err
		}
	}
	if policy.Whitelist != nil {
		if err := check("whitelist.lists", policy.Whitelist.Lists); err != nil {
			return err
		}
	}
	return nil
}

// ValidatePolicyCredentialTypes rejects an empty or repeated credential type
// in a policy's credential_types.
func ValidatePolicyCredentialTypes(types []string) error {
	seen := make(map[string]bool, len(types))
	for _, t := range types {
		if strings.TrimSpace(t) == "" {
			return fmt.Errorf("credential_types has an empty entry")
		}
		if seen[t] {
			return fmt.Errorf("credential_types lists %q twice", t)
		}
		seen[t] = true
	}
	return nil
}

// ResolvePolicy returns the policy that judges a request naming action and
// credentialTypes, and how it was found:
//
//   - An empty action gets the default policy.
//   - Among the policies answering for the action, the one covering one of
//     the request's credential types is chosen. If the types are covered by
//     more than one policy, the result is PolicyCredentialTypesConflict.
//   - Otherwise the action's catch-all (the policy without credential_types)
//     applies, also to a request that names no credential type: such a
//     request never falls into a type-scoped policy.
//   - With no catch-all, the result is PolicyNoneForCredentialTypes.
//   - An action no policy answers for gives PolicyActionUnknown with the
//     default policy.
func (pm *PolicyManager) ResolvePolicy(action string, credentialTypes []string) (*Policy, PolicyResolution) {
	if action == "" {
		return pm.defaultPolicy, PolicyMatched
	}
	ap, ok := pm.actions[action]
	if !ok {
		return pm.defaultPolicy, PolicyActionUnknown
	}
	var matched *Policy
	for _, t := range credentialTypes {
		p := ap.byType[t]
		if p == nil {
			continue
		}
		if matched != nil && matched != p {
			return nil, PolicyCredentialTypesConflict
		}
		matched = p
	}
	if matched != nil {
		return matched, PolicyMatched
	}
	if ap.catchAll != nil {
		return ap.catchAll, PolicyMatched
	}
	return nil, PolicyNoneForCredentialTypes
}

// SetDefaultPolicy sets the policy used when action.name is not specified. It
// returns the validation error of RegisterPolicy, in which case the default is
// left unchanged.
func (pm *PolicyManager) SetDefaultPolicy(policy *Policy) error {
	if err := pm.RegisterPolicy(policy); err != nil {
		return err
	}
	pm.defaultPolicy = policy
	return nil
}

// GetPolicy returns the policy registered under name, which for a policy
// without an Action is also its action name. Returns the default policy if no
// policy has that name, and nil if there is no default either. Requests are
// routed with ResolvePolicy, which also takes Action and CredentialTypes into
// account.
func (pm *PolicyManager) GetPolicy(actionName string) *Policy {
	if actionName == "" {
		return pm.defaultPolicy
	}
	if policy, ok := pm.policies[actionName]; ok {
		return policy
	}
	return pm.defaultPolicy
}

// ListPolicies returns all registered policy names.
func (pm *PolicyManager) ListPolicies() []string {
	names := make([]string, 0, len(pm.policies))
	for name := range pm.policies {
		names = append(names, name)
	}
	return names
}

// GetAllowedRegistries returns the registry names allowed for the policy
// registered under name. Returns nil if all registries are allowed.
func (pm *PolicyManager) GetAllowedRegistries(name string) []string {
	return pm.registryFilter[name]
}

// PolicyContext holds resolved policy information for a request.
// This is passed to registries to apply policy constraints.
type PolicyContext struct {
	// Policy is the resolved policy (may be nil if no policy applies)
	Policy *Policy

	// ActionName is the original action.name from the request
	ActionName string

	// CredentialTypes are the credential types the request names in
	// action.parameters or context credential_types and doc_type.
	CredentialTypes []string

	// Resolution says how Policy was found, or why there is none.
	Resolution PolicyResolution

	// TypedSelection is set when the action has policies that declare
	// credential types, so CredentialTypes took part in choosing Policy.
	TypedSelection bool

	// SelectedTypes are the request's credential types that Policy covers:
	// the types that chose it. Empty when the catch-all applies.
	SelectedTypes []string

	// CredentialTypesErr is set when the request's credential_types could not
	// be read; the request is denied.
	CredentialTypesErr error
}

// HasOIDFedConstraints returns true if the policy has OIDF-specific constraints.
func (pc *PolicyContext) HasOIDFedConstraints() bool {
	return pc.Policy != nil && pc.Policy.OIDFed != nil
}

// HasETSIConstraints returns true if the policy has ETSI-specific constraints.
func (pc *PolicyContext) HasETSIConstraints() bool {
	return pc.Policy != nil && pc.Policy.ETSI != nil
}

// GetOIDFedTrustMarks returns required trust marks from the policy, or nil.
func (pc *PolicyContext) GetOIDFedTrustMarks() []string {
	if pc.Policy == nil || pc.Policy.OIDFed == nil {
		return nil
	}
	return pc.Policy.OIDFed.RequiredTrustMarks
}

// GetOIDFedEntityTypes returns entity types from the policy, or nil.
func (pc *PolicyContext) GetOIDFedEntityTypes() []string {
	if pc.Policy == nil || pc.Policy.OIDFed == nil {
		return nil
	}
	return pc.Policy.OIDFed.EntityTypes
}

// GetETSIServiceTypes returns service types from the policy, or nil.
func (pc *PolicyContext) GetETSIServiceTypes() []string {
	if pc.Policy == nil || pc.Policy.ETSI == nil {
		return nil
	}
	return pc.Policy.ETSI.ServiceTypes
}

// HasDIDConstraints returns true if the policy has DID-specific constraints.
func (pc *PolicyContext) HasDIDConstraints() bool {
	return pc.Policy != nil && pc.Policy.DID != nil
}

// GetDIDAllowedDomains returns allowed domains from the policy, or nil.
func (pc *PolicyContext) GetDIDAllowedDomains() []string {
	if pc.Policy == nil || pc.Policy.DID == nil {
		return nil
	}
	return pc.Policy.DID.AllowedDomains
}

// GetDIDRequiredServices returns required services from the policy, or nil.
func (pc *PolicyContext) GetDIDRequiredServices() []string {
	if pc.Policy == nil || pc.Policy.DID == nil {
		return nil
	}
	return pc.Policy.DID.RequiredServices
}

// RequiresVerifiableHistory returns true if verifiable history is required.
func (pc *PolicyContext) RequiresVerifiableHistory() bool {
	return pc.Policy != nil && pc.Policy.DID != nil && pc.Policy.DID.RequireVerifiableHistory
}

// HasMDOCIACAConstraints returns true if the policy has mDOC IACA-specific constraints.
func (pc *PolicyContext) HasMDOCIACAConstraints() bool {
	return pc.Policy != nil && pc.Policy.MDOCIACA != nil
}

// GetMDOCIACAIssuerAllowlist returns issuer allowlist from the policy, or nil.
func (pc *PolicyContext) GetMDOCIACAIssuerAllowlist() []string {
	if pc.Policy == nil || pc.Policy.MDOCIACA == nil {
		return nil
	}
	return pc.Policy.MDOCIACA.IssuerAllowlist
}

// HasFIDOMDS3Constraints returns true if the policy has FIDO MDS3-specific constraints.
func (pc *PolicyContext) HasFIDOMDS3Constraints() bool {
	return pc.Policy != nil && pc.Policy.FIDOMDS3 != nil
}

// GetFIDOMDS3AllowedAAGUIDs returns the AAGUID allowlist from the policy, or nil.
func (pc *PolicyContext) GetFIDOMDS3AllowedAAGUIDs() []string {
	if pc.Policy == nil || pc.Policy.FIDOMDS3 == nil {
		return nil
	}
	return pc.Policy.FIDOMDS3.AllowedAAGUIDs
}

// GetFIDOMDS3BlockedAAGUIDs returns the AAGUID blocklist from the policy, or nil.
func (pc *PolicyContext) GetFIDOMDS3BlockedAAGUIDs() []string {
	if pc.Policy == nil || pc.Policy.FIDOMDS3 == nil {
		return nil
	}
	return pc.Policy.FIDOMDS3.BlockedAAGUIDs
}
