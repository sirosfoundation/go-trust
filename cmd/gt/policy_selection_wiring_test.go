package main

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sirosfoundation/g119612/pkg/logging"
	"github.com/sirosfoundation/go-trust/pkg/config"
	"github.com/sirosfoundation/go-trust/pkg/registry"
)

// warnRecorder records Warn calls and discards everything else.
type warnRecorder struct {
	logging.Logger
	mu    sync.Mutex
	warns []string
}

func newWarnRecorder() *warnRecorder { return &warnRecorder{Logger: logging.SilentLogger()} }

func (w *warnRecorder) Warn(msg string, fields ...logging.Field) {
	w.mu.Lock()
	defer w.mu.Unlock()
	line := msg
	for _, f := range fields {
		line += fmt.Sprintf(" %s=%v", f.Key, f.Value)
	}
	w.warns = append(w.warns, line)
}

func (w *warnRecorder) matching(substrs ...string) []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []string
next:
	for _, l := range w.warns {
		for _, s := range substrs {
			if !strings.Contains(l, s) {
				continue next
			}
		}
		out = append(out, l)
	}
	return out
}

func TestConfigurePolicies_ActionAndCredentialTypes(t *testing.T) {
	cfg := &config.Config{}
	kb := &config.PolicyConstraintsConfig{RequireKeyBinding: true}
	cfg.Policies.Policies = map[string]*config.PolicyConfig{
		"pid-provider": {Action: "credential-issuer", CredentialTypes: []string{"eu.europa.ec.eudi.pid.1"}, Constraints: kb},
		"eaa-issuer":   {Action: "credential-issuer", Constraints: kb},
	}
	mgr := registry.NewRegistryManager(registry.FirstMatch, 10*time.Second)
	configurePoliciesFromConfig(cfg, mgr, logging.SilentLogger())
	pm := mgr.GetPolicyManager()
	if pm == nil {
		t.Fatal("no policy manager installed")
	}
	p, res := pm.ResolvePolicy("credential-issuer", []string{"eu.europa.ec.eudi.pid.1"})
	if res != registry.PolicyMatched || p == nil || p.Name != "pid-provider" {
		t.Fatalf("PID request resolved to %v (%v)", p, res)
	}
	p, _ = pm.ResolvePolicy("credential-issuer", nil)
	if p == nil || p.Name != "eaa-issuer" {
		t.Fatalf("typeless request resolved to %v", p)
	}
	if !pm.IsUnknownAction("pid-provider") {
		t.Error("a policy name was taken for its action")
	}
}

func TestWarnPolicyActions(t *testing.T) {
	kb := &config.PolicyConstraintsConfig{RequireKeyBinding: true}
	cfg := &config.Config{}
	cfg.Registries.LoTE = &config.LoTERegistryConfig{
		Enabled: true,
		RoleSchemeTypes: map[string][]string{
			"pid-provider":      {"http://uri.etsi.org/19602/LoTEType/EUPIDProvidersList"},
			"credential-issuer": {"http://uri.etsi.org/19602/LoTEType/EUPubEAAProvidersList"},
		},
	}
	cfg.Policies.Policies = map[string]*config.PolicyConfig{
		"mdl-issuer":        {Constraints: kb},
		"credential-issuer": {Constraints: kb},
	}

	w := newWarnRecorder()
	warnPolicyActions(cfg, w)
	if got := w.matching("role-specific action", "policy=mdl-issuer", "action: credential-issuer"); len(got) != 1 {
		t.Errorf("role-specific policy not reported: %v", w.warns)
	}
	if got := w.matching("role_scheme_types", "action=pid-provider", "policy_actions=[credential-issuer mdl-issuer]"); len(got) != 1 {
		t.Errorf("dead role_scheme_types key not reported: %v", w.warns)
	}
	if got := w.matching("role_scheme_types", "action=credential-issuer"); len(got) != 0 {
		t.Errorf("a covered key was reported: %v", got)
	}

	// With the fallback on, unknown actions reach the registry, so the
	// mapping is live and not reported.
	off := false
	cfg.Policies.FailClosedOnUnknownAction = &off
	w = newWarnRecorder()
	warnPolicyActions(cfg, w)
	if got := w.matching("role_scheme_types"); len(got) != 0 {
		t.Errorf("reported under fail_closed_on_unknown_action false: %v", got)
	}

	// A config without policies has not opted into routing.
	cfg.Policies = config.PoliciesConfig{}
	w = newWarnRecorder()
	warnPolicyActions(cfg, w)
	if len(w.warns) != 0 {
		t.Errorf("warned for a config without policies: %v", w.warns)
	}
}

// With fail_closed_on_unknown_action set and no policies, every named action
// is denied, so mapped actions are reported (#310 review).
func TestWarnPolicyActions_ExplicitFailClosedWithoutPolicies(t *testing.T) {
	on := true
	cfg := &config.Config{}
	cfg.Policies.FailClosedOnUnknownAction = &on
	cfg.Registries.LoTE = &config.LoTERegistryConfig{Enabled: true, RoleSchemeTypes: map[string][]string{"pid-provider": {"t"}}}
	cfg.Registries.Whitelist = &config.WhitelistRegistryConfig{Enabled: true, Actions: map[string]string{"credential-issuer": "issuers"}}
	w := newWarnRecorder()
	warnPolicyActions(cfg, w)
	if len(w.matching("role_scheme_types", "action=pid-provider")) != 1 {
		t.Errorf("LoTE mapping not reported: %v", w.warns)
	}
	if len(w.matching("registries.whitelist", "action=credential-issuer")) != 1 {
		t.Errorf("whitelist mapping not reported: %v", w.warns)
	}

	// Without the explicit setting a config with no policies has not opted
	// into routing, and nothing is reported.
	cfg.Policies.FailClosedOnUnknownAction = nil
	w = newWarnRecorder()
	warnPolicyActions(cfg, w)
	if len(w.warns) != 0 {
		t.Errorf("warned without opting in: %v", w.warns)
	}
}

func TestConfigurePolicies_Scoping(t *testing.T) {
	cfg := &config.Config{}
	cfg.Policies.Policies = map[string]*config.PolicyConfig{
		"credential-issuer": {
			Constraints: &config.PolicyConstraintsConfig{RequireKeyBinding: true},
			LoTE:        &config.LoTEPolicyConfig{SchemeTypes: []string{"pid-type"}},
			Whitelist:   &config.WhitelistPolicyConfig{Lists: []string{"pid-issuers"}},
		},
	}
	mgr := registry.NewRegistryManager(registry.FirstMatch, 10*time.Second)
	configurePoliciesFromConfig(cfg, mgr, logging.SilentLogger())
	p := mgr.GetPolicyManager().GetPolicy("credential-issuer")
	if p == nil || p.LoTE == nil || p.Whitelist == nil ||
		len(p.LoTE.SchemeTypes) != 1 || p.LoTE.SchemeTypes[0] != "pid-type" ||
		len(p.Whitelist.Lists) != 1 || p.Whitelist.Lists[0] != "pid-issuers" {
		t.Fatalf("scoping not carried into the policy: %+v", p)
	}
}

func TestWarnPolicyWhitelistLists(t *testing.T) {
	cfg := &config.Config{}
	cfg.Registries.Whitelist = &config.WhitelistRegistryConfig{
		Enabled: true,
		Lists:   map[string][]string{"pid-issuers": {"https://pid.example.com"}},
	}
	cfg.Policies.Policies = map[string]*config.PolicyConfig{
		"credential-issuer": {Whitelist: &config.WhitelistPolicyConfig{Lists: []string{"pid-issuers", "missing"}}},
	}
	w := newWarnRecorder()
	warnPolicyActions(cfg, w)
	if got := w.matching("whitelist list", "list=missing"); len(got) != 1 {
		t.Errorf("undefined list not reported: %v", w.warns)
	}
	if got := w.matching("whitelist list", "list=pid-issuers"); len(got) != 0 {
		t.Errorf("a defined list was reported: %v", got)
	}

	// A whitelist installed from command-line flags is not in the config:
	// its lists cannot be checked here, so nothing is reported (#311 review).
	cfg.Registries.Whitelist = nil
	w = newWarnRecorder()
	warnPolicyActions(cfg, w)
	if got := w.matching("whitelist list"); len(got) != 0 {
		t.Errorf("lists reported without a configured whitelist: %v", got)
	}
}
