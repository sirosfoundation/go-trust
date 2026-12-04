package config

import (
	"strings"
	"testing"
)

func boolPtr(b bool) *bool { return &b }

// An unset fail_closed_on_unknown_action means fail closed. Writing nothing
// must not select the permissive behaviour.
func TestFailClosedOnUnknownActionDefaultsToTrue(t *testing.T) {
	var p PoliciesConfig
	if !p.FailClosedOnUnknownActionEffective() {
		t.Fatal("unset fail_closed_on_unknown_action must mean fail closed")
	}
	if p.ExplicitlyFailClosed() {
		t.Fatal("unset must not count as an explicit choice")
	}

	p.FailClosedOnUnknownAction = boolPtr(false)
	if p.FailClosedOnUnknownActionEffective() {
		t.Fatal("an explicit false must restore the fallback")
	}
	if p.ExplicitlyFailClosed() {
		t.Fatal("an explicit false is not an explicit fail-closed")
	}

	p.FailClosedOnUnknownAction = boolPtr(true)
	if !p.FailClosedOnUnknownActionEffective() || !p.ExplicitlyFailClosed() {
		t.Fatal("an explicit true must be both effective and explicit")
	}
}

// A default_policy with no constraints block requires neither key binding nor
// any particular key type, and every unmatched action falls back to it. That
// combination must not be reachable by writing nothing.
func TestValidateRefusesConstraintFreeDefaultPolicy(t *testing.T) {
	c := validBaseConfig()
	c.Policies.DefaultPolicy = "default"
	c.Policies.Policies = map[string]*PolicyConfig{
		"default": {Description: "everything"}, // no Constraints
	}

	err := c.Validate()
	if err == nil {
		t.Fatal("a constraint-free default policy was accepted")
	}
	for _, want := range []string{"default_policy", "require_key_binding"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error does not say how to fix it: missing %q in %q", want, err)
		}
	}

	// With constraints present it is a deliberate choice and is accepted.
	c.Policies.Policies["default"].Constraints = &PolicyConstraintsConfig{RequireKeyBinding: true}
	if err := c.Validate(); err != nil {
		t.Fatalf("a default policy with constraints must be accepted: %v", err)
	}
}

// An action a registry routes but that has no policy of its own is denied at
// request time under fail-closed. Say so at startup, and name every one.
func TestValidateNamesEveryMappedActionWithNoPolicy(t *testing.T) {
	c := validBaseConfig()
	c.Registries.Whitelist = &WhitelistRegistryConfig{
		Enabled: true,
		Actions: map[string]string{
			"credential-issuer":   "pid-issuers",
			"credential-verifier": "verifiers",
			"wallet_provider":     "wallet-providers",
		},
	}
	c.Policies.DefaultPolicy = "default"
	c.Policies.Policies = map[string]*PolicyConfig{
		"default":             {Constraints: &PolicyConstraintsConfig{RequireKeyBinding: true}},
		"credential-verifier": {Constraints: &PolicyConstraintsConfig{RequireKeyBinding: true}},
	}

	err := c.Validate()
	if err == nil {
		t.Fatal("mapped actions with no policy were accepted under fail-closed")
	}
	// Both missing actions named, the covered one not.
	for _, want := range []string{`"credential-issuer"`, `"wallet_provider"`} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error does not name %s: %q", want, err)
		}
	}
	if strings.Contains(err.Error(), `"credential-verifier"`) {
		t.Errorf("error names an action that does have a policy: %q", err)
	}
	if !strings.Contains(err.Error(), "fail_closed_on_unknown_action") {
		t.Errorf("error does not mention the escape hatch: %q", err)
	}
}

// Opting out of fail-closed is a deliberate choice to use default_policy for
// unmatched actions, so the startup check must not then refuse to start.
func TestValidateAllowsMappedActionsWhenFallbackIsChosen(t *testing.T) {
	c := validBaseConfig()
	c.Registries.Whitelist = &WhitelistRegistryConfig{
		Enabled: true,
		Actions: map[string]string{"credential-issuer": "pid-issuers"},
	}
	c.Policies.DefaultPolicy = "default"
	c.Policies.FailClosedOnUnknownAction = boolPtr(false)
	c.Policies.Policies = map[string]*PolicyConfig{
		"default": {Constraints: &PolicyConstraintsConfig{RequireKeyBinding: true}},
	}

	if err := c.Validate(); err != nil {
		t.Fatalf("an explicit fallback must still start: %v", err)
	}
}

// A config with no policies at all has not opted into action routing. Neither
// new check may refuse it.
func TestValidateLeavesAPolicyFreeConfigAlone(t *testing.T) {
	c := validBaseConfig()
	c.Registries.Whitelist = &WhitelistRegistryConfig{
		Enabled: true,
		Actions: map[string]string{"credential-issuer": "pid-issuers"},
	}

	if err := c.Validate(); err != nil {
		t.Fatalf("a config with no policies must still start: %v", err)
	}
}

// validBaseConfig is the minimum Validate() accepts, so each test above fails
// only for the reason it is testing.
func validBaseConfig() *Config {
	c := &Config{}
	c.Server.Port = "8080"
	c.Logging.Level = "info"
	c.Logging.Format = "json"
	return c
}
