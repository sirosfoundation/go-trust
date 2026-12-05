package config

import (
	"os"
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

// The legacy issuers list routes issuer actions as well; a policy only for
// credential-verifier leaves them all denied, so startup must say so.
func TestValidateNamesActionsMappedByLegacyLists(t *testing.T) {
	c := validBaseConfig()
	c.Registries.Whitelist = &WhitelistRegistryConfig{
		Enabled: true,
		Issuers: []string{"https://issuer.example"},
	}
	c.Policies.DefaultPolicy = "default"
	c.Policies.Policies = map[string]*PolicyConfig{
		"default":             {Constraints: &PolicyConstraintsConfig{RequireKeyBinding: true}},
		"credential-verifier": {Constraints: &PolicyConstraintsConfig{RequireKeyBinding: true}},
	}
	err := c.Validate()
	if err == nil {
		t.Fatal("legacy issuer mappings without policies were accepted under fail-closed")
	}
	for _, want := range []string{`"credential-issuer"`, `"issuer"`, `"pid-provider"`, `"issue"`} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error does not name %s: %q", want, err)
		}
	}
}

// A null policy entry defines nothing; counting it as a policy lets startup
// go on to dereference it.
func TestValidateTreatsANullMappedPolicyAsMissing(t *testing.T) {
	c := validBaseConfig()
	c.Registries.Whitelist = &WhitelistRegistryConfig{
		Enabled: true,
		Actions: map[string]string{"credential-issuer": "pid-issuers"},
	}
	c.Policies.DefaultPolicy = "default"
	c.Policies.Policies = map[string]*PolicyConfig{
		"default":           {Constraints: &PolicyConstraintsConfig{RequireKeyBinding: true}},
		"credential-issuer": nil,
	}
	err := c.Validate()
	if err == nil || !strings.Contains(err.Error(), `"credential-issuer"`) {
		t.Fatalf("a null mapped policy was accepted: %v", err)
	}
}

// Policies are looked up by the exact action name; an explicitly mapped
// mixed-case action with a policy of the same name is covered.
func TestValidateAcceptsAMixedCaseActionWithItsPolicy(t *testing.T) {
	c := validBaseConfig()
	c.Registries.Whitelist = &WhitelistRegistryConfig{
		Enabled: true,
		Actions: map[string]string{"Credential-Issuer": "pid-issuers"},
	}
	c.Policies.DefaultPolicy = "default"
	c.Policies.Policies = map[string]*PolicyConfig{
		"default":           {Constraints: &PolicyConstraintsConfig{RequireKeyBinding: true}},
		"Credential-Issuer": {Constraints: &PolicyConstraintsConfig{RequireKeyBinding: true}},
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("a mixed-case action with its own policy was refused: %v", err)
	}
}

// Each explicit spelling is looked up exactly at request time, so a policy
// for one spelling does not cover the other.
func TestValidateChecksEachExplicitSpelling(t *testing.T) {
	c := validBaseConfig()
	c.Registries.Whitelist = &WhitelistRegistryConfig{
		Enabled: true,
		Actions: map[string]string{"Credential-Issuer": "pid-issuers", "credential-issuer": "pid-issuers"},
	}
	c.Policies.DefaultPolicy = "default"
	c.Policies.Policies = map[string]*PolicyConfig{
		"default":           {Constraints: &PolicyConstraintsConfig{RequireKeyBinding: true}},
		"credential-issuer": {Constraints: &PolicyConstraintsConfig{RequireKeyBinding: true}},
	}
	err := c.Validate()
	if err == nil || !strings.Contains(err.Error(), `"Credential-Issuer"`) {
		t.Fatalf("a spelling without its own policy was accepted: %v", err)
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

// A default_policy naming a policy that does not exist is a typo. Startup only
// warned and then installed no default policy at all, so requests with no
// action.name ran with no constraints - the fail-open this change exists to
// remove.
func TestValidateRefusesUndefinedDefaultPolicy(t *testing.T) {
	c := validBaseConfig()
	c.Policies.DefaultPolicy = "defualt" // typo
	c.Policies.Policies = map[string]*PolicyConfig{
		"default": {Constraints: &PolicyConstraintsConfig{RequireKeyBinding: true}},
	}

	err := c.Validate()
	if err == nil {
		t.Fatal("a default_policy naming no existing policy was accepted")
	}
	if !strings.Contains(err.Error(), "defualt") {
		t.Errorf("error does not name the offending value: %q", err)
	}
}

// A disabled whitelist is never installed, so a stale mapping in it routes
// nothing and must not keep a usable deployment from starting.
func TestValidateIgnoresADisabledWhitelistsMappings(t *testing.T) {
	c := validBaseConfig()
	c.Registries.Whitelist = &WhitelistRegistryConfig{
		Enabled: false,
		Actions: map[string]string{"credential-issuer": "pid-issuers"},
	}
	c.Policies.DefaultPolicy = "default"
	c.Policies.Policies = map[string]*PolicyConfig{
		"default": {Constraints: &PolicyConstraintsConfig{RequireKeyBinding: true}},
	}

	if err := c.Validate(); err != nil {
		t.Fatalf("a disabled whitelist must not block startup: %v", err)
	}

	// Enabled, the same mapping is reported.
	c.Registries.Whitelist.Enabled = true
	if err := c.Validate(); err == nil {
		t.Fatal("an enabled whitelist with an uncovered mapping must be reported")
	}
}

// With config_file set, the mappings in force come from that file. Checking
// only the inline map would pass silently in exactly the case the check is for.
func TestValidateReadsMappingsFromAnExternalWhitelistFile(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/whitelist.yaml"
	body := "lists:\n  pid-issuers:\n    - https://issuer.example.com\nactions:\n  credential-issuer: pid-issuers\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	c := validBaseConfig()
	c.Registries.Whitelist = &WhitelistRegistryConfig{
		Enabled:    true,
		ConfigFile: path,
		// Actions deliberately empty: the file supplies them.
	}
	c.Policies.DefaultPolicy = "default"
	c.Policies.Policies = map[string]*PolicyConfig{
		"default": {Constraints: &PolicyConstraintsConfig{RequireKeyBinding: true}},
	}

	err := c.Validate()
	if err == nil {
		t.Fatal("an action mapped only by the external file passed validation")
	}
	if !strings.Contains(err.Error(), `"credential-issuer"`) {
		t.Errorf("error does not name the action from the external file: %q", err)
	}

	// Covered by a policy, it starts.
	c.Policies.Policies["credential-issuer"] = &PolicyConfig{
		Constraints: &PolicyConstraintsConfig{RequireKeyBinding: true},
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("a covered external mapping must start: %v", err)
	}
}
