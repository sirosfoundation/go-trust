package config

import (
	"strings"
	"testing"
)

func TestValidate_RevocationMode(t *testing.T) {
	for _, v := range []string{"", "fail", "warn", "off", "deny", "Fail", "best-effort"} {
		iaca := DefaultConfig()
		iaca.Registries.MDOCIACA = &MDOCIACARegistryConfig{Enabled: true, RevocationMode: v}
		rical := DefaultConfig()
		rical.Registries.MDOCRICAL = &MDOCRICALRegistryConfig{Enabled: true, RevocationMode: v}
		vical := DefaultConfig()
		vical.Registries.VICAL = &VICALRegistryConfig{Enabled: true, RevocationMode: v}
		etsi := DefaultConfig()
		etsi.Registries.ETSI = &ETSIRegistryConfig{Enabled: true, RevocationMode: v}
		lote := DefaultConfig()
		lote.Registries.LoTE = &LoTERegistryConfig{Enabled: true, RevocationMode: v}
		wl := DefaultConfig()
		wl.Registries.Whitelist = &WhitelistRegistryConfig{Enabled: true, RevocationMode: v}
		scp := DefaultConfig()
		scp.Registries.SystemCertPool = &SystemCertPoolRegistryConfig{Enabled: true, RevocationMode: v}
		valid := v == "" || v == "fail" || v == "warn" || v == "off"
		for name, cfg := range map[string]*Config{
			"mdociaca": iaca, "mdocrical": rical, "vical": vical,
			"etsi": etsi, "lote": lote, "whitelist": wl, "systemcertpool": scp,
		} {
			err := cfg.Validate()
			if valid {
				if err != nil {
					t.Errorf("%s %q: %v", name, v, err)
				}
			} else if err == nil || !strings.Contains(err.Error(), "revocation_mode") || !strings.Contains(err.Error(), name) {
				t.Errorf("%s %q: want a refusal naming the registry, got %v", name, v, err)
			}
		}
	}
}
