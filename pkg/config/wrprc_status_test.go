package config

import (
	"strings"
	"testing"
)

func TestValidate_WRPRCStatusUndetermined(t *testing.T) {
	for _, v := range []string{"", "deny", "warn", "allow"} {
		etsi := DefaultConfig()
		etsi.Registries.ETSI = &ETSIRegistryConfig{Enabled: true, WRPRCStatusUndetermined: v}
		lote := DefaultConfig()
		lote.Registries.LoTE = &LoTERegistryConfig{Enabled: true, WRPRCStatusUndetermined: v}
		for name, cfg := range map[string]*Config{"etsi": etsi, "lote": lote} {
			err := cfg.Validate()
			if v == "allow" {
				if err == nil || !strings.Contains(err.Error(), "wrprc_status_undetermined") {
					t.Errorf("%s %q: want a refusal, got %v", name, v, err)
				}
			} else if err != nil {
				t.Errorf("%s %q: %v", name, v, err)
			}
		}
	}
}
