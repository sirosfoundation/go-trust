package rpcert

import (
	"strings"
	"testing"
)

func TestCheckIntendedUseBinding(t *testing.T) {
	withID := &RPEntitlements{IntendedUseID: "age-check"}
	cases := []struct {
		name      string
		requested string
		wrprc     *RPEntitlements
		wantErr   string
	}{
		{"nothing requested", "", withID, ""},
		{"nothing requested, no WRPRC", "", nil, ""},
		{"match", "age-check", withID, ""},
		{"mismatch", "employment", withID, `describes intended use "age-check"`},
		{"WRPRC carries none", "age-check", &RPEntitlements{}, "carries no intended_use_id"},
		{"no WRPRC", "age-check", nil, "carries no intended_use_id"},
		// Exact comparison: no case folding or trimming.
		{"case differs", "Age-Check", withID, "describes intended use"},
		{"whitespace differs", "age-check ", withID, "describes intended use"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := CheckIntendedUseBinding(c.requested, c.wrprc)
			if c.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("expected an error containing %q", c.wantErr)
			}
			if _, ok := err.(*IntendedUseBindingError); !ok {
				t.Errorf("error type %T, want *IntendedUseBindingError", err)
			}
			if got := err.Error(); !strings.Contains(got, c.wantErr) {
				t.Errorf("error %q does not contain %q", got, c.wantErr)
			}
		})
	}
}
