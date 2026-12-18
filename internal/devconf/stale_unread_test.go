package devconf

import "testing"

// SectionResult.Differs is the one rule of a section that keeps a device from
// being ok (0.2.31 D344): a difference, and what the pull did not read.
func TestSectionResultDiffers(t *testing.T) {
	for _, tc := range []struct {
		name      string
		r         SectionResult
		differs   bool
		afterPull bool
		why       string
	}{
		{"ok", SectionResult{Name: SectionSNMP, State: StateOK}, false, false, ""},
		{"n/a with another note", SectionResult{Name: SectionBreakGlass, State: StateNA, Notes: []string{NoteWTIUsersNotRead}}, false, false, ""},
		{"differs", SectionResult{Name: SectionAAA, State: StateDiffers}, true, true, ""},
		{"missing", SectionResult{Name: SectionAAA, State: StateMissing}, true, true, ""},
		{"section not read", SectionResult{Name: SectionPolicyOptions, State: StateNA, Notes: []string{NoteUnread(SectionPolicyOptions)}}, true, true, "not read"},
		{"system not read", SectionResult{Name: SectionSystem, State: StateNA, Notes: []string{NoteUnread(SectionSystem)}}, true, true, "not read"},
		{"list not read", SectionResult{Name: SectionPolicyOptions, State: StateOK, UnreadLists: []string{"mgmt-hosts"}}, true, true, "not read"},
		{"filter not read", SectionResult{Name: SectionFirewall, State: StateOK, UnreadFilters: []string{"inet protect-re"}}, true, true, "not read"},
		{"hidden", SectionResult{Name: SectionPolicyOptions, State: StateNA, Hidden: true, Notes: []string{NoteHidden}}, true, false, "not visible"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.r.Differs(false); got != tc.differs {
				t.Errorf("Differs(false) = %v, want %v", got, tc.differs)
			}
			if got := tc.r.Differs(true); got != tc.afterPull {
				t.Errorf("Differs(true) = %v, want %v", got, tc.afterPull)
			}
			if got := tc.r.UnreadWhy(); got != tc.why {
				t.Errorf("UnreadWhy = %q, want %q", got, tc.why)
			}
		})
	}
	rs := []SectionResult{{Name: SectionAAA, State: StateOK}, {Name: SectionPolicyOptions, State: StateNA, Hidden: true}, {Name: SectionFirewall, State: StateDiffers}}
	if got := StaleSections(rs, false); len(got) != 2 || got[0] != SectionPolicyOptions || got[1] != SectionFirewall {
		t.Errorf("StaleSections = %v", got)
	}
	if got := StaleSections(rs, true); len(got) != 1 || got[0] != SectionFirewall {
		t.Errorf("StaleSections after a pull = %v", got)
	}
}
