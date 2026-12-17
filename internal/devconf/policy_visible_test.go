package devconf

// A pull records whether its login could see the policy-options hierarchy: an
// empty section read by a login that could not is no empty section of the
// device, and one read by a login that cannot be told is compared with the
// doubt said.

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/rett/tacctl/internal/devices"
)

func boolp(v bool) *bool { return &v }

func TestPolicyOptionsEmptySectionOfALoginThatCouldNotSeeIt(t *testing.T) {
	sec := poRendering(t, "set policy-options prefix-list mgmt-hosts 192.0.2.50/32\n")
	// the device holds the entry; the login was shown nothing of the hierarchy
	for _, c := range []struct {
		name    string
		visible *bool
		hidden  bool
		doubt   bool
		state   State
	}{
		{"could not see", boolp(false), true, false, StateNA},
		{"could see", boolp(true), false, false, StateMissing},
		{"not known", nil, false, true, StateMissing},
	} {
		t.Run(c.name, func(t *testing.T) {
			ex, err := Extract("junos", poDevice, sec)
			if err != nil {
				t.Fatal(err)
			}
			ex.PolicyVisible = c.visible
			r := policyResultOf(t, []devices.Section{sec}, ex)
			if r.State != c.state || r.Hidden != c.hidden || r.Doubt != c.doubt {
				t.Fatalf("state %s hidden %v doubt %v", r.State, r.Hidden, r.Doubt)
			}
			var notes string
			for _, n := range r.Notes {
				notes += n + "\n"
			}
			if c.hidden && (!strings.Contains(notes, "could not see") || len(r.Lines) != 0) {
				t.Errorf("a hidden section is compared: %q %q", notes, poOps(r))
			}
			if c.doubt && !strings.Contains(notes, "cannot say whether its login could see the hierarchy") {
				t.Errorf("the doubt is not in the notes: %q", notes)
			}
			if !c.doubt && !c.hidden && notes != "" {
				t.Errorf("notes for a login that saw it: %q", notes)
			}
		})
	}
	// a section that holds an entry was seen, whatever the login says
	ex, err := Extract("junos", poDevice+"set policy-options prefix-list mgmt-hosts 203.0.113.7/32\n", sec)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []*bool{nil, boolp(false)} {
		ex.PolicyVisible = v
		if r := policyResultOf(t, []devices.Section{sec}, ex); r.Hidden || r.Doubt || r.State == StateNA {
			t.Errorf("a section with an entry (visible %v): %+v", v, r)
		}
	}
}

// What the pull says of its login is kept in the section's entry of the
// record, read back as it was written, and an older release ignores the key.
func TestPolicyOptionsVisibleIsAKeyOfTheRecord(t *testing.T) {
	sec := poRendering(t, "set policy-options prefix-list mgmt-hosts 192.0.2.50/32\n")
	for _, v := range []*bool{nil, boolp(true), boolp(false)} {
		ex, err := Extract("junos", poDevice, sec)
		if err != nil {
			t.Fatal(err)
		}
		ex.PolicyVisible = v
		rs, err := CompareAll([]devices.Section{sec}, ex)
		if err != nil {
			t.Fatal(err)
		}
		rec := Record{Vendor: "juniper", Result: ResultOK}
		if err := rec.SetSections(ex, rs); err != nil {
			t.Fatal(err)
		}
		data, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		var back Record
		if err := json.Unmarshal(data, &back); err != nil {
			t.Fatal(err)
		}
		got := back.Extracted(map[string]devices.Section{SectionPolicyOptions: ex.Sections[SectionPolicyOptions]}).PolicyVisible
		if (got == nil) != (v == nil) || (v != nil && *got != *v) {
			t.Errorf("visible %v read back as %v (%s)", v, got, data)
		}
		if v == nil && strings.Contains(string(data), `"visible"`) {
			t.Errorf("a key for what is not known: %s", data)
		}
	}
	// the record store clones the pointer: a record put in is not changed by
	// a later change of the caller's value
	recs := NewRecords()
	v := true
	recs.Put("jsw1", Record{Vendor: "juniper", Sections: map[string]SectionRecord{SectionPolicyOptions: {Visible: &v}}})
	v = false
	r, _ := recs.Of("jsw1")
	if got := r.Sections[SectionPolicyOptions].Visible; got == nil || !*got {
		t.Errorf("the stored value follows the caller's: %v", got)
	}
}

// A device whose whole snmp hierarchy is deactivated has that line in its snmp
// section, so the comparison and the plan can name it (nothing under the
// hierarchy is in force, whatever is typed there).
func TestExtractKeepsTheDeactivateOfTheWholeSNMPHierarchy(t *testing.T) {
	ex, err := Extract("junos", poDevice+"set snmp location \"Rack 4\"\ndeactivate snmp\n")
	if err != nil {
		t.Fatal(err)
	}
	if got := ex.Sections[SectionSNMP].Lines; !slicesContains(got, "deactivate snmp") {
		t.Errorf("the snmp section: %q", got)
	}
	// a deactivate of the hierarchy is no statement of another section
	for name, s := range ex.Sections {
		if name != SectionSNMP && slicesContains(s.Lines, "deactivate snmp") {
			t.Errorf("section %s holds it", name)
		}
	}
}

func slicesContains(ls []string, s string) bool {
	for _, l := range ls {
		if l == s {
			return true
		}
	}
	return false
}
