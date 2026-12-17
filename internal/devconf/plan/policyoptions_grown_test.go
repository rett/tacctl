package plan

// The policy-options block grown after the pull: the pull read the lists the
// block named then and no others, so a list added later is not a list the
// device lacks. Nothing of it is planned, backed out or called missing.

import (
	"slices"
	"strings"
	"testing"

	"github.com/rett/tacctl/internal/devconf"
)

// planGrown plans the device text from a record read with the lists of 'then'
// against the rendering of 'now'.
func planGrown(t *testing.T, then, now map[string][]string, device []string, opt Options) Delta {
	t.Helper()
	f := fixtureNamed(t, poFixture)
	c := ParseJunos(capture(t, f.raw))
	poDrop(c)
	for _, s := range device {
		c.Add(s)
	}
	cur, err := devconf.Extract(f.vendor, c.Text(), poLists(t, then)...)
	if err != nil {
		t.Fatal(err)
	}
	if opt.Class == nil {
		opt.Class = f.class
	}
	if opt.Syntax == "" {
		opt.Syntax = f.syntax()
	}
	d, err := Plan(f.vendor, poLists(t, now), cur, cur, opt)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestPolicyOptionsListAddedAfterThePullIsNotPlanned(t *testing.T) {
	then := map[string][]string{"mgmt-hosts": {"192.0.2.50/32"}}
	now := map[string][]string{"mgmt-hosts": {"192.0.2.50/32"}, "snmp-pollers": {"198.51.100.0/24"}}
	only := Options{Scope: "lab", Device: "jsw1", Sections: []string{"policy-options"}}
	for name, device := range map[string][]string{
		"the device has the list's own entries": {"set policy-options prefix-list snmp-pollers 203.0.113.9/32", "set policy-options prefix-list snmp-pollers 203.0.113.10/32"},
		"the device has the very entry":         {"set policy-options prefix-list snmp-pollers 198.51.100.0/24"},
		"the device has no such list":           nil,
	} {
		t.Run(name, func(t *testing.T) {
			d := planGrown(t, then, now, device, only)
			want := []string{"set policy-options prefix-list mgmt-hosts 192.0.2.50/32"}
			if got := lines(d, "policy-options"); !slices.Equal(got, want) {
				t.Errorf("lines %q, want %q", got, want)
			}
			if !slices.Equal(d.UnreadLists, []string{"snmp-pollers"}) {
				t.Errorf("the unread lists: %q", d.UnreadLists)
			}
			if !slices.ContainsFunc(d.Warnings, func(w string) bool {
				return strings.Contains(w, "snmp-pollers") && strings.Contains(w, "tacctl device config pull jsw1")
			}) {
				t.Errorf("no warning that names the list and says to pull: %q", d.Warnings)
			}
			for _, l := range d.Backout {
				if strings.Contains(l.Text, "snmp-pollers") {
					t.Errorf("the back-out names the unread list: %q", l.Text)
				}
			}
			for _, k := range d.Kept {
				if strings.Contains(k.Text, "snmp-pollers") {
					t.Errorf("the unread list is read as the device's own: %+v", k)
				}
			}
			// the report names it
			text := Block(d, Header{Device: "jsw1", Scope: "lab", Vendor: "juniper"}, Wrapper{})
			if !strings.Contains(text, "snmp-pollers") {
				t.Errorf("the report does not name the list:\n%s", text)
			}
		})
	}
	// every list the block names is unread: the section is withheld
	d := planGrown(t, map[string][]string{"other-list": {"192.0.2.0/24"}}, now, nil, only)
	if sp := d.Of("policy-options"); sp.State != StateSkipped || sp.Kind != KindNotPlannable {
		t.Errorf("no list read: %+v", sp)
	}
}
