package plan

// A pull by a login that cannot see the policy-options hierarchy reads an
// empty section: the plan withholds it with the reason, and one whose login is
// not known plans it with the doubt said.

import (
	"slices"
	"strings"
	"testing"

	"github.com/rett/tacctl/internal/devconf"
)

func planSeen(t *testing.T, visible *bool, device []string) Delta {
	t.Helper()
	f := fixtureNamed(t, poFixture)
	c := ParseJunos(capture(t, f.raw))
	poDrop(c)
	for _, s := range device {
		c.Add(s)
	}
	lists := map[string][]string{"mgmt-hosts": {"192.0.2.50/32"}}
	cur, err := devconf.ExtractWith(f.vendor, c.Text(), devconf.Options{Expected: poLists(t, lists), PolicyVisible: visible})
	if err != nil {
		t.Fatal(err)
	}
	d, err := Plan(f.vendor, poLists(t, lists), cur, cur, Options{Scope: "lab", Device: "jsw1", Sections: []string{"policy-options"}, Class: f.class, Syntax: f.syntax()})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestPolicyOptionsReadEmptyByALoginThatCouldNotSeeIt(t *testing.T) {
	yes, no := true, false
	d := planSeen(t, &no, nil)
	sp := d.Of("policy-options")
	if sp.State != StateSkipped || sp.Kind != KindNotPlannable || !strings.Contains(sp.Why, "could not see") || !strings.Contains(sp.Why, "routing-control") ||
		!strings.Contains(sp.Why, "tacctl device config pull jsw1") {
		t.Errorf("the section is not withheld with its reason: %+v", sp)
	}
	if len(d.Lines) != 0 || len(d.Backout) != 0 {
		t.Errorf("lines %q back-out %q of a section that was withheld", d.Lines, d.Backout)
	}
	if !slices.ContainsFunc(d.Warnings, func(w string) bool { return strings.Contains(w, "could not see") }) {
		t.Errorf("no warning: %q", d.Warnings)
	}

	// the login saw it: the entry is missing, planned as usual
	d = planSeen(t, &yes, nil)
	if got := lines(d, "policy-options"); !slices.Equal(got, []string{"set policy-options prefix-list mgmt-hosts 192.0.2.50/32"}) || d.HierarchyDoubt {
		t.Errorf("a login that saw the hierarchy: %q %v", got, d.HierarchyDoubt)
	}
	for _, w := range d.Warnings {
		if strings.Contains(w, "cannot say whether") {
			t.Errorf("a doubt for a known login: %q", w)
		}
	}

	// not known: planned, and the warning names the doubt
	d = planSeen(t, nil, nil)
	if got := lines(d, "policy-options"); !slices.Equal(got, []string{"set policy-options prefix-list mgmt-hosts 192.0.2.50/32"}) || !d.HierarchyDoubt {
		t.Errorf("a login not known: %q %v", got, d.HierarchyDoubt)
	}
	if !slices.ContainsFunc(d.Warnings, func(w string) bool {
		return strings.Contains(w, "cannot say whether its login could see the hierarchy") && strings.Contains(w, "tacctl device config pull jsw1")
	}) {
		t.Errorf("no warning that names the doubt: %q", d.Warnings)
	}
	// the report carries it
	text := strings.Join(strings.Fields(strings.ReplaceAll(Block(d, Header{Device: "jsw1", Scope: "lab", Vendor: "juniper"}, Wrapper{}), "# ", "")), " ")
	if !strings.Contains(text, "cannot say whether its login could see the hierarchy") {
		t.Errorf("the report does not name the doubt:\n%s", text)
	}

	// the device holds an entry of it: the pull saw something, so no doubt
	d = planSeen(t, nil, []string{"set policy-options prefix-list mgmt-hosts 203.0.113.7/32"})
	if d.HierarchyDoubt {
		t.Errorf("a doubt for a section that was read")
	}
}
