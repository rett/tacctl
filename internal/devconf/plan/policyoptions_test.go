package plan

// The policy-options block (Junos prefix lists, add-only): the planner sets
// the entries the block states where the device lacks them and never deletes
// anything of the section, whatever the device has and whatever flags the plan
// is given. The device's other entries of a list the block names, its other
// lists and its other statements of policy-options are its own.

import (
	"fmt"
	"math/rand"
	"slices"
	"strings"
	"testing"

	"github.com/rett/tacctl/internal/devconf"
	"github.com/rett/tacctl/internal/devices"
)

const poFixture = "juniper.synthetic-policy-options"

var poOpt = Options{Scope: "lab", Device: "jsw1"}

// poPlan plans a mutated copy of the policy-options fixture's device.
func poPlan(t *testing.T, mut func(c *JunosConfig), opt Options) (Delta, string) {
	t.Helper()
	f := fixtureNamed(t, poFixture)
	c := ParseJunos(capture(t, f.raw))
	if mut != nil {
		mut(c)
	}
	return planText(t, f, expectedSections(t, f.expected), c.Text(), opt), c.Text()
}

// poDrop takes the statements of policy-options off the device.
func poDrop(c *JunosConfig) {
	c.stmts = slices.DeleteFunc(c.stmts, func(s jstmt) bool { return len(s.path) > 0 && s.path[0] == "policy-options" })
}

// noPODelete fails for any line of the plan, its back-out or its cleanup
// that is not a set of the section.
func noPODelete(t *testing.T, d Delta, label string) {
	t.Helper()
	for _, l := range d.Lines {
		if l.Section == devconf.SectionPolicyOptions && l.Op != OpSet {
			t.Errorf("%s: a %s line in policy-options: %q", label, l.Op, l.Text)
		}
	}
	for _, l := range d.Cleanup.Lines {
		if strings.Contains(l.Text, "policy-options") {
			t.Errorf("%s: the cleanup holds %q", label, l.Text)
		}
	}
}

func TestPolicyOptionsPlanAdds(t *testing.T) {
	d, _ := poPlan(t, nil, poOpt)
	if sp := d.Of("policy-options"); sp.State != StatePlanned {
		t.Fatalf("policy-options: %+v", sp)
	}
	got := lines(d, "policy-options")
	want := []string{"set policy-options prefix-list mgmt-hosts 192.0.2.50/32", "set policy-options prefix-list snmp-pollers 2001:db8:a::/48"}
	if !slices.Equal(got, want) {
		t.Errorf("lines %q, want %q", got, want)
	}
	// the section's reason names the scope
	if why := d.Of("policy-options").Why; !strings.Contains(why, "scope 'lab'") {
		t.Errorf("the section's why: %q", why)
	}
	// the device's own entries and lists are kept and are not in the plan
	wantKept(t, d, "policy-options", "prefix-list mgmt-hosts 203.0.113.9/32")
	for _, k := range d.Kept {
		if k.Section == "policy-options" && (strings.Contains(k.Text, "voice-nets") || strings.Contains(k.Text, "policy-statement") || strings.Contains(k.Text, "community")) {
			t.Errorf("a statement of another list is in the section: %+v", k)
		}
	}
	noPODelete(t, d, "plain")
	// the section reads ok once the entries are on the device
	d2, _ := poPlan(t, func(c *JunosConfig) {
		c.Add("set policy-options prefix-list mgmt-hosts 192.0.2.50/32")
		c.Add("set policy-options prefix-list snmp-pollers 2001:db8:a::/48")
	}, poOpt)
	if sp := d2.Of("policy-options"); sp.State != StateNoChange || len(lines(d2, "policy-options")) != 0 {
		t.Errorf("a device that holds the entries: %+v %q", sp, lines(d2, "policy-options"))
	}
}

// The device prints a prefix as it likes: an IPv6 one in upper case, the
// entry compares equal to the block's.
func TestPolicyOptionsComparesPrefixesCanonically(t *testing.T) {
	d, _ := poPlan(t, func(c *JunosConfig) {
		c.Add("set policy-options prefix-list mgmt-hosts 192.0.2.50/32")
		c.Add("set policy-options prefix-list snmp-pollers 2001:DB8:A:0::/48")
	}, poOpt)
	if got := lines(d, "policy-options"); len(got) != 0 {
		t.Errorf("the plan has %q", got)
	}
}

// A device holds the entry but deactivated: it is not in force, so the entry
// reads as missing, nothing is typed (a set would not make it live), and the
// person is told.
func TestPolicyOptionsDeactivatedEntryIsNotPresent(t *testing.T) {
	for name, deact := range map[string]string{
		"entry":  "deactivate policy-options prefix-list mgmt-hosts 198.51.100.0/24",
		"list":   "deactivate policy-options prefix-list mgmt-hosts",
		"prefix": "deactivate policy-options prefix-list",
		"all":    "deactivate policy-options",
	} {
		t.Run(name, func(t *testing.T) {
			d, _ := poPlan(t, func(c *JunosConfig) { c.Add(deact) }, poOpt)
			noPODelete(t, d, name)
			for _, l := range lines(d, "policy-options") {
				if strings.Contains(l, "198.51.100.0/24") {
					t.Errorf("a set of a deactivated entry: %q", l)
				}
			}
			if !slices.ContainsFunc(d.Withheld, func(w string) bool { return strings.Contains(w, "198.51.100.0/24") }) {
				t.Errorf("the deactivated entry is not named as not typed: %q", d.Withheld)
			}
			if !slices.ContainsFunc(d.Warnings, func(w string) bool { return strings.Contains(w, "is deactivated") && strings.Contains(w, "activate") }) {
				t.Errorf("no warning with the activate line: %q", d.Warnings)
			}
			for _, l := range d.Lines {
				if strings.HasPrefix(l.Text, "activate") || strings.HasPrefix(l.Text, "deactivate") {
					t.Errorf("the plan types %q", l.Text)
				}
			}
		})
	}
}

// The login class may not see the hierarchy: the section is withheld and
// said not visible to the class, never read as a list that is absent.
func TestPolicyOptionsWithheldFromAClassThatCannotSeeIt(t *testing.T) {
	ro := &Class{Name: "RO-CLASS", Permissions: []string{"view", "view-configuration", "network"}}
	d, _ := poPlan(t, nil, Options{Scope: "lab", Device: "jsw1", Class: ro})
	sp := d.Of("policy-options")
	if sp.State != StateSkipped || sp.Kind != KindClassSkip || !strings.Contains(sp.Why, "not visible to class RO-CLASS") {
		t.Errorf("policy-options: %+v", sp)
	}
	for _, l := range d.Lines {
		if l.Section == "policy-options" {
			t.Errorf("a line for a class that cannot see it: %q", l.Text)
		}
	}
	// a class with the bit and without the firewall's sees the list and not
	// who reads it: the entries are held back for it
	part := &Class{Name: "EN-CLASS", Permissions: []string{"view", "view-configuration", "routing-control"}}
	d, _ = poPlan(t, nil, Options{Scope: "lab", Device: "jsw1", Class: part})
	if got := lines(d, "policy-options"); len(got) != 0 || !heldWith(d, "class EN-CLASS is not shown the firewall hierarchy") {
		t.Errorf("without the firewall bit: %q, withheld %q", got, d.Withheld)
	}
	// a class that is shown both plans it
	en := &Class{Name: "EN-CLASS", Permissions: []string{"view", "view-configuration", "routing-control", "firewall", "interface"}}
	d, _ = poPlan(t, nil, Options{Scope: "lab", Device: "jsw1", Class: en})
	if sp := d.Of("policy-options"); sp.State != StatePlanned {
		t.Errorf("policy-options with the bit: %+v", sp)
	}
}

// A record made before the scope had the block has no such section: the plan
// says to pull again and plans nothing of it.
func TestPolicyOptionsRecordFromBeforeTheBlock(t *testing.T) {
	f := fixtureNamed(t, poFixture)
	exp := expectedSections(t, f.expected)
	without := slices.DeleteFunc(slices.Clone(exp), func(s devices.Section) bool { return s.Name == "policy-options" })
	cur, err := devconf.Extract(f.vendor, capture(t, f.raw), without...)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := cur.Sections["policy-options"]; ok {
		t.Fatal("an extraction with no rendering has a policy-options section")
	}
	d, err := Plan(f.vendor, exp, cur, cur, poOpt)
	if err != nil {
		t.Fatal(err)
	}
	sp := d.Of("policy-options")
	if sp.State != StateSkipped || sp.Kind != KindNotPlannable || !strings.Contains(sp.Why, "tacctl device config pull jsw1") ||
		!strings.Contains(sp.Why, "policy-options block") {
		t.Errorf("policy-options: %+v", sp)
	}
	if !slices.ContainsFunc(d.Warnings, func(w string) bool {
		return strings.Contains(w, "policy-options block") && strings.Contains(w, "newer than the pull")
	}) {
		t.Errorf("warnings: %q", d.Warnings)
	}
	dNone, err := Plan(f.vendor, without, cur, cur, poOpt)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(lines(d, ""), lines(dNone, "")) {
		t.Errorf("the other sections changed:\n%s\nwant\n%s", strings.Join(lines(d, ""), "\n"), strings.Join(lines(dNone, ""), "\n"))
	}
	// no rendering, no section: a scope without the block plans none
	if st := dNone.Of("policy-options").State; st != "" {
		t.Errorf("a plan with no block has a policy-options section: %q", st)
	}
}

// The back-out undoes entry by entry, never a whole list, also when the plan
// created the list: another person may have added entries to it since, and a
// list the plan created may remain empty (a comment line says so).
func TestPolicyOptionsBackout(t *testing.T) {
	f := fixtureNamed(t, poFixture)
	c := ParseJunos(capture(t, f.raw))
	d := planText(t, f, expectedSections(t, f.expected), c.Text(), poOpt)
	if !HasBackout(d) {
		t.Fatal("no back-out")
	}
	var got []string
	for _, l := range d.Backout {
		if strings.Contains(l.Text, "policy-options") {
			got = append(got, l.Text)
		}
	}
	for _, want := range []string{"delete policy-options prefix-list snmp-pollers 2001:db8:a::/48", "delete policy-options prefix-list mgmt-hosts 192.0.2.50/32"} {
		if !slices.Contains(got, want) {
			t.Errorf("the back-out lacks %q: %q", want, got)
		}
	}
	for _, l := range d.Backout {
		if l.Op == OpDelete && strings.HasPrefix(l.Text, "delete policy-options prefix-list ") && len(strings.Fields(l.Text)) < 5 {
			t.Errorf("the back-out deletes a whole list: %q", l.Text)
		}
	}
	// the list the plan created may remain, empty: a comment line says so, once
	var notes []string
	for _, l := range d.Backout {
		if l.Op == OpComment && strings.Contains(l.Text, "snmp-pollers") {
			notes = append(notes, l.Text)
		}
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "may remain") || !strings.Contains(notes[0], "empty") {
		t.Errorf("the comment about the list the plan created: %q", notes)
	}
	for _, l := range d.Backout {
		if l.Op == OpComment && strings.Contains(l.Text, "mgmt-hosts") {
			t.Errorf("a comment about a list the device had: %q", l.Text)
		}
	}
	for _, l := range got {
		if strings.Contains(l, "203.0.113.9") || strings.Contains(l, "198.51.100.0/24") || strings.Contains(l, "voice-nets") {
			t.Errorf("the back-out touches what the device had: %q", l)
		}
	}
	// undoing the plan leaves the device as it was, in these statements
	after := ParseJunos(c.Text())
	if err := after.Apply(d.Lines); err != nil {
		t.Fatal(err)
	}
	var typed []Line
	for _, l := range d.Backout {
		if l.Op != OpComment {
			typed = append(typed, l)
		}
	}
	if err := after.Apply(typed); err != nil {
		t.Fatal(err)
	}
	po := func(c *JunosConfig) []string {
		var out []string
		for _, s := range c.Statements() {
			if strings.Contains(s, "policy-options") {
				out = append(out, s)
			}
		}
		slices.Sort(out)
		return out
	}
	if a, b := po(after), po(c); !slices.Equal(a, b) {
		t.Errorf("after the back-out:\n%q\nbefore the plan:\n%q", a, b)
	}
}

// Two devices that hold different entries of the list and lack the same one
// have the same shape: the entries are the change, not a per-device value.
func TestPolicyOptionsShapeIsTheSameForTheSameChange(t *testing.T) {
	only := Options{Scope: "lab", Sections: []string{"policy-options"}}
	a, _ := poPlan(t, func(c *JunosConfig) {
		c.Add("set policy-options prefix-list snmp-pollers 2001:db8:a::/48")
		c.Add("set policy-options prefix-list mgmt-hosts 203.0.113.21/32")
	}, only)
	b, _ := poPlan(t, func(c *JunosConfig) {
		c.Add("set policy-options prefix-list snmp-pollers 2001:db8:a::/48")
		c.Add("set policy-options prefix-list mgmt-hosts 203.0.113.22/32")
		c.Add("set policy-options prefix-list mgmt-hosts 203.0.113.23/32")
		c.Add("set policy-options prefix-list lab-other 192.0.2.0/24")
	}, only)
	ha, la := Shape(a)
	hb, lb := Shape(b)
	if ha == "" || ha != hb || !slices.Equal(la, lb) {
		t.Errorf("shapes differ:\n%s %q\n%s %q", ha, la, hb, lb)
	}
	if !slices.Contains(la, "set policy-options prefix-list mgmt-hosts 192.0.2.50/32") {
		t.Errorf("the shape lacks the entry: %q", la)
	}
	// a device that lacks something else has another shape
	c, _ := poPlan(t, func(c *JunosConfig) {
		c.Add("set policy-options prefix-list snmp-pollers 2001:db8:a::/48")
		c.Remove("set policy-options prefix-list mgmt-hosts 198.51.100.0/24")
	}, only)
	if hc, _ := Shape(c); hc == ha {
		t.Errorf("a different change has the same shape %s", hc)
	}
}

// The allow-list holds a set under the hierarchy against the rendering: an
// entry the block does not state, another list and any delete are refused.
func TestPolicyOptionsAllowedOnlyWhatTheRenderingStates(t *testing.T) {
	exp := expectedSections(t, fixtureNamed(t, poFixture).expected)
	a := Allow{Vendor: "juniper", Expected: exp, Sections: []string{"policy-options"}}
	for _, s := range []string{
		"set policy-options prefix-list mgmt-hosts 192.0.2.50/32",
		"set policy-options prefix-list mgmt-hosts 198.51.100.0/24",
		"set policy-options prefix-list snmp-pollers 2001:db8:a::/48",
	} {
		if err := a.Check(s); err != nil {
			t.Errorf("%s refused: %v", s, err)
		}
	}
	for _, s := range []string{
		"set policy-options prefix-list mgmt-hosts 203.0.113.77/32",   // another entry of a list the block names
		"set policy-options prefix-list other-list 192.0.2.50/32",     // another list
		"set policy-options prefix-list mgmt-hosts 192.0.2.0/24",      // not the block's entry
		"set policy-options prefix-list mgmt-hosts",                   // the list itself
		"delete policy-options prefix-list mgmt-hosts 192.0.2.50/32",  // never a delete
		"delete policy-options prefix-list mgmt-hosts",                //
		"delete policy-options prefix-list snmp-pollers",              //
		"set policy-options policy-statement x then accept",           // other statements
		"set policy-options prefix-list mgmt-hosts 192.0.2.50/32 foo", // a longer path
	} {
		if err := a.Check(s); err == nil {
			t.Errorf("%s allowed", s)
		}
	}
}

// No plan of the section ever holds a delete, whatever the device has,
// whichever flags are given, and the device's own statements are still
// there after the plan is applied.
func TestPolicyOptionsNeverDeletes(t *testing.T) {
	f := fixtureNamed(t, poFixture)
	exp := expectedSections(t, f.expected)
	base := ParseJunos(capture(t, f.raw))
	own := []string{
		"set policy-options prefix-list mgmt-hosts 203.0.113.9/32",
		"set policy-options prefix-list mgmt-hosts 203.0.113.10/32",
		"set policy-options prefix-list mgmt-hosts 2001:db8:ffff::/48",
		"set policy-options prefix-list snmp-pollers 2001:db8:b::/48",
		"set policy-options prefix-list voice-nets 203.0.113.0/24",
		"set policy-options prefix-list empty-list",
		"set policy-options community lab-community members 65000:100",
		"set policy-options policy-statement lab-export term 1 then accept",
		"set policy-options prefix-list mgmt-hosts 192.0.2.50/32",
		"set policy-options prefix-list mgmt-hosts 198.51.100.0/24",
		"set policy-options prefix-list snmp-pollers 2001:db8:a::/48",
		"deactivate policy-options prefix-list mgmt-hosts 192.0.2.50/32",
		"deactivate policy-options prefix-list voice-nets",
		"deactivate policy-options prefix-list snmp-pollers",
		"deactivate policy-options",
		"deactivate policy-options policy-statement lab-export",
	}
	r := rand.New(rand.NewSource(20261217))
	plans := 0
	for i := 0; i < 200; i++ {
		c := &JunosConfig{stmts: slices.Clone(base.stmts)}
		poDrop(c)
		var what []string
		for _, s := range own {
			if r.Intn(3) == 0 {
				c.Add(s)
				what = append(what, s)
			}
		}
		text := c.Text()
		for _, opt := range []Options{
			{Scope: "lab", Device: "jsw1"},
			{Scope: "lab", Device: "jsw1", Converge: true},
			{Scope: "lab", Device: "jsw1", Converge: true, From: "192.0.2.50"},
			{Scope: "lab", Device: "jsw1", Secrets: true},
		} {
			label := fmt.Sprintf("#%d %v %+v", i, what, opt)
			d := planText(t, f, exp, text, opt)
			plans++
			noPODelete(t, d, label)
			for _, l := range d.Lines {
				if l.Section == "policy-options" && !strings.HasPrefix(l.Text, "set policy-options prefix-list ") {
					t.Errorf("%s: %q", label, l.Text)
				}
			}
			after := ParseJunos(text)
			if err := after.Apply(d.Lines); err != nil {
				t.Fatalf("%s: %v", label, err)
			}
			if err := after.Apply(d.Cleanup.Lines); err != nil {
				t.Fatalf("%s: cleanup: %v", label, err)
			}
			have := map[string]bool{}
			for _, s := range after.Statements() {
				have[s] = true
			}
			for _, s := range c.Statements() {
				if strings.Contains(s, "policy-options") && !have[s] {
					t.Errorf("%s: the device's %q is gone after the plan", label, s)
				}
			}
			// every line passes the allow-list, with the rendering
			if err := (Allow{Vendor: "juniper", Expected: exp, Sections: d.Planned()}).CheckDelta(d); err != nil {
				t.Errorf("%s: the allow-list: %v", label, err)
			}
			// and the back-out of it deletes only what the plan added
			for _, l := range d.Backout {
				if l.Op == OpDelete && strings.Contains(l.Text, "policy-options") {
					if !strings.HasPrefix(l.Text, "delete policy-options prefix-list ") {
						t.Errorf("%s: back-out %q", label, l.Text)
					}
				}
			}
		}
	}
	if plans < 800 {
		t.Errorf("only %d plans", plans)
	}
}

// The landed compare of a plan of the section: the entries it adds, to a list
// the device had and to a list it created, are the delta's; anything else in
// the compare (another entry, a removed one, another list) is not.
func TestPolicyOptionsLandedCompare(t *testing.T) {
	d := Delta{Vendor: "junos", Lines: []Line{
		{Section: "policy-options", Op: OpSet, Text: "set policy-options prefix-list mgmt-hosts 192.0.2.50/32"},
		{Section: "policy-options", Op: OpSet, Text: "set policy-options prefix-list snmp-pollers 2001:db8:a::/48"},
	}}
	landed := "[edit policy-options]\n+   prefix-list snmp-pollers {\n+       2001:db8:a::/48;\n+   }\n" +
		"[edit policy-options prefix-list mgmt-hosts]\n     198.51.100.0/24;\n+    192.0.2.50/32;\n"
	c, err := ParseCompareFor(landed, d)
	if err != nil {
		t.Fatal(err)
	}
	if un := c.Unexplained(d); len(un) != 0 {
		t.Errorf("unexplained: %q", un)
	}
	if len(c.Stmts) != 2 {
		t.Errorf("statements: %v", c.Stmts)
	}
	for name, text := range map[string]string{
		"another entry":  "[edit policy-options prefix-list mgmt-hosts]\n+    203.0.113.77/32;\n",
		"another list":   "[edit policy-options]\n+   prefix-list voice-nets {\n+       203.0.113.0/24;\n+   }\n",
		"a removed one":  "[edit policy-options prefix-list mgmt-hosts]\n-    198.51.100.0/24;\n",
		"a removed list": "[edit policy-options]\n-   prefix-list mgmt-hosts {\n-       198.51.100.0/24;\n-   }\n",
	} {
		c, err := ParseCompareFor(text, d)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if un := c.Unexplained(d); len(un) == 0 {
			t.Errorf("%s: explained by the delta", name)
		}
	}
}

// poLists is a rendering of the policy-options section with the lists given
// (name -> prefixes), in the fixture's place of the section.
func poLists(t *testing.T, lists map[string][]string) []devices.Section {
	t.Helper()
	f := fixtureNamed(t, poFixture)
	exp := expectedSections(t, f.expected)
	var names []string
	for n := range lists {
		names = append(names, n)
	}
	slices.Sort(names)
	for i := range exp {
		if exp[i].Name != devconf.SectionPolicyOptions {
			continue
		}
		exp[i].Lines, exp[i].Secret, exp[i].Block, exp[i].Origin = nil, nil, nil, nil
		for _, n := range names {
			for _, p := range lists[n] {
				exp[i].Lines = append(exp[i].Lines, "set policy-options prefix-list "+n+" "+p)
				exp[i].Secret = append(exp[i].Secret, false)
				exp[i].Block = append(exp[i].Block, true)
				exp[i].Origin = append(exp[i].Origin, "scope block lab juniper policy-options")
			}
		}
	}
	return exp
}

// A block names several lists, whatever their names: each is planned, shaped
// and backed out on its own, the entries of a list that the device holds are
// not typed, a list the block does not name is never read, compared or
// changed, and the same list in two devices' renderings is two plans.
func TestPolicyOptionsSeveralLists(t *testing.T) {
	f := fixtureNamed(t, poFixture)
	lists := map[string][]string{
		"mgmt-hosts":   {"192.0.2.50/32", "192.0.2.51/32"},
		"snmp-pollers": {"198.51.100.0/24"},
		"voice-nets":   {"203.0.113.0/24"},
		"backup-srv":   {"2001:db8:20::/48"},
	}
	exp := poLists(t, lists)
	only := Options{Scope: "lab", Device: "jsw1", Sections: []string{"policy-options"}}
	plan := func(have ...string) Delta {
		c := ParseJunos(capture(t, f.raw))
		poDrop(c)
		for _, h := range have {
			c.Add(h)
		}
		return planText(t, f, exp, c.Text(), only)
	}
	// a device that has none of them, a device that has some, one with
	// others of its own and one that has all
	none := plan()
	if got := lines(none, "policy-options"); len(got) != 5 {
		t.Errorf("none: %q", got)
	}
	some := plan("set policy-options prefix-list mgmt-hosts 192.0.2.50/32", "set policy-options prefix-list voice-nets 203.0.113.0/24")
	want := []string{
		"set policy-options prefix-list backup-srv 2001:db8:20::/48",
		"set policy-options prefix-list mgmt-hosts 192.0.2.51/32",
		"set policy-options prefix-list snmp-pollers 198.51.100.0/24",
	}
	if got := lines(some, "policy-options"); !slices.Equal(got, want) {
		t.Errorf("some: %q, want %q", got, want)
	}
	own := plan("set policy-options prefix-list lab-own 192.0.2.0/24", "set policy-options prefix-list mgmt-hosts 203.0.113.99/32",
		"set policy-options prefix-list other-list 2001:db8:99::/48")
	if got := lines(own, "policy-options"); len(got) != 5 {
		t.Errorf("own: %q", got)
	}
	wantKept(t, own, "policy-options", "mgmt-hosts 203.0.113.99/32")
	for _, k := range own.Kept {
		if k.Section == "policy-options" && (strings.Contains(k.Text, "lab-own") || strings.Contains(k.Text, "other-list")) {
			t.Errorf("a list the block does not name is read as managed: %+v", k)
		}
	}
	all := plan(strings.Split(strings.TrimSpace(strings.Join(func() []string {
		var out []string
		for n, ps := range lists {
			for _, p := range ps {
				out = append(out, "set policy-options prefix-list "+n+" "+p)
			}
		}
		return out
	}(), "\n")), "\n")...)
	if sp := all.Of("policy-options"); sp.State != StateNoChange {
		t.Errorf("all: %+v", sp)
	}
	for _, d := range []Delta{none, some, own, all} {
		noPODelete(t, d, "several lists")
	}

	// the back-out names each entry on its own, for a list the device had and
	// for one the plan created alike
	var bo []string
	for _, l := range some.Backout {
		if strings.Contains(l.Text, "policy-options") {
			bo = append(bo, l.Text)
		}
	}
	bo = slices.DeleteFunc(bo, func(l string) bool { return !strings.HasPrefix(l, "delete ") })
	slices.Sort(bo)
	wantBo := []string{
		"delete policy-options prefix-list backup-srv 2001:db8:20::/48",
		"delete policy-options prefix-list mgmt-hosts 192.0.2.51/32",
		"delete policy-options prefix-list snmp-pollers 198.51.100.0/24",
	}
	if !slices.Equal(bo, wantBo) {
		t.Errorf("back-out %q, want %q", bo, wantBo)
	}

	// the shape is the change, list by list: two devices with different
	// holdings and the same missing entries have one shape, a device
	// missing another list's entry has another
	a := plan("set policy-options prefix-list mgmt-hosts 192.0.2.50/32", "set policy-options prefix-list voice-nets 203.0.113.0/24")
	b := plan("set policy-options prefix-list mgmt-hosts 192.0.2.50/32", "set policy-options prefix-list voice-nets 203.0.113.0/24",
		"set policy-options prefix-list lab-own 192.0.2.0/24")
	ha, _ := Shape(a)
	hb, _ := Shape(b)
	if ha == "" || ha != hb {
		t.Errorf("shapes %s %s", ha, hb)
	}
	c := plan("set policy-options prefix-list mgmt-hosts 192.0.2.50/32")
	if hc, _ := Shape(c); hc == ha {
		t.Errorf("a device missing another list has the same shape")
	}

	// a list the block does not name is not changed by anything: take
	// 'voice-nets' out of the rendering, and a device that holds it
	// has it left alone, with no line for it
	delete(lists, "voice-nets")
	exp = poLists(t, lists)
	d := plan("set policy-options prefix-list voice-nets 203.0.113.0/24")
	for _, l := range d.Lines {
		if strings.Contains(l.Text, "voice-nets") {
			t.Errorf("an unnamed list is typed: %q", l.Text)
		}
	}
	for _, k := range d.Kept {
		if strings.Contains(k.Text, "voice-nets") {
			t.Errorf("an unnamed list is read: %+v", k)
		}
	}
}
