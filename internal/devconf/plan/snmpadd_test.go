package plan

// The clients an add line of the Junos snmp block states (D336): the plan
// types them where the device lacks them and removes nothing of the
// community. The fixture's device has communities of its own: one with
// clients (other-example), one with none (open-example), one with a client
// list (list-example), one whose only client is restricted (restrict-example)
// and none of nms-ro.

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/rett/tacctl/internal/devconf"
)

func addFixture() fixture {
	return fixture{name: "juniper.synthetic-snmp-add", vendor: "juniper",
		raw: "juniper/synthetic-snmp-add/display-set.txt", expected: "juniper/synthetic-snmp-add/expected.txt"}
}

func addPlan(t *testing.T, mut func(c *JunosConfig), opt Options) Delta {
	t.Helper()
	if opt.Scope == "" {
		opt.Scope = "lab"
	}
	return planJ(t, addFixture(), mut, opt)
}

func hasWithheld(d Delta, prefix, stemPart string) bool {
	return slices.ContainsFunc(d.Withheld, func(w string) bool { return strings.HasPrefix(w, prefix) && strings.Contains(w, stemPart) })
}

func TestAddedClientsAreTypedWhereTheDeviceTakesThem(t *testing.T) {
	d := addPlan(t, nil, Options{})
	got := lines(d, "snmp")
	want := []string{
		"set snmp community <secret:2> clients 203.0.113.9/32", // the device's community with clients
		"set snmp community <secret:3> clients 192.0.2.50/32",  // a community it lacks: created
		"set snmp community <secret:3> clients 2001:db8::50/128",
	}
	if !slices.Equal(got, want) {
		t.Errorf("lines:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// nothing of the community is deleted, whatever the device holds
	for _, l := range d.Lines {
		if l.Op != OpSet {
			t.Errorf("a %s line: %q", l.Op, l.Text)
		}
	}
	// the device's other clients and statements of those communities are its
	// own: kept, listed, never a difference
	for _, k := range []string{"snmp community <secret:2> authorization read-only", "snmp community <secret:2> clients 192.0.2.10/32",
		"snmp community <secret:2> clients 0.0.0.0/0 restrict", "snmp community <secret:5> client-list-name TACCTL-SNMP"} {
		wantKept(t, d, "snmp", k)
	}
	// the section's reason names the block and says nothing is removed
	if why := d.Of("snmp").Why; !strings.Contains(why, "add lines of the SNMP block of scope 'lab'") {
		t.Errorf("why: %q", why)
	}
	for _, l := range d.Lines {
		if strings.Contains(l.Text, "example-") || strings.Contains(l.Shown(), "example-") {
			t.Errorf("a line shows a string: %q", l.Shown())
		}
	}
}

func TestAddedClientsAreHeldBackWhereTheyCouldShutOutPollers(t *testing.T) {
	d := addPlan(t, nil, Options{})
	for _, c := range []struct{ prefix, stem string }{
		{addedOpenPrefix, "set snmp community <secret:4> clients 192.0.2.60/32"},
		{addedListPrefix, "set snmp community <secret:5> clients 192.0.2.61/32"},
		{addedFlagPrefix, "set snmp community <secret:6> clients 198.51.100.7/32"},
	} {
		if !slices.Contains(d.Withheld, c.prefix+c.stem) {
			t.Errorf("not withheld: %s%s\n%v", c.prefix, c.stem, d.Withheld)
		}
		noLine(t, d, "snmp", c.stem)
	}
	// each reason has a warning that says the way out, and the report's item
	// says it too
	warn := strings.Join(d.Warnings, "\n")
	for _, w := range []string{"state the community with set", "the address belongs in that list", "change it by hand", "add the client by hand"} {
		if !strings.Contains(warn, w) {
			t.Errorf("no warning says %q:\n%s", w, warn)
		}
	}
	// the created community is warned about, read-only
	if !strings.Contains(warn, "creates it, with that client only and read-only (the Junos default)") {
		t.Errorf("no warning about the community the plan creates:\n%s", warn)
	}
	// other devices go on: the typed lines are still there
	wantLine(t, d, "snmp", "set snmp community <secret:2> clients 203.0.113.9/32")
}

// The first client of a community with none would shut out every poller, and
// a device that has the client already needs nothing.
func TestAddedClientNeedsAClientOnTheDevice(t *testing.T) {
	// the open community gets a permit client by hand: now the line is typed
	d := addPlan(t, add("set snmp community open-example clients 198.51.100.99/32"), Options{})
	wantLine(t, d, "snmp", "set snmp community <secret:4> clients 192.0.2.60/32")
	// the client is there already: no line, nothing withheld for it
	d = addPlan(t, add("set snmp community other-example clients 203.0.113.9/32"), Options{})
	noLine(t, d, "snmp", "203.0.113.9/32")
	for _, w := range d.Withheld {
		if strings.Contains(w, "203.0.113.9") {
			t.Errorf("withheld: %s", w)
		}
	}
}

func TestAddedClientOfADeactivatedCommunityIsNamedNotTyped(t *testing.T) {
	d := addPlan(t, func(c *JunosConfig) { c.Add("deactivate snmp community other-example") }, Options{})
	noLine(t, d, "snmp", "203.0.113.9/32")
	if !slices.Contains(d.Withheld, deactivatedWithheldPrefix+"set snmp community <secret:2> clients 203.0.113.9/32") {
		t.Errorf("withheld: %v", d.Withheld)
	}
	if !slices.ContainsFunc(d.Warnings, func(w string) bool { return strings.Contains(w, "is deactivated on the device") }) {
		t.Errorf("no warning of the deactivated community: %v", d.Warnings)
	}
	// a client the device holds, deactivated: not typed again (it is there),
	// and the plan names the deactivate line, which it never types
	d = addPlan(t, func(c *JunosConfig) {
		c.Add("set snmp community other-example clients 203.0.113.9/32")
		c.Add("deactivate snmp community other-example clients 203.0.113.9/32")
	}, Options{})
	noLine(t, d, "snmp", "203.0.113.9/32")
	if !slices.ContainsFunc(d.Warnings, func(w string) bool {
		return strings.Contains(w, "is deactivated on the device") && strings.Contains(w, "activate snmp community")
	}) {
		t.Errorf("no warning of the deactivated client: %v", d.Warnings)
	}
	for _, l := range d.Lines {
		if strings.HasPrefix(l.Text, "activate") || strings.HasPrefix(l.Text, "deactivate") {
			t.Errorf("the plan types %q", l.Text)
		}
	}
}

// A login that is shown the secrets masked cannot tell whether the device has
// the community: nothing is typed.
func TestAddedClientIsNotTypedWhereSecretsAreMasked(t *testing.T) {
	f := addFixture()
	exp := expectedSections(t, f.expected)
	cur, err := devconf.Extract(f.vendor, capture(t, f.raw), exp...)
	if err != nil {
		t.Fatal(err)
	}
	cur.SecretsVisible = false
	d, err := Plan(f.vendor, exp, cur, cur, Options{Scope: "lab"})
	if err != nil {
		t.Fatal(err)
	}
	if got := lines(d, "snmp"); len(got) != 0 {
		t.Errorf("lines: %q", got)
	}
	if !hasWithheld(d, addedMaskedPrefix, "<secret:2> clients 203.0.113.9/32") {
		t.Errorf("withheld: %v", d.Withheld)
	}
}

func TestAddedClientBackout(t *testing.T) {
	d := addPlan(t, nil, Options{})
	if !HasBackout(d) {
		t.Fatal("no back-out")
	}
	var text []string
	for _, l := range d.Backout {
		text = append(text, l.Shown())
	}
	joined := strings.Join(text, "\n")
	// the community that existed: exactly the client the plan added, and a
	// comment that says to look at the others first
	if !strings.Contains(joined, "delete snmp community <secret:2> clients 203.0.113.9/32") {
		t.Errorf("back-out:\n%s", joined)
	}
	if !strings.Contains(joined, addedBackoutNote) {
		t.Errorf("no comment about the remaining clients:\n%s", joined)
	}
	// the community the plan created goes whole: deleting its clients would
	// leave a community that answers every address
	if !strings.Contains(joined, "delete snmp community <secret:3>\n") && !strings.HasSuffix(joined, "delete snmp community <secret:3>") {
		t.Errorf("the created community is not deleted whole:\n%s", joined)
	}
	for _, l := range d.Backout {
		if l.Op == OpDelete && strings.Contains(l.Shown(), "<secret:3> clients") {
			t.Errorf("a client of the created community is deleted alone: %q", l.Text)
		}
		if l.Op == OpDelete && strings.Contains(l.Shown(), "authorization") {
			t.Errorf("more than the plan added: %q", l.Text)
		}
	}
	// the back-out undoes the plan: applied to the plan's result, the device
	// is as it was
	c := ParseJunos(capture(t, addFixture().raw))
	before := ParseJunos(c.Text())
	if err := c.Apply(d.Lines); err != nil {
		t.Fatal(err)
	}
	var apply []Line
	for _, l := range d.Backout {
		if l.Op != OpComment {
			apply = append(apply, l)
		}
	}
	if err := c.Apply(apply); err != nil {
		t.Fatal(err)
	}
	if a, b := c.Text(), before.Text(); a != b {
		t.Errorf("the back-out does not restore the device:\n%s\n--\n%s", a, b)
	}
}

// The allow-list that apply holds a plan against types only the lines the
// rendering states, and deletes nothing of such a community.
func TestAddedClientAllowList(t *testing.T) {
	f := addFixture()
	exp := expectedSections(t, f.expected)
	a := Allow{Vendor: "juniper", Expected: exp, Sections: []string{"snmp"}}
	for _, ok := range []string{"set snmp community nms-ro clients 192.0.2.50/32", "set snmp community other-example clients 203.0.113.9/32"} {
		if err := a.Check(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{
		"set snmp community other-example clients 203.0.113.10/32",         // a client the rendering does not state
		"set snmp community other-example authorization read-write",        // anything but a client
		"set snmp community other-example clients 203.0.113.9/32 restrict", // another flag than stated
		"delete snmp community other-example clients 203.0.113.9/32",
		"delete snmp community other-example clients 192.0.2.10/32",
		"delete snmp community other-example",
		"delete snmp community nms-ro",
	} {
		if err := a.Check(bad); err == nil {
			t.Errorf("the allow-list takes %q", bad)
		}
	}
	d := addPlan(t, nil, Options{})
	if err := (Allow{Vendor: "juniper", Expected: exp, Sections: d.Planned()}).CheckDelta(d); err != nil {
		t.Errorf("the plan is refused by its own allow-list: %v", err)
	}
}

// --converge removes nothing of a community that is only added to, whatever
// the device holds.
func TestAddedCommunityIsNeverCleanedUp(t *testing.T) {
	for _, from := range []string{"", "192.0.2.50"} {
		d := addPlan(t, addMany("set snmp community other-example clients 203.0.113.77/32", "set snmp community open-example view all"),
			Options{Converge: true, From: from})
		for _, l := range d.Cleanup.Lines {
			if strings.Contains(l.Text, "snmp community") && !strings.Contains(l.Text, "<other") {
				t.Errorf("the cleanup removes %q", l.Text)
			}
		}
		for _, e := range d.Extras {
			if e.Section == "snmp" && strings.Contains(e.Text, "snmp community <secret:") && len(e.Remove) > 0 {
				t.Errorf("an extra of an added community has a removal: %+v", e)
			}
		}
	}
}

// A block of set lines is planned as it was: the community is owned whole.
func TestSetCommunityIsStillOwnedWhole(t *testing.T) {
	d := planJ(t, blockFixture(t), addMany("set snmp community nms-ro clients 203.0.113.0/24"), blockOpt)
	wantLine(t, d, "snmp", "delete snmp community <secret:2> clients 203.0.113.0/24")
}

// A community the device holds as a bare 'set snmp community <string>' (no
// clients, no client list) answers every address: its first client would shut
// the other pollers out, so the line is withheld as open and the plan does not
// say it creates the community.
func TestAddedClientOfABareCommunityIsHeldBackAsOpen(t *testing.T) {
	d := addPlan(t, func(c *JunosConfig) {
		c.Remove("set snmp community open-example authorization read-only")
		c.Add("set snmp community open-example")
	}, Options{})
	stem := "set snmp community <secret:4> clients 192.0.2.60/32"
	if !slices.Contains(d.Withheld, addedOpenPrefix+stem) {
		t.Errorf("not withheld as open: %v", d.Withheld)
	}
	noLine(t, d, "snmp", stem)
	for _, w := range d.Warnings {
		if strings.Contains(w, "<secret:4>") && strings.Contains(w, "creates it") {
			t.Errorf("a bare community is said to be created: %q", w)
		}
	}
}

// The only permit clients of the community are deactivated: it is open in
// effect, so the line is withheld as open.
func TestAddedClientOfACommunityWhoseClientsAreDeactivatedIsHeldBack(t *testing.T) {
	d := addPlan(t, func(c *JunosConfig) {
		c.Add("set snmp community open-example clients 198.51.100.99/32")
		c.Add("deactivate snmp community open-example clients 198.51.100.99/32")
	}, Options{})
	stem := "set snmp community <secret:4> clients 192.0.2.60/32"
	if !slices.Contains(d.Withheld, addedOpenPrefix+stem) {
		t.Errorf("not withheld as open: %v", d.Withheld)
	}
	noLine(t, d, "snmp", stem)
	// the community is only a deactivated client: it exists, so it is not created
	d = addPlan(t, func(c *JunosConfig) {
		c.Remove("set snmp community open-example authorization read-only")
		c.Add("set snmp community open-example clients 198.51.100.99/32")
		c.Add("deactivate snmp community open-example clients 198.51.100.99/32")
	}, Options{})
	if !slices.Contains(d.Withheld, addedOpenPrefix+stem) {
		t.Errorf("not withheld as open: %v", d.Withheld)
	}
	noLine(t, d, "snmp", stem)
}

// A community a configuration group supplies is not stated directly: its
// clients cannot be told, so the line is withheld and the plan does not say it
// creates the community.
func TestAddedClientOfAGroupCommunityIsHeldBack(t *testing.T) {
	f := addFixture()
	exp := expectedSections(t, f.expected)
	full := ParseJunos(capture(t, f.raw))
	plain := ParseJunos(capture(t, f.raw))
	for _, s := range []string{"set snmp community open-example authorization read-only"} {
		plain.Remove(s)
	}
	cur, err := devconf.Extract(f.vendor, full.Text(), exp...)
	if err != nil {
		t.Fatal(err)
	}
	pl, err := devconf.Extract(f.vendor, plain.Text(), exp...)
	if err != nil {
		t.Fatal(err)
	}
	d, err := Plan(f.vendor, exp, cur, pl, Options{Scope: "lab", Class: f.class, Syntax: f.syntax()})
	if err != nil {
		t.Fatal(err)
	}
	stem := "set snmp community <secret:4> clients 192.0.2.60/32"
	if !hasWithheld(d, addedGroupPrefix, stem) {
		t.Errorf("not withheld as group-supplied: %v", d.Withheld)
	}
	noLine(t, d, "snmp", stem)
	for _, w := range d.Warnings {
		if strings.Contains(w, "<secret:4>") && strings.Contains(w, "creates it") {
			t.Errorf("a group community is said to be created: %q", w)
		}
	}
}

// Nothing of these cases is typed, so the plan has no back-out for them.
func TestAddedClientHeldBackHasNoBackoutLine(t *testing.T) {
	d := addPlan(t, func(c *JunosConfig) {
		c.Remove("set snmp community open-example authorization read-only")
		c.Add("set snmp community open-example")
	}, Options{})
	for _, l := range d.Backout {
		if strings.Contains(l.Shown(), "<secret:4>") {
			t.Errorf("the back-out names a community the plan did not touch: %q", l.Shown())
		}
	}
}

// The whole snmp hierarchy deactivated on the device: nothing under it is in
// force, so a client typed under it is not either. The plan holds the clients
// of the add lines back the way it does a deactivated community and names the
// deactivate line; the set lines of the block are typed as before, with a
// warning (a set does not make the hierarchy live).
func TestAddedClientUnderADeactivatedSNMPHierarchyIsNamedNotTyped(t *testing.T) {
	d := addPlan(t, func(c *JunosConfig) { c.Add("deactivate snmp") }, Options{})
	for _, got := range lines(d, "snmp") {
		if strings.Contains(got, "clients") {
			t.Errorf("a client is typed under a deactivated snmp: %q", got)
		}
	}
	for _, stem := range []string{
		"set snmp community <secret:2> clients 203.0.113.9/32",
		"set snmp community <secret:3> clients 192.0.2.50/32",
		"set snmp community <secret:3> clients 2001:db8::50/128",
	} {
		if !slices.Contains(d.Withheld, deactivatedWithheldPrefix+stem) {
			t.Errorf("%s is not held back with the deactivate reason: %v", stem, d.Withheld)
		}
	}
	if !slices.ContainsFunc(d.Warnings, func(w string) bool {
		return strings.Contains(w, "'snmp' is deactivated on the device") && strings.Contains(w, "type 'activate snmp'")
	}) {
		t.Errorf("no warning that names the deactivate line: %v", d.Warnings)
	}
	for _, l := range d.Lines {
		if strings.HasPrefix(l.Text, "activate") || strings.HasPrefix(l.Text, "deactivate") {
			t.Errorf("the plan types %q", l.Text)
		}
	}
}

// A set line of the block the device lacks, under a snmp the device holds
// deactivated, is typed as it was before (the plan owns the statement and a
// person activates the hierarchy), and the warning names the deactivate line.
func TestSetLinesUnderADeactivatedSNMPHierarchyAreTypedWithAWarning(t *testing.T) {
	dropLocation := func(c *JunosConfig) {
		c.stmts = slices.DeleteFunc(c.stmts, func(s jstmt) bool { return len(s.path) >= 2 && s.path[0] == "snmp" && s.path[1] == "location" })
	}
	before := addPlan(t, dropLocation, Options{})
	after := addPlan(t, func(c *JunosConfig) { dropLocation(c); c.Add("deactivate snmp") }, Options{})
	want := lines(before, "snmp")
	var typed []string
	for _, l := range lines(after, "snmp") {
		typed = append(typed, l)
	}
	if !slices.Contains(typed, `set snmp location "Rack 4, DC1"`) {
		t.Fatalf("the location is not typed: %q", typed)
	}
	for _, l := range want {
		if !strings.Contains(l, "clients") && !slices.Contains(typed, l) {
			t.Errorf("%q was typed before and is not now", l)
		}
	}
	if !slices.ContainsFunc(after.Warnings, func(w string) bool {
		return strings.Contains(w, "'snmp' is deactivated on the device") && strings.Contains(w, "type 'activate snmp'")
	}) {
		t.Errorf("no warning that names the deactivate line: %v", after.Warnings)
	}
}

// Community strings that hold a blank (the device prints them in double
// quotes) are secrets like any other: through the plan, its report, its JSON,
// its back-out and the back-out tacctl keeps, no part of a string is shown
// outside the regions a person pastes, and none is stored. The first of the two
// is the device's own community that the block adds a client to, the second is
// created by the line that adds its client.
func TestQuotedCommunityStringsWithABlankAreNeverShownOrStored(t *testing.T) {
	f := fixtureNamed(t, "juniper.synthetic-snmp-blank")
	exp, cur, plain := f.load(t)
	d, err := Plan(f.vendor, exp, cur, plain, f.options())
	if err != nil {
		t.Fatal(err)
	}
	snmp := lines(d, "snmp")
	wantLines := []string{
		`set snmp community "example ro" clients 203.0.113.9/32`,
		`set snmp community "example nms" clients 192.0.2.50/32`,
		`set snmp community "example nms" clients 2001:db8::50/128`,
	}
	// the planned lines are the ones to type: the strings are in them, as the
	// device takes them (the report is told by the marks)
	for _, w := range wantLines {
		if !slices.Contains(snmp, w) && !slices.Contains(snmp, strings.NewReplacer(`"example ro"`, "<secret:2>", `"example nms"`, "<secret:3>").Replace(w)) {
			t.Errorf("no line %q in %q", w, snmp)
		}
	}
	// the strings and their words, outside the lines that are pasted
	leaks := func(name, text string) {
		t.Helper()
		var seen []string
		in := false
		for _, l := range strings.Split(text, "\n") {
			switch {
			case strings.Contains(l, "PASTE FROM HERE") || strings.Contains(l, "BACK-OUT FROM HERE"):
				in = true
			case strings.Contains(l, "PASTE TO HERE") || strings.Contains(l, "BACK-OUT TO HERE"):
				in = false
			case !in:
				seen = append(seen, l)
			}
		}
		out := strings.Join(seen, "\n")
		for _, bad := range []string{"example ro", "example nms", `"example`, `ro"`, `nms"`} {
			if strings.Contains(out, bad) {
				t.Errorf("%s shows %q outside the region:\n%s", name, bad, out)
			}
		}
		for _, w := range strings.Fields(out) {
			if w == "example" || w == "ro" || w == "nms" {
				t.Errorf("%s shows the word %q outside the region:\n%s", name, w, out)
			}
		}
	}
	h, w := f.header(), Wrapper{ConfirmMinutes: 5}
	leaks("the plan", Block(d, h, w))
	bo, err := Backout(d, h, w)
	if err != nil {
		t.Fatal(err)
	}
	leaks("the back-out", bo)
	js, err := JSON(d, h, w)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"example ro", "example nms"} {
		if strings.Contains(string(js), bad) {
			t.Errorf("the JSON shows %q", bad)
		}
	}
	// the back-out that is stored holds a mark where the line holds a string,
	// and nothing derived from it
	// (a plan of the clients alone has nothing that holds no string to keep,
	// and keeps nothing; with the authentication order missing too, it keeps
	// that line and the marks of the others)
	if _, err := StoredBackout(d, h, w); !errors.Is(err, ErrNoBackout) {
		t.Errorf("the plan of the clients alone keeps a back-out: %v", err)
	}
	withOrder := planJ(t, f, func(c *JunosConfig) {
		c.stmts = slices.DeleteFunc(c.stmts, func(s jstmt) bool {
			return len(s.path) >= 2 && s.path[0] == "system" && s.path[1] == "authentication-order"
		})
	}, f.options())
	kept, err := StoredBackout(withOrder, h, w)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"example ro", "example nms", `"example`, `ro"`, `nms"`} {
		if strings.Contains(kept, bad) {
			t.Errorf("the stored back-out holds %q:\n%s", bad, kept)
		}
	}
	for _, w := range strings.Fields(kept) {
		if w == "example" || w == "ro" || w == "nms" {
			t.Errorf("the stored back-out holds the word %q:\n%s", w, kept)
		}
	}
	for _, want := range []string{"delete system authentication-order", "type yourself, with its own value: delete snmp community <secret:3>",
		"type yourself, with its own value: delete snmp community <secret:2> clients 203.0.113.9/32"} {
		if !strings.Contains(kept, want) {
			t.Errorf("the stored back-out lacks %q:\n%s", want, kept)
		}
	}
}
