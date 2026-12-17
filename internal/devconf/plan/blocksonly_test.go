package plan

// --blocks (D342, 0.2.31): the statements a scope's or a device's block states,
// in every section, and nothing else of what tacctl renders. Each test here
// fails without the part of blocksonly.go (or of Plan) it names.

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/rett/tacctl/internal/devconf"
	"github.com/rett/tacctl/internal/devices"
)

var blocksOpt = Options{Scope: "lab", Blocks: true}

// wideOpt is the plan without --blocks of the same scope.
var wideOpt = Options{Scope: "lab"}

// blockStatementGone is the one statement of the block the device lacks.
const blockStatementGone = "set snmp community nms-ro clients 192.0.2.50/32"

// baselineOther is what the fixture's device differs from its rendering in
// before any drift: a server of its own in the aaa section.
const baselineOther = 1

// driftElsewhere is what a device that differs everywhere but in its block
// does: an accounting destination (aaa), a location, a client list of
// tacctl's own community (the structured snmp settings) and a role.
func driftElsewhere(c *JunosConfig) {
	c.Remove("set system accounting destination tacplus")
	c.Remove(`set snmp location "Rack 4, DC1"`)
	c.Remove("set snmp community lab-ro-community client-list-name TACCTL-SNMP")
	c.Remove("set system login class RO-CLASS permissions network")
}

func driftAndBlock(c *JunosConfig) {
	driftElsewhere(c)
	c.Remove(blockStatementGone)
}

// A device with AAA and structured-snmp drift and one block statement missing
// gets the block statement alone; the rest is counted, not typed.
func TestBlocksOnlyTypesTheBlockStatementAlone(t *testing.T) {
	f := blockFixture(t)
	full := planJ(t, f, driftAndBlock, wideOpt)
	only := planJ(t, f, driftAndBlock, blocksOpt)
	// what a plan without --blocks types: the block statement and the rest
	for _, want := range []string{"accounting destination tacplus", `snmp location "Rack 4, DC1"`, "client-list-name", "permissions network"} {
		if !slices.ContainsFunc(lines(full, ""), func(l string) bool { return strings.Contains(l, want) }) {
			t.Errorf("the plan without --blocks lacks %q:\n%s", want, strings.Join(lines(full, ""), "\n"))
		}
	}
	got := lines(only, "")
	if len(got) != 1 || got[0] != "set snmp community <secret:2> clients 192.0.2.50/32" {
		t.Errorf("--blocks types:\n%s", strings.Join(got, "\n"))
	}
	if !only.BlocksOnly || only.OtherDifferences != baselineOther+4 {
		t.Errorf("blocks-only %v, %d other differences (want %d)", only.BlocksOnly, only.OtherDifferences, baselineOther+4)
	}
	for _, s := range []string{devconf.SectionAAA, devconf.SectionRoles, devconf.SectionMgmtACL} {
		if sp := only.Of(s); sp.State != StateNotSelected {
			t.Errorf("section %s is %q, want %q", s, sp.State, StateNotSelected)
		}
	}
	if only.Of("snmp").Statements != 1 {
		t.Errorf("snmp counts %d statements", only.Of("snmp").Statements)
	}
	// what it does not type is not in the back-out or the shape
	for _, l := range only.Backout {
		if !strings.Contains(l.Text, "clients 192.0.2.50/32") {
			t.Errorf("the back-out holds %q", l.Text)
		}
	}
	_, shape := Shape(only)
	for _, l := range shape {
		if strings.Contains(l, "accounting") || strings.Contains(l, "location") || strings.Contains(l, "client-list-name") {
			t.Errorf("the shape holds %q", l)
		}
	}
}

// The shape of a blocks-only plan is the plan's own: the same statements on a
// device that differs nowhere else make the same shape, and the plan without
// --blocks of the drifting device makes another.
func TestBlocksOnlyShapeIsTheChangesOwn(t *testing.T) {
	f := blockFixture(t)
	gone := func(c *JunosConfig) { c.Remove(blockStatementGone) }
	clean := planJ(t, f, gone, wideOpt)
	only := planJ(t, f, driftAndBlock, blocksOpt)
	wide := planJ(t, f, driftAndBlock, wideOpt)
	h := func(d Delta) string { s, _ := Shape(d); return s }
	if h(only) == "" || h(only) != h(clean) {
		t.Errorf("shapes: blocks-only %q, the same statement alone %q", h(only), h(clean))
	}
	if h(only) == h(wide) {
		t.Errorf("a blocks-only plan has the shape of the wider one: %q", h(wide))
	}
	if _, l := Shape(planJ(t, f, driftElsewhere, blocksOpt)); len(l) != 0 {
		t.Errorf("shape lines of a plan with nothing typed: %q", l)
	}
}

// The proof: the device after the typed statement lands is right in its
// blocks and still differs elsewhere. The plan made of it is empty and says
// how much is left; the plan without --blocks is not empty.
func TestBlocksOnlyJudgesTheBlockStatementsAlone(t *testing.T) {
	f := blockFixture(t)
	only := planJ(t, f, driftAndBlock, blocksOpt)
	c := ParseJunos(capture(t, f.raw))
	driftAndBlock(c)
	if err := c.Apply(only.Lines); err != nil {
		t.Fatal(err)
	}
	exp := expectedSections(t, f.expected)
	after := planText(t, f, exp, c.Text(), blocksOpt)
	if !after.Empty() || after.OtherDifferences != baselineOther+4 {
		t.Errorf("after the apply: empty %v, %d other differences: %q", after.Empty(), after.OtherDifferences, lines(after, ""))
	}
	if wide := planText(t, f, exp, c.Text(), wideOpt); wide.Empty() {
		t.Error("the plan without --blocks is empty: the device differs elsewhere")
	}
	// the statement is missing still: the read-back says so
	c2 := ParseJunos(capture(t, f.raw))
	driftAndBlock(c2)
	if still := planText(t, f, exp, c2.Text(), blocksOpt); still.Empty() {
		t.Error("a device that lacks the block statement reads as right")
	}
	h := Header{Device: "jsw1", Scope: "lab", Vendor: "juniper"}
	if rep := Report(after, h, Wrapper{}); !strings.Contains(rep, "CONSISTENT: nothing to paste; blocks only: 5 other differences left.") {
		t.Errorf("the report:\n%s", rep)
	}
	if st := StatusFor(after, h); !st.BlocksOnly || st.OtherDifferences != 5 {
		t.Errorf("the status: %+v", st)
	}
	if got := Cover([]DeviceStatus{StatusFor(after, h)}); !strings.Contains(got, "blocks only: 5 other differences left") {
		t.Errorf("the cover:\n%s", got)
	}
}

// A device that differs only elsewhere has nothing to type, whatever drifts,
// and one other difference reads singular.
func TestBlocksOnlyDifferingElsewhereIsNothingToType(t *testing.T) {
	f := blockFixture(t)
	d := planJ(t, f, driftElsewhere, blocksOpt)
	if !d.Empty() || d.OtherDifferences != baselineOther+4 {
		t.Errorf("empty %v, %d other: %q", d.Empty(), d.OtherDifferences, lines(d, ""))
	}
	if got := OtherLeftWords(1); got != "blocks only: 1 other difference left" {
		t.Errorf("%q", got)
	}
	if got := OtherLeftWords(5); got != "blocks only: 5 other differences left" {
		t.Errorf("%q", got)
	}
	if d := planJ(t, f, nil, blocksOpt); d.OtherDifferences != baselineOther || !d.Empty() {
		t.Errorf("a device that agrees: %d, %q", d.OtherDifferences, lines(d, ""))
	}
}

// What a block owns whole is the block's: a client or a client list the device
// holds under a block's community goes, as without --blocks, with the same
// words.
func TestBlocksOnlyOwnedCommunityStillLosesWhatItDoesNotState(t *testing.T) {
	f := blockFixture(t)
	mut := func(c *JunosConfig) {
		driftElsewhere(c)
		_ = c.Apply([]Line{{Op: OpSet, Text: "set snmp community nms-ro clients 203.0.113.0/24"}, {Op: OpSet, Text: "set snmp community nms-ro client-list-name OTHER-LIST"}})
	}
	only := planJ(t, f, mut, blocksOpt)
	want := []string{"delete snmp community <secret:2> client-list-name OTHER-LIST", "delete snmp community <secret:2> clients 203.0.113.0/24"}
	if got := sorted(lines(only, "")); !slices.Equal(got, sorted(want)) {
		t.Errorf("--blocks types:\n%s", strings.Join(got, "\n"))
	}
	full := planJ(t, f, mut, wideOpt)
	for _, w := range full.Warnings {
		if !slices.Contains(only.Warnings, w) {
			t.Errorf("the plan without --blocks warns %q and --blocks does not", w)
		}
	}
	// the section's words are the block's alone: what tacctl renders of
	// itself is not typed, so it is not described
	if why := only.Of("snmp").Why; why == "" || !strings.Contains(full.Of("snmp").Why, why) {
		t.Errorf("the section's words:\n%q\nwithout --blocks:\n%q", why, full.Of("snmp").Why)
	}
}

// What tacctl states of itself in the snmp section (the client list, the
// contact, the description, its own community) is not a block statement.
func TestBlocksOnlyLeavesTacctlsOwnSnmpAlone(t *testing.T) {
	f := blockFixture(t)
	mut := func(c *JunosConfig) {
		c.Remove("set snmp client-list TACCTL-SNMP 192.0.2.10/32")
		c.Remove(`set snmp contact "NOC <noc@example.net>"`)
		c.Remove(`set snmp description "Core switch"`)
		c.Remove("set snmp community lab-ro-community authorization read-only")
	}
	if full := planJ(t, f, mut, wideOpt); len(lines(full, "snmp")) < 4 {
		t.Fatalf("the plan without --blocks types only %q", lines(full, "snmp"))
	}
	d := planJ(t, f, mut, blocksOpt)
	if got := lines(d, ""); len(got) != 0 {
		t.Errorf("--blocks types %q", got)
	}
	if d.OtherDifferences != baselineOther+4 {
		t.Errorf("%d other differences, want %d", d.OtherDifferences, baselineOther+4)
	}
}

// The usage errors: a section with no block, --converge, a WTI unit.
func TestBlocksOnlyUsageErrors(t *testing.T) {
	f := blockFixture(t)
	exp := expectedSections(t, f.expected)
	cur, err := devconf.Extract(f.vendor, capture(t, f.raw), exp...)
	if err != nil {
		t.Fatal(err)
	}
	for name, o := range map[string]Options{
		"sections with no block": {Scope: "lab", Blocks: true, Sections: []string{devconf.SectionMgmtACL, devconf.SectionAAA}},
		"--converge":             {Scope: "lab", Blocks: true, Converge: true},
		"mgmt-acl alone":         {Scope: "lab", Blocks: true, Sections: []string{devconf.SectionMgmtACL}},
	} {
		if _, err := Plan(f.vendor, exp, cur, cur, o); !errors.Is(err, ErrUsage) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// a section with a block, named with one that has none, narrows
	d, err := Plan(f.vendor, exp, cur, cur, Options{Scope: "lab", Blocks: true, Sections: []string{devconf.SectionAAA, devconf.SectionSNMP}})
	if err != nil {
		t.Fatal(err)
	}
	if d.Of("snmp").State == StateNotSelected || d.Of("aaa").State != StateNotSelected {
		t.Errorf("snmp %q, aaa %q", d.Of("snmp").State, d.Of("aaa").State)
	}
	if _, err := Plan("wti", exp, cur, cur, Options{Blocks: true}); !errors.Is(err, ErrUsage) {
		t.Errorf("wti: %v", err)
	}
}

// The management filter's permit-snmp term carries a block's clients and is
// not a block statement: when the device has the filter, the plan would change
// the term and the plan types something of SNMP, --blocks leaves the term and
// warns, naming --section mgmt-acl. A plan that changes nothing of SNMP, or a
// device without tacctl's management filter, says nothing of it.
func TestBlocksOnlyWarnsOfAPermitSNMPTermItLeaves(t *testing.T) {
	f := blockFixture(t)
	term := "set firewall family inet filter MGMT-ACL term permit-snmp from source-address 198.51.100.0/24"
	d := planJ(t, f, func(c *JunosConfig) { c.Remove(term); c.Remove(blockStatementGone) }, blocksOpt)
	if got := lines(d, ""); len(got) != 1 || len(lines(d, "snmp")) != 1 {
		t.Errorf("--blocks types %q", got)
	}
	if !slices.Contains(d.Warnings, permitSNMPWarning) || !strings.Contains(permitSNMPWarning, "--section mgmt-acl") {
		t.Errorf("warnings: %q", d.Warnings)
	}
	if d.OtherDifferences != baselineOther+1 {
		t.Errorf("%d other differences", d.OtherDifferences)
	}
	// the term alone differs: the plan types nothing of SNMP
	d = planJ(t, f, func(c *JunosConfig) { c.Remove(term) }, blocksOpt)
	if len(lines(d, "")) != 0 || slices.Contains(d.Warnings, permitSNMPWarning) {
		t.Errorf("a plan with no SNMP line: types %q, warnings %q", lines(d, ""), d.Warnings)
	}
	// a device without tacctl's management filter
	d = planJ(t, f, func(c *JunosConfig) {
		c.stmts = slices.DeleteFunc(c.stmts, func(s jstmt) bool { return slices.Contains(s.path, "MGMT-ACL") })
		c.Remove(blockStatementGone)
	}, blocksOpt)
	if len(lines(d, "snmp")) != 1 || slices.Contains(d.Warnings, permitSNMPWarning) {
		t.Errorf("no management filter: types %q, warnings %q", lines(d, ""), d.Warnings)
	}
	d = planJ(t, f, func(c *JunosConfig) {
		c.Remove("set firewall family inet filter MGMT-ACL term permit-mgmt from source-address 198.51.100.0/24")
		c.Remove(blockStatementGone)
	}, blocksOpt)
	if slices.Contains(d.Warnings, permitSNMPWarning) {
		t.Errorf("a warning of the permit-snmp term: %q", d.Warnings)
	}
	if d := planJ(t, f, nil, blocksOpt); slices.Contains(d.Warnings, permitSNMPWarning) {
		t.Errorf("a device that agrees warns: %q", d.Warnings)
	}
}

// The owner's device has its own filter on lo0 and no management filter of
// tacctl's: a --blocks plan of a list entry says nothing of permit-snmp.
func TestBlocksOnlyNoPermitSNMPWarningWithoutTheManagementFilter(t *testing.T) {
	var keep []string
	for _, l := range strings.Split(fwDevice(t, ownerDeny), "\n") {
		if !strings.Contains(l, "MGMT-ACL") {
			keep = append(keep, l)
		}
	}
	o := jointOpt
	o.Blocks = true
	d := jointPlan(t, strings.Join(keep, "\n"), "", "", fwLists, fwLists+"set policy-options prefix-list mgmt-hosts 192.0.2.50/32\n", nil, o)
	if len(typedLines(d)) != 1 || slices.Contains(d.Warnings, permitSNMPWarning) {
		t.Errorf("typed %q, warnings %q", typedLines(d), d.Warnings)
	}
}

// The guards judge what --blocks types: the lock-out judgement sees the same
// lines with every other section drifting, so what it holds back is held back
// the same, and the lines the selection dropped are not counted as typed.
func TestBlocksOnlyGuardsJudgeWhatIsTyped(t *testing.T) {
	o := jointOpt
	o.From = "203.0.113.50"
	dev := fwDevice(t, jp+"ops from source-address 203.0.113.0/24\n"+jp+"ops then accept\n"+jp+"rest then discard\n"+fwLo0)
	b := jp + "only from source-prefix-list mgmt-hosts except\n" + jp + "only then discard\ninsert firewall family inet filter edge-in term only before term ops\n"
	wide := jointPlan(t, dev, b, b, fwLists, fwLists, nil, o)
	o.Blocks = true
	only := jointPlan(t, dev, b, b, fwLists, fwLists, nil, o)
	if only.OtherDifferences == 0 {
		t.Fatal("the device does not differ elsewhere: the test proves nothing")
	}
	if len(lines(wide, "snmp")) == 0 {
		t.Fatalf("the plan without --blocks types no line of another section: %q", lines(wide, ""))
	}
	if got := typedLines(only); len(got) != 0 {
		t.Errorf("the plan types %q", got)
	}
	if n := len(lines(only, "aaa")) + len(lines(only, "roles")) + len(lines(only, "mgmt-acl")) + len(lines(only, "snmp")); n != 0 {
		t.Errorf("--blocks types %q", lines(only, ""))
	}
	if !slices.Equal(only.Withheld, wide.Withheld) || len(only.Withheld) == 0 {
		t.Errorf("held back:\n%q\nwithout --blocks:\n%q", only.Withheld, wide.Withheld)
	}
	if len(only.Held) != len(wide.Held) || len(only.Held) == 0 {
		t.Errorf("Held: %d against %d", len(only.Held), len(wide.Held))
	}
	// a login of the list, which the filter lets in: the term is decided,
	// and the plan is typed, the inserts included
	o.From = "198.51.100.7"
	dev = fwDevice(t, jp+"ops from source-address 203.0.113.0/24\n"+jp+"ops from source-address 198.51.100.0/24\n"+jp+"ops then accept\n"+jp+"rest then discard\n"+fwLo0)
	if got := lines(jointPlan(t, dev, b, b, fwLists, fwLists, nil, o), "firewall"); len(got) != 3 {
		t.Errorf("an address the term decides: the plan types %q", got)
	}
}

// An entry the block requires absent, an entry added and a changed action are
// block statements: typed, and judged together as without --blocks.
func TestBlocksOnlyTypesAbsentAddAndInsertLines(t *testing.T) {
	dev := fwDevice(t, jp+"a from source-prefix-list mgmt-hosts\n"+jp+"a then accept\n"+jp+"b from source-prefix-list ops-hosts\n"+jp+"b then accept\n"+jp+"rest then discard\n"+
		"set policy-options prefix-list mgmt-hosts 192.0.2.9/32\nset policy-options prefix-list ops-hosts 198.51.100.0/24\n"+fwLo0)
	b := jp + "b from source-prefix-list ops-hosts\n" + jp + "b then discard\n"
	l := "set policy-options prefix-list mgmt-hosts 203.0.113.9/32\n"
	rm := []devices.Removal{poRemoval("mgmt-hosts", "192.0.2.9/32")}
	wide := jointPlan(t, dev, b, b, l, l, rm, jointOpt)
	o := jointOpt
	o.Blocks = true
	only := jointPlan(t, dev, b, b, l, l, rm, o)
	if got := typedLines(only); len(got) != 4 || !slices.Equal(got, typedLines(wide)) || len(only.Withheld) != 0 {
		t.Errorf("--blocks types %q (without: %q), withheld %q", got, typedLines(wide), only.Withheld)
	}
	if !slices.Contains(lines(only, "policy-options"), "delete policy-options prefix-list mgmt-hosts 192.0.2.9/32") {
		t.Errorf("the absent entry's delete: %q", lines(only, "policy-options"))
	}
	if got, want := only.Of("policy-options").Statements, wide.Of("policy-options").Statements; got != want || got == 0 {
		t.Errorf("policy-options counts %d, without --blocks %d", got, want)
	}
	// the same removal and a change that would cut the login off: held, as
	// without --blocks
	l = "set policy-options prefix-list mgmt-hosts 192.0.2.9/32\n"
	rm = []devices.Removal{poRemoval("mgmt-hosts", "198.51.100.0/24")}
	only = jointPlan(t, dev, b, b, l, l, rm, o)
	if got := typedLines(only); len(got) != 0 || !heldWith(only, removalHeldPrefix, "mgmt-hosts 198.51.100.0/24", "could be cut off") {
		t.Errorf("--blocks types %q, withheld %q", got, only.Withheld)
	}
}

// The additions' guard, with the device's other sections drifting: the entry
// that would turn the login into a discard is held back, naming the filter.
func TestBlocksOnlyHoldsWhatTheAdditionGuardHolds(t *testing.T) {
	device := fwDevice(t, listAddFilter+fwLo0)
	lists := "set policy-options prefix-list blocked 198.51.100.0/24\n"
	o := fwOpt
	o.Blocks = true
	d := listAddPlan(t, device, lists, lists, o)
	if got := lines(d, "policy-options"); len(got) != 0 {
		t.Errorf("the plan types %q", got)
	}
	if !fwHas(d.Withheld, additionHeldPrefix) || !fwHas(d.Withheld, "could be cut off") || !fwHas(d.Withheld, "lo0 unit 0 family inet input") {
		t.Errorf("withheld %q", d.Withheld)
	}
	if d.OtherDifferences == 0 {
		t.Error("the device does not differ elsewhere")
	}
}

// The IOS blocks: the snmp block's lines, and nothing of the aaa section the
// device lacks.
func TestBlocksOnlyIOS(t *testing.T) {
	f := fixtureNamed(t, "cisco.synthetic-block-new")
	wide := planI(t, f, nil, wideOpt)
	only := planI(t, f, nil, blocksOpt)
	if got, want := lines(only, "snmp"), lines(wide, "snmp"); !slices.Equal(got, want) || len(got) == 0 {
		t.Errorf("snmp lines:\n%q\nwithout --blocks:\n%q", got, want)
	}
	if len(lines(wide, "aaa")) == 0 {
		t.Fatal("the plan without --blocks types no aaa lines: the test proves nothing")
	}
	for _, s := range []string{"aaa", "roles", "mgmt-acl"} {
		if got := lines(only, s); len(got) != 0 {
			t.Errorf("%s: %q", s, got)
		}
	}
	if only.OtherDifferences == 0 || !only.BlocksOnly {
		t.Errorf("blocks-only %v, %d other", only.BlocksOnly, only.OtherDifferences)
	}
}

// pollerPlan plans the device whose lo0 filter reads the prefix lists
// (mgmt-hosts, snmp-pollers) against a block that adds clients to a
// community and, optionally, entries to the lists.
func pollerPlan(t *testing.T, clients []string, lists string, opt Options) Delta {
	t.Helper()
	exp := fwExpected(t, jp+"allow-mgmt-extra then accept\n", lists)
	var stmts []string
	for _, c := range clients {
		stmts = append(stmts, "set snmp community nms-ro clients "+c)
	}
	for i := range exp {
		if exp[i].Name == devconf.SectionSNMP {
			// the marks are by position: the rendering's own lines have none
			exp[i].Block = make([]bool, len(exp[i].Lines))
			for _, s := range stmts {
				exp[i].Lines = append(exp[i].Lines, s)
				exp[i].Secret = append(exp[i].Secret, true)
				exp[i].Block = append(exp[i].Block, true)
			}
		}
	}
	device := fwDevice(t, fwReal+fwLo0)
	cur, err := devconf.Extract("juniper", device, exp...)
	if err != nil {
		t.Fatal(err)
	}
	d, err := Plan("juniper", exp, cur, cur, opt)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func pollerWarned(d Delta) []string {
	var out []string
	for _, w := range d.Warnings {
		if strings.Contains(w, pollerAdded) || strings.Contains(w, "an SNMP client of the device") {
			out = append(out, w)
		}
	}
	return out
}

// A poller the plan adds that the device's own filter does not accept is
// named with the filter, where it is applied and the address; one that the
// filter accepts, or that the plan's own list entries make it accept, is not.
// The filter is the device's: nothing here names it by anything but its
// statements. The plan says the same with and without --blocks.
func TestBlocksOnlyWarnsOfAPollerTheDevicesFilterTurnsAway(t *testing.T) {
	o := fwOpt
	o.Blocks = true
	lists := fwLists
	d := pollerPlan(t, []string{"192.0.2.50/32"}, lists, o)
	w := pollerWarned(d)
	if len(w) != 1 || !strings.Contains(w[0], "the filter edge-in (applied on lo0 unit 0 family inet input)") ||
		!strings.Contains(w[0], "udp port 161 from 192.0.2.50/32") {
		t.Fatalf("warnings: %q", d.Warnings)
	}
	// a client the filter accepts through the list it reads
	if w := pollerWarned(pollerPlan(t, []string{"198.51.100.7/32"}, lists, o)); len(w) != 0 {
		t.Errorf("an accepted poller warns: %q", w)
	}
	// the plan's own entry of the list makes it accepted afterwards
	extra := lists + "set policy-options prefix-list mgmt-hosts 192.0.2.50/32\n"
	if w := pollerWarned(pollerPlan(t, []string{"192.0.2.50/32"}, extra, o)); len(w) != 0 {
		t.Errorf("a poller the plan's own list entry admits warns: %q", w)
	}
	// without --blocks the plan says the same: one rule for every plan
	if w2 := pollerWarned(pollerPlan(t, []string{"192.0.2.50/32"}, lists, fwOpt)); !slices.Equal(w2, w) {
		t.Errorf("without --blocks: %q", w2)
	}
	// it is a warning: the line is typed
	if got := lines(d, "snmp"); len(got) == 0 || !strings.Contains(strings.Join(got, "\n"), "clients 192.0.2.50/32") {
		t.Errorf("snmp lines: %q", got)
	}
}

// The IOS system block is a block's whole: the new device gets its lines as
// without --blocks, and the aaa section it lacks is counted, not typed.
func TestBlocksOnlyIOSSystemBlock(t *testing.T) {
	f := fixtureNamed(t, "cisco.synthetic-system-new")
	exp, cur, plain := f.load(t)
	wide, err := Plan(f.vendor, exp, cur, plain, f.options())
	if err != nil {
		t.Fatal(err)
	}
	o := f.options()
	o.Blocks = true
	only, err := Plan(f.vendor, exp, cur, plain, o)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := lines(only, "system"), lines(wide, "system"); !slices.Equal(got, want) || len(got) != 11 {
		t.Errorf("the system lines:\n%q\nwithout --blocks:\n%q", got, want)
	}
	if len(lines(wide, "aaa")) == 0 || len(lines(only, "aaa")) != 0 || only.OtherDifferences == 0 {
		t.Errorf("aaa: %d lines (without --blocks %d), %d other differences", len(lines(only, "aaa")), len(lines(wide, "aaa")), only.OtherDifferences)
	}
}

// snmpRend is a rendering of the snmp section made of the lines given (a
// community's name is a secret) and the entries it requires absent.
func snmpRend(lines []string, added bool, rms ...devices.Removal) devices.Section {
	s := devices.Section{Name: devconf.SectionSNMP, Removals: rms}
	for _, l := range lines {
		s.Lines = append(s.Lines, l)
		s.Secret = append(s.Secret, true)
		s.Block = append(s.Block, true)
		s.Added = append(s.Added, added)
	}
	return s
}

// guardedView is what a plan says of the block statements: the lines it types,
// what it holds back and why, the back-out and the statements of the device it
// names as withheld.
func guardedView(d Delta) []string {
	out := append([]string{}, lines(d, "snmp")...)
	for _, h := range d.Held {
		out = append(out, "held "+h.Subject+": "+h.Why+": "+strings.Join(h.Statements, "; "))
	}
	for _, w := range d.Withheld {
		out = append(out, "withheld "+w)
	}
	for _, l := range d.Backout {
		if strings.Contains(l.Text, "tacplus-server") {
			continue // the noise section's, not a block statement's
		}
		out = append(out, "back-out "+l.Shown())
	}
	return out
}

// The guards decide the same for a block statement with and without --blocks,
// whatever the device has around it: a deactivated hierarchy, a client list, a
// community of its own, the last client. The device lacks the aaa the
// rendering has, so the plans differ in what else they type, and only the
// statements of the block are compared.
func TestBlocksOnlyGuardsGiveTheSameAnswerForTheBlockStatements(t *testing.T) {
	const c = "set snmp community example-ro "
	auth := c + "authorization read-only\n"
	for _, tc := range []struct {
		name   string
		device string
		lines  []string
		added  bool
		rms    []devices.Removal
		want   string // a part of the view the case must show, so it proves something
	}{
		{"bare community", auth, []string{c + "clients 198.51.100.7/32"}, true, nil, "withheld"},
		{"authorization only", "", []string{c + "authorization read-only"}, false, nil, "authorization"},
		{"restrict only", auth + c + "clients 192.0.2.10/32\n", []string{c + "clients 203.0.113.0/24 restrict"}, true, nil, "restrict"},
		{"deactivated client", auth + c + "clients 192.0.2.10/32\ndeactivate snmp community example-ro clients 198.51.100.7/32\n", []string{c + "clients 198.51.100.7/32"}, true, nil, "deactivated on the device"},
		{"deactivated community", auth + c + "clients 192.0.2.10/32\ndeactivate snmp community example-ro\n", []string{c + "clients 198.51.100.7/32"}, true, nil, "deactivated on the device"},
		{"deactivated snmp", auth + c + "clients 192.0.2.10/32\ndeactivate snmp\n", []string{c + "clients 198.51.100.7/32"}, true, nil, "deactivated on the device"},
		{"deactivated snmp, a set line", "deactivate snmp\n", []string{c + "authorization read-only"}, false, nil, "authorization"},
		{"client-list-name", auth + c + "client-list-name pollers\nset snmp client-list pollers 192.0.2.10/32\n", []string{c + "clients 198.51.100.7/32"}, true, nil, ""},
		{"missing community", "", []string{c + "clients 198.51.100.7/32"}, true, nil, ""},
		{"absent, another client left", auth + c + "clients 192.0.2.10/32\n" + c + "clients 192.0.2.11/32\n", nil, false, []devices.Removal{snmpRem("example-ro", "192.0.2.10/32")}, "delete"},
		{"absent of the last one", auth + c + "clients 192.0.2.10/32\n", nil, false, []devices.Removal{snmpRem("example-ro", "192.0.2.10/32")}, "held"},
		{"absent of a deactivated one", auth + c + "clients 192.0.2.10/32\ndeactivate snmp community example-ro clients 192.0.2.10/32\n", nil, false, []devices.Removal{snmpRem("example-ro", "192.0.2.10/32")}, "held"},
		{"absent under a deactivated snmp", auth + c + "clients 192.0.2.10/32\n" + c + "clients 192.0.2.11/32\ndeactivate snmp\n", nil, false, []devices.Removal{snmpRem("example-ro", "192.0.2.10/32")}, "held"},
		{"swap", auth + c + "clients 192.0.2.10/32\n", []string{c + "clients 198.51.100.7/32"}, true, []devices.Removal{snmpRem("example-ro", "192.0.2.10/32")}, "delete"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			secs := []devices.Section{aaaRendering("192.0.2.10"), snmpRend(tc.lines, tc.added, tc.rms...)}
			wide := absPlan(t, tc.device, Options{}, secs...)
			only := absPlan(t, tc.device, Options{Blocks: true}, secs...)
			got, want := guardedView(only), guardedView(wide)
			if !slices.Equal(got, want) {
				t.Errorf("with --blocks:\n%s\nwithout:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
			}
			if tc.want != "" && !strings.Contains(strings.Join(want, "\n"), tc.want) {
				t.Errorf("the case shows nothing of %q:\n%s", tc.want, strings.Join(want, "\n"))
			}
			if len(lines(only, "aaa")) != 0 {
				t.Errorf("--blocks types aaa lines")
			}
		})
	}
}

// The same for an IOS device: the snmp lines, what the plan holds back and the
// back-out are the same for the statements of the block with and without
// --blocks, for the devices with the block new, with a statement of the device's own
// beside it, and with the block in place.
func TestBlocksOnlyIOSGuardsGiveTheSameAnswerForTheBlockStatements(t *testing.T) {
	for _, name := range []string{"cisco.synthetic-block-new", "cisco.synthetic-block-stray", "cisco.synthetic-block"} {
		t.Run(name, func(t *testing.T) {
			f := fixtureNamed(t, name)
			wide := planI(t, f, nil, wideOpt)
			only := planI(t, f, nil, blocksOpt)
			got, want := guardedView(only), guardedView(wide)
			if !slices.Equal(got, want) {
				t.Errorf("with --blocks:\n%s\nwithout:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
			}
			if len(want) == 0 && name != "cisco.synthetic-block" {
				// the last one holds the block already: both say nothing
				t.Error("the plan says nothing of the block: the test proves nothing")
			}
		})
	}
}

// A device with no snmp statement and a scope with no snmp block: the
// selection keeps no line of the section, and the section is ok, not
// missing, so diff --blocks --exit-code and --differs --blocks do not call
// the device different. With a block statement the device lacks it is
// missing, as before.
func TestBlocksOnlyNoSNMPAndNoSNMPBlockIsNotMissing(t *testing.T) {
	exp := fwExpected(t, "", fwLists)
	var keep []string
	for _, l := range strings.Split(fwDevice(t, ownerDeny), "\n") {
		if !strings.HasPrefix(l, "set snmp") {
			keep = append(keep, l)
		}
	}
	cur, err := devconf.Extract("juniper", strings.Join(keep, "\n"), exp...)
	if err != nil {
		t.Fatal(err)
	}
	results, err := devconf.CompareAll(exp, cur)
	if err != nil {
		t.Fatal(err)
	}
	kept, _, err := SelectBlocks("juniper", exp, results, "lab")
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range kept {
		if r.Name == devconf.SectionSNMP && (r.State != devconf.StateOK || len(r.Lines) != 0) {
			t.Errorf("snmp: %s, %d lines", r.State, len(r.Lines))
		}
	}
	// a block's statement the device lacks: missing
	for i := range exp {
		if exp[i].Name == devconf.SectionSNMP {
			exp[i].Block = make([]bool, len(exp[i].Lines))
			exp[i].Lines = append(exp[i].Lines, blockStatementGone)
			exp[i].Secret = append(exp[i].Secret, true)
			exp[i].Block = append(exp[i].Block, true)
		}
	}
	if results, err = devconf.CompareAll(exp, cur); err != nil {
		t.Fatal(err)
	}
	kept, _, _ = SelectBlocks("juniper", exp, results, "lab")
	for _, r := range kept {
		if r.Name == devconf.SectionSNMP && r.State != devconf.StateMissing {
			t.Errorf("a block statement the device lacks: %s", r.State)
		}
	}
}
