package plan

// The firewall block (Junos filter terms): what the plan types for it, and
// the lock-out guard that holds a change back when the filter, as it would be
// after the whole plan, no longer accepts the login or an authentication
// server's answer. The filters here are realistic ones (terms by protocol and
// port, icmp, established, a catch-all, an input-list), applied in the places
// a device applies them (lo0, a management port, an irb unit, a data
// interface, nowhere), and every guard has a case that fails without it.

import (
	"strings"
	"testing"

	"github.com/rett/tacctl/internal/blocks"
	"github.com/rett/tacctl/internal/devconf"
	"github.com/rett/tacctl/internal/devices"
)

// fwReal is a realistic filter of a router: the management hosts, icmp, the
// answers of established connections, ntp, and a discard that ends it.
const fwReal = `set firewall family inet filter edge-in term allow-mgmt from source-prefix-list mgmt-hosts
set firewall family inet filter edge-in term allow-mgmt then accept
set firewall family inet filter edge-in term icmp from protocol icmp
set firewall family inet filter edge-in term icmp then accept
set firewall family inet filter edge-in term established from protocol tcp
set firewall family inet filter edge-in term established from tcp-established
set firewall family inet filter edge-in term established then accept
set firewall family inet filter edge-in term allow-ntp from protocol udp
set firewall family inet filter edge-in term allow-ntp from source-port ntp
set firewall family inet filter edge-in term allow-ntp then accept
set firewall family inet filter edge-in term deny-rest then discard
`

const (
	fwLo0   = "set interfaces lo0 unit 0 family inet filter input edge-in\n"
	fwMe0   = "set interfaces me0 unit 0 family inet filter input edge-in\n"
	fwIrb   = "set interfaces irb unit 100 family inet filter input edge-in\n"
	fwPhys  = "set interfaces ge-0/0/1 unit 0 family inet filter input edge-in\n"
	fwList  = "set interfaces lo0 unit 0 family inet filter input-list edge-in\nset interfaces lo0 unit 0 family inet filter input-list protect-other\n"
	fwOther = "set firewall family inet filter protect-other term t then accept\n"
	// fwSNMP is the term of the recipe: the SNMP pollers, before the discard
	fwSNMP = `set firewall family inet filter edge-in term allow-snmp from source-prefix-list snmp-pollers
set firewall family inet filter edge-in term allow-snmp from protocol udp
set firewall family inet filter edge-in term allow-snmp from destination-port snmp
set firewall family inet filter edge-in term allow-snmp then accept
insert firewall family inet filter edge-in term allow-snmp before term deny-rest
`
)

// fwOpt is a plan from an address of mgmt-hosts (198.51.100.0/24).
var fwOpt = Options{Scope: "lab", Device: "jsw1", From: "198.51.100.7"}

// fwExpected is the synthetic firewall fixture's rendering with the block's
// firewall section and the lists the block names.
func fwExpected(t *testing.T, block, lists string) []devices.Section {
	t.Helper()
	exp := expectedSections(t, "juniper/synthetic-firewall/expected.txt")
	b, fs := blocks.LintFirewall(block, blocks.LayerScope)
	if blocks.HasErrors(fs) {
		t.Fatalf("the block: %v", fs)
	}
	for i, s := range exp {
		switch s.Name {
		case devconf.SectionFirewall:
			st := blocks.FirewallStatements(b)
			exp[i] = devices.Section{Name: s.Name, Lines: st, Secret: make([]bool, len(st)), Block: allTrue(len(st))}
			for _, in := range blocks.FirewallInserts(b) {
				exp[i].Inserts = append(exp[i].Inserts, devices.Insert(in))
			}
		case devconf.SectionPolicyOptions:
			var ls []string
			for _, l := range strings.Split(strings.TrimSpace(lists), "\n") {
				if l != "" {
					ls = append(ls, l)
				}
			}
			exp[i] = devices.Section{Name: s.Name, Lines: ls, Secret: make([]bool, len(ls)), Block: allTrue(len(ls))}
		}
	}
	return exp
}

func allTrue(n int) []bool {
	out := make([]bool, n)
	for i := range out {
		out[i] = true
	}
	return out
}

const fwLists = `set policy-options prefix-list snmp-pollers 203.0.113.0/24
set policy-options prefix-list mgmt-hosts 198.51.100.0/24
`

// anInterface is a port of a device read by a login that is shown the
// interfaces: a text without one is of a login that is not (Reading.Unseen).
const anInterface = "set interfaces ge-0/0/47 unit 0 family inet address 192.0.2.10/24\n"

// fwDevice is the synthetic device without its own edge-in filter, with the
// statements given (the filter, where it is applied, the lists).
func fwDevice(t *testing.T, extra string) string {
	t.Helper()
	c := ParseJunos(capture(t, "juniper/synthetic-firewall/display-set.txt"))
	var keep []jstmt
	for _, s := range c.stmts {
		j := strings.Join(s.path, " ")
		if strings.Contains(j, "filter edge-in") || strings.HasPrefix(j, "interfaces ge-0/0/1") || strings.HasPrefix(j, "policy-options prefix-list") ||
			strings.Contains(j, "filter input MGMT-ACL") {
			continue
		}
		keep = append(keep, s)
	}
	c.stmts = keep
	return c.Text() + fwLists + anInterface + extra
}

// fwPlan plans a device against a block (and the lists it names).
func fwPlan(t *testing.T, device, block string, opt Options) Delta {
	t.Helper()
	exp := fwExpected(t, block, fwLists)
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

func fwHas(ss []string, sub string) bool {
	for _, s := range ss {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

// A new term of the owner's filter, with its place, is typed; the device's
// own terms are kept and nothing is deleted.
func TestFirewallPlanAddsTheTermWithItsPlace(t *testing.T) {
	d := fwPlan(t, fwDevice(t, fwReal+fwLo0), fwSNMP, fwOpt)
	if sp := d.Of("firewall"); sp.State != StatePlanned {
		t.Fatalf("firewall: %+v\n%s", sp, d.Display())
	}
	got := lines(d, "firewall")
	want := []string{
		"set firewall family inet filter edge-in term allow-snmp from source-prefix-list snmp-pollers",
		"set firewall family inet filter edge-in term allow-snmp from protocol udp",
		"set firewall family inet filter edge-in term allow-snmp from destination-port snmp",
		"set firewall family inet filter edge-in term allow-snmp then accept",
		"insert firewall family inet filter edge-in term allow-snmp before term deny-rest",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("lines:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	noLine(t, d, "firewall", "delete")
	wantKept(t, d, "firewall", "term deny-rest then discard")
	// the review says where the filter is applied
	if why := d.Of("firewall").Why; !strings.Contains(why, "applied on lo0 unit 0 family inet input") {
		t.Errorf("the section's why does not say where the filter is applied: %q", why)
	}
	// a plan of the result has nothing to do
	d2 := fwPlan(t, fwDevice(t, fwReal+fwSNMP[:strings.Index(fwSNMP, "insert")]+fwLo0), fwSNMP, fwOpt)
	if len(lines(d2, "firewall")) != 0 {
		t.Errorf("the second plan: %q", lines(d2, "firewall"))
	}
}

// The order inside one plan: the prefix list entries a term reads come before
// the term, the term before its place.
func TestFirewallPlanTypesListsBeforeTheTermAndItsPlace(t *testing.T) {
	// the device lacks snmp-pollers: the policy-options section types it, and
	// the term that reads it is typed after
	device := strings.ReplaceAll(fwDevice(t, fwReal+fwLo0), "set policy-options prefix-list snmp-pollers 203.0.113.0/24\n", "")
	d := fwPlan(t, device, fwSNMP, fwOpt)
	all := lines(d, "")
	idx := func(s string) int {
		for i, l := range all {
			if l == s {
				return i
			}
		}
		return -1
	}
	entry := idx("set policy-options prefix-list snmp-pollers 203.0.113.0/24")
	term := idx("set firewall family inet filter edge-in term allow-snmp from source-prefix-list snmp-pollers")
	place := idx("insert firewall family inet filter edge-in term allow-snmp before term deny-rest")
	if entry < 0 || entry >= term || term >= place {
		t.Errorf("order: entry %d, term %d, place %d in\n%s", entry, term, place, strings.Join(all, "\n"))
	}
}

// A term that reads a list the device lacks and nothing creates is held back:
// the commit would fail on it.
func TestFirewallPlanHoldsATermThatReadsAnUnknownList(t *testing.T) {
	block := strings.ReplaceAll(fwSNMP, "snmp-pollers", "no-such-list")
	d := fwPlan(t, fwDevice(t, fwReal+fwLo0), block, fwOpt)
	if len(lines(d, "firewall")) != 0 || !fwHas(d.Withheld, "reads the prefix list no-such-list") {
		t.Errorf("lines %q, withheld %q", lines(d, "firewall"), d.Withheld)
	}
}

// A new term of a filter the device has needs a place; without one, or with a
// place that is not on the device, it is withheld with the reason.
func TestFirewallPlanWithholdsATermWithNoPlace(t *testing.T) {
	noPlace := strings.Join(strings.Split(fwSNMP, "\n")[:4], "\n") + "\n"
	d := fwPlan(t, fwDevice(t, fwReal+fwLo0), noPlace, fwOpt)
	if len(lines(d, "firewall")) != 0 || !fwHas(d.Withheld, "has no place: the block states none") {
		t.Errorf("no place: lines %q, withheld %q", lines(d, "firewall"), d.Withheld)
	}
	other := strings.ReplaceAll(fwSNMP, "before term deny-rest", "before term gone")
	d = fwPlan(t, fwDevice(t, fwReal+fwLo0), other, fwOpt)
	if len(lines(d, "firewall")) != 0 || !fwHas(d.Withheld, "the term gone, which the device's filter lacks") {
		t.Errorf("place missing on the device: lines %q, withheld %q", lines(d, "firewall"), d.Withheld)
	}
}

// A filter the device lacks is created whole, and the plan says it filters
// nothing until it is attached, by hand; no line attaches it.
func TestFirewallPlanCreatesAFilterWhole(t *testing.T) {
	block := `set firewall family inet filter guard term allow-ssh from protocol tcp
set firewall family inet filter guard term allow-ssh from destination-port ssh
set firewall family inet filter guard term allow-ssh then accept
set firewall family inet filter guard term deny-rest then discard
insert firewall family inet filter guard term deny-rest after term allow-ssh
`
	d := fwPlan(t, fwDevice(t, fwReal+fwLo0), block, fwOpt)
	// in the order the block gives the terms, so no line places one
	if got := lines(d, "firewall"); len(got) != 4 || got[3] != "set firewall family inet filter guard term deny-rest then discard" {
		t.Errorf("lines %q", got)
	}
	if !fwHas(d.Warnings, "is not on this device and is created whole") || !fwHas(d.Warnings, "filters nothing until it is attached, by hand") {
		t.Errorf("warnings %q", d.Warnings)
	}
	for _, l := range lines(d, "") {
		if strings.Contains(l, "interfaces") {
			t.Errorf("a line attaches: %q", l)
		}
	}
	for _, n := range d.Notes {
		if strings.Contains(n, "tacctl device") || strings.Contains(n, "set interfaces") {
			t.Errorf("a note names a command: %q", n)
		}
	}
}

// A changed terminating action is the delete of the device's and the set of
// the block's, in one plan; the back-out puts the old one back.
func TestFirewallPlanChangesATerminatingAction(t *testing.T) {
	block := "set firewall family inet filter edge-in term icmp then discard\n"
	d := fwPlan(t, fwDevice(t, fwReal+fwLo0), block, fwOpt)
	got := lines(d, "firewall")
	want := []string{"delete firewall family inet filter edge-in term icmp then accept", "set firewall family inet filter edge-in term icmp then discard"}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("lines:\n%s", strings.Join(got, "\n"))
	}
	// the delete is allowed because the rendering states another action for
	// the term, and nothing else of the term is
	exp := fwExpected(t, block, fwLists)
	a := Allow{Vendor: "juniper", Expected: exp, Login: "alice"}
	for _, l := range got {
		if err := a.Check(l); err != nil {
			t.Errorf("%s: %v", l, err)
		}
	}
	for _, l := range []string{"delete firewall family inet filter edge-in term icmp then accept ", "delete firewall family inet filter edge-in term allow-ntp then accept",
		"delete firewall family inet filter edge-in term icmp from protocol icmp", "delete firewall family inet filter edge-in term icmp"} {
		if err := a.Check(l); err == nil {
			t.Errorf("%q allowed", l)
		}
	}
	bo := strings.Join(shownLines(d.Backout), "\n")
	if !strings.Contains(bo, "delete firewall family inet filter edge-in term icmp then discard") || !strings.Contains(bo, "set firewall family inet filter edge-in term icmp then accept") {
		t.Errorf("the back-out:\n%s", bo)
	}
	// the same action: nothing
	same := fwPlan(t, fwDevice(t, fwReal+fwLo0), "set firewall family inet filter edge-in term icmp then accept\n", fwOpt)
	if len(lines(same, "firewall")) != 0 {
		t.Errorf("the same action: %q", lines(same, "firewall"))
	}
}

func shownLines(ls []Line) []string {
	var out []string
	for _, l := range ls {
		out = append(out, l.Shown())
	}
	return out
}

// A device term with a match the block does not state keeps it, and the plan
// says it is narrower than the block reads; a term that stands elsewhere than
// the block says is not moved.
func TestFirewallPlanKeepsTheDevicesTermAndSaysSo(t *testing.T) {
	block := "set firewall family inet filter edge-in term icmp then accept\ninsert firewall family inet filter edge-in term icmp after term deny-rest\n"
	d := fwPlan(t, fwDevice(t, fwReal+fwLo0), block, fwOpt)
	if len(lines(d, "firewall")) != 0 {
		t.Errorf("lines %q", lines(d, "firewall"))
	}
	if !fwHas(d.Warnings, "it is not moved") {
		t.Errorf("warnings %q", d.Warnings)
	}
	block = "set firewall family inet filter edge-in term allow-mgmt from protocol tcp\n"
	d = fwPlan(t, fwDevice(t, fwReal+fwLo0), block, fwOpt)
	if !fwHas(d.Warnings, "keeps its match 'source-prefix-list mgmt-hosts', which the block does not state: it is narrower than the block reads") {
		t.Errorf("warnings %q", d.Warnings)
	}
}

// A term the device holds deactivated, a filter a group supplies: nothing is
// typed for them, and the reason says so.
func TestFirewallPlanLeavesDeactivatedAndGroupSuppliedTerms(t *testing.T) {
	block := "set firewall family inet filter edge-in term icmp then discard\n"
	d := fwPlan(t, fwDevice(t, fwReal+fwLo0+"deactivate firewall family inet filter edge-in term icmp\n"), block, fwOpt)
	if len(lines(d, "firewall")) != 0 || !fwHas(d.Withheld, "deactivated") {
		t.Errorf("deactivated: lines %q, withheld %q", lines(d, "firewall"), d.Withheld)
	}
	// a group supplies the filter: the plain view lacks it
	exp := fwExpected(t, block, fwLists)
	text := fwDevice(t, fwReal+fwLo0)
	cur, err := devconf.Extract("juniper", text, exp...)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := devconf.Extract("juniper", strings.ReplaceAll(text, "set firewall family inet filter edge-in term icmp then accept\n", ""), exp...)
	if err != nil {
		t.Fatal(err)
	}
	d, err = Plan("juniper", exp, cur, plain, fwOpt)
	if err != nil {
		t.Fatal(err)
	}
	if len(lines(d, "firewall")) != 0 || !fwHas(d.Withheld, "supplied in part by a configuration group") {
		t.Errorf("group: lines %q, withheld %q", lines(d, "firewall"), d.Withheld)
	}
}

// refused is a plan that holds the filter's lines back with a reason that
// names the lock-out.
func refused(t *testing.T, d Delta, what, where string) {
	t.Helper()
	if got := lines(d, "firewall"); len(got) != 0 {
		t.Errorf("%s: the plan types %q", what, got)
	}
	if !fwHas(d.Withheld, "could be cut off") || !fwHas(d.Withheld, where) {
		t.Errorf("%s: withheld %q lacks the lock-out reason naming %q", what, d.Withheld, where)
	}
}

// fwLock is a term that discards ssh ahead of the term that accepts the
// management hosts: the login would be cut off.
const fwLock = `set firewall family inet filter edge-in term block-ssh from protocol tcp
set firewall family inet filter edge-in term block-ssh from destination-port ssh
set firewall family inet filter edge-in term block-ssh then discard
insert firewall family inet filter edge-in term block-ssh before term allow-mgmt
`

// The guard judges the filter as it would be after the plan, for every place
// the filter is applied; a change that loses the login is held back.
func TestFirewallGuardRefusesWhatCutsTheLoginOffByPlace(t *testing.T) {
	for _, c := range []struct{ name, attach, where, words string }{
		{"lo0", fwLo0, "lo0 unit 0 family inet input", "all the traffic to the routing engine"},
		{"management port", fwMe0, "me0 unit 0 family inet input", "what enters there"},
		{"irb", fwIrb, "irb unit 100 family inet input", "traffic that passes through"},
		{"physical", fwPhys, "ge-0/0/1 unit 0 family inet input", "traffic that passes through"},
	} {
		d := fwPlan(t, fwDevice(t, fwReal+c.attach), fwLock, fwOpt)
		refused(t, d, c.name, c.where)
		if !fwHas(d.Withheld, c.words) {
			t.Errorf("%s: the reason does not say what the place means (%q): %q", c.name, c.words, d.Withheld)
		}
	}
	// two attachments: the one that loses the login decides
	d := fwPlan(t, fwDevice(t, fwReal+fwLo0+fwPhys), fwLock, fwOpt)
	refused(t, d, "two", "lo0 unit 0 family inet input")
	// an input-list: the unit's answer is the filters' together, said so
	d = fwPlan(t, fwDevice(t, fwReal+fwOther+fwList), fwLock, fwOpt)
	refused(t, d, "input-list", "lo0 unit 0 family inet input")
	if !fwHas(d.Withheld, "the unit applies other filters in the same direction") {
		t.Errorf("input-list: %q", d.Withheld)
	}
	// applied nowhere: nothing is cut off, and the review says so
	d = fwPlan(t, fwDevice(t, fwReal), fwLock, fwOpt)
	if len(lines(d, "firewall")) == 0 {
		t.Errorf("nowhere: nothing typed:\n%s", d.Display())
	}
	if why := d.Of("firewall").Why; !strings.Contains(why, "applied nowhere on this device: it filters nothing") {
		t.Errorf("nowhere: why %q", why)
	}
	// the same term somewhere that lets the login through first is fine
	ok := strings.ReplaceAll(fwLock, "before term allow-mgmt", "before term deny-rest")
	d = fwPlan(t, fwDevice(t, fwReal+fwLo0), ok, fwOpt)
	if len(lines(d, "firewall")) == 0 || len(d.Withheld) != 0 {
		t.Errorf("a term after the accept: lines %q, withheld %q", lines(d, "firewall"), d.Withheld)
	}
}

// A changed action that loses the login, and one that does not.
func TestFirewallGuardJudgesAChangedAction(t *testing.T) {
	d := fwPlan(t, fwDevice(t, fwReal+fwLo0), "set firewall family inet filter edge-in term allow-mgmt then discard\n", fwOpt)
	refused(t, d, "action", "lo0 unit 0 family inet input")
	d = fwPlan(t, fwDevice(t, fwReal+fwLo0), "set firewall family inet filter edge-in term icmp then discard\n", fwOpt)
	if len(lines(d, "firewall")) != 2 || len(d.Withheld) != 0 {
		t.Errorf("icmp: lines %q, withheld %q", lines(d, "firewall"), d.Withheld)
	}
}

// A new term that matches the login's address by 'except' and discards: the
// login of an address outside the list is cut off, one inside is not.
func TestFirewallGuardJudgesAnExceptList(t *testing.T) {
	ops := "set firewall family inet filter edge-in term allow-ops from source-address 203.0.113.0/24\nset firewall family inet filter edge-in term allow-ops then accept\n"
	device := fwDevice(t, strings.Replace(fwReal, "set firewall family inet filter edge-in term deny-rest then discard\n", ops+"set firewall family inet filter edge-in term deny-rest then discard\n", 1)+fwLo0)
	// a term with only an 'except' is not decided by the model: after it the
	// login is no longer certain to be accepted, and the plan does not type it
	only := `set firewall family inet filter edge-in term only-mgmt from source-prefix-list mgmt-hosts except
set firewall family inet filter edge-in term only-mgmt then discard
insert firewall family inet filter edge-in term only-mgmt before term allow-mgmt
`
	out := fwOpt
	out.From = "203.0.113.50"
	d := fwPlan(t, device, only, out)
	if len(lines(d, "firewall")) != 0 || !fwHas(d.Withheld, "would not be certain to after this plan") || !fwHas(d.Withheld, "could be cut off") {
		t.Errorf("only an except: lines %q, withheld %q", lines(d, "firewall"), d.Withheld)
	}
	// a range with an exception inside it is decided: from outside the
	// exception the login is discarded, from inside it is not
	block := `set firewall family inet filter edge-in term narrow from source-address 203.0.113.0/24
set firewall family inet filter edge-in term narrow from source-prefix-list mgmt-hosts except
set firewall family inet filter edge-in term narrow then discard
insert firewall family inet filter edge-in term narrow before term allow-mgmt
`
	d = fwPlan(t, device, block, out)
	if len(lines(d, "firewall")) != 0 || !fwHas(d.Withheld, "could be cut off") {
		t.Errorf("outside the exception: lines %q, withheld %q", lines(d, "firewall"), d.Withheld)
	}
	in := fwOpt
	in.From = "198.51.100.7"
	d = fwPlan(t, device, block, in)
	if len(lines(d, "firewall")) == 0 || fwHas(d.Withheld, "could be cut off") {
		t.Errorf("inside: lines %q, withheld %q", lines(d, "firewall"), d.Withheld)
	}
}

// The filter ends in an implicit discard (no term of its own does it): a term
// that takes the accept away leaves the login to it.
func TestFirewallGuardSeesTheImplicitDiscard(t *testing.T) {
	device := fwDevice(t, "set firewall family inet filter edge-in term allow-mgmt from source-prefix-list mgmt-hosts\nset firewall family inet filter edge-in term allow-mgmt then accept\n"+fwLo0)
	d := fwPlan(t, device, "set firewall family inet filter edge-in term allow-mgmt then discard\n", fwOpt)
	refused(t, d, "implicit", "lo0 unit 0 family inet input")
	// a list that stops covering the login is not what the plan does (it
	// only adds), but a term that narrows one is
	d = fwPlan(t, device, "set firewall family inet filter edge-in term allow-mgmt from protocol udp\n", fwOpt)
	refused(t, d, "narrowed", "lo0 unit 0 family inet input")
}

// A term that stands after a catch-all never matches: said.
func TestFirewallPlanSaysATermAfterACatchAllNeverMatches(t *testing.T) {
	block := strings.ReplaceAll(fwSNMP, "before term deny-rest", "after term deny-rest")
	d := fwPlan(t, fwDevice(t, fwReal+fwLo0), block, fwOpt)
	if !fwHas(d.Warnings, "after the term deny-rest, which matches every packet") {
		t.Errorf("warnings %q", d.Warnings)
	}
}

// An inet6 filter is judged with the inet6 flows only, and a term of it is
// written with next-header.
func TestFirewallGuardJudgesAnInet6Filter(t *testing.T) {
	device := fwDevice(t, `set firewall family inet6 filter edge-in6 term allow-mgmt from source-address 2001:db8::/32
set firewall family inet6 filter edge-in6 term allow-mgmt then accept
set firewall family inet6 filter edge-in6 term deny-rest then discard
set interfaces lo0 unit 0 family inet6 filter input edge-in6
`)
	block := `set firewall family inet6 filter edge-in6 term block-ssh from next-header tcp
set firewall family inet6 filter edge-in6 term block-ssh from destination-port ssh
set firewall family inet6 filter edge-in6 term block-ssh then discard
insert firewall family inet6 filter edge-in6 term block-ssh before term allow-mgmt
`
	v6 := fwOpt
	v6.From = "2001:db8::5"
	d := fwPlan(t, device, block, v6)
	refused(t, d, "inet6", "lo0 unit 0 family inet6 input")
	// the person logs in over inet: the inet6 filter is not asked
	d = fwPlan(t, device, block, fwOpt)
	if len(lines(d, "firewall")) == 0 {
		t.Errorf("inet login against an inet6 filter:\n%s", d.Display())
	}
}

// The authentication servers' answers are held too, whatever --from says.
func TestFirewallGuardKeepsTheAuthenticationServersAnswers(t *testing.T) {
	device := fwDevice(t, `set firewall family inet filter edge-in term allow-aaa from source-address 192.0.2.10/32
set firewall family inet filter edge-in term allow-aaa from protocol tcp
set firewall family inet filter edge-in term allow-aaa from source-port tacacs
set firewall family inet filter edge-in term allow-aaa then accept
set firewall family inet filter edge-in term allow-mgmt from source-prefix-list mgmt-hosts
set firewall family inet filter edge-in term allow-mgmt then accept
set firewall family inet filter edge-in term deny-rest then discard
`+fwLo0)
	block := "set firewall family inet filter edge-in term allow-aaa then discard\n"
	d := fwPlan(t, device, block, Options{Scope: "lab", Device: "jsw1", From: "198.51.100.7"})
	if got := lines(d, "firewall"); len(got) != 0 || !fwHas(d.Withheld, "the tacplus server 192.0.2.10") {
		t.Errorf("lines %q, withheld %q", got, d.Withheld)
	}
}

// Without --from the plan warns and an apply withholds what changes a filter
// that is applied somewhere; a filter applied nowhere is typed, and so is a
// change that can only widen what the filter accepts, whoever logs in.
func TestFirewallGuardUnknownFromIsWarnedAndWithheldByApply(t *testing.T) {
	device := fwDevice(t, fwReal+fwLo0)
	plain, apply := Options{Scope: "lab", Device: "jsw1"}, Options{Scope: "lab", Device: "jsw1", Apply: true}
	noNTP := "set firewall family inet filter edge-in term allow-ntp then discard\n"
	d := fwPlan(t, device, noNTP, plain)
	if len(lines(d, "firewall")) == 0 || !fwHas(d.Warnings, "no usable --from address was given") {
		t.Errorf("plan: lines %q, warnings %q", lines(d, "firewall"), d.Warnings)
	}
	d = fwPlan(t, device, noNTP, apply)
	if len(lines(d, "firewall")) != 0 || !fwHas(d.Withheld, "the address tacctl reaches the device from is not known") {
		t.Errorf("apply: lines %q, withheld %q", lines(d, "firewall"), d.Withheld)
	}
	d = fwPlan(t, fwDevice(t, fwReal), noNTP, apply)
	if len(lines(d, "firewall")) == 0 {
		t.Errorf("apply, applied nowhere: %q", d.Withheld)
	}
	for _, o := range []Options{plain, apply} {
		d = fwPlan(t, device, fwSNMP, o)
		if len(lines(d, "firewall")) != 5 || fwHas(d.Warnings, "--from") {
			t.Errorf("a new accepting term, apply %v: lines %q, withheld %q, warnings %q", o.Apply, lines(d, "firewall"), d.Withheld, d.Warnings)
		}
	}
	// an address that is none is said when it was needed
	bad := plain
	bad.From = "nowhere"
	if d = fwPlan(t, device, noNTP, bad); !fwHas(d.Warnings, "--from nowhere is not an address") {
		t.Errorf("a bad --from: %q", d.Warnings)
	}
}

// Making the login accepted from everywhere is a warning, not a refusal.
func TestFirewallGuardWarnsOfAnOpenLogin(t *testing.T) {
	block := `set firewall family inet filter edge-in term open-ssh from protocol tcp
set firewall family inet filter edge-in term open-ssh from destination-port ssh
set firewall family inet filter edge-in term open-ssh then accept
insert firewall family inet filter edge-in term open-ssh before term deny-rest
`
	d := fwPlan(t, fwDevice(t, fwReal+fwLo0), block, fwOpt)
	if len(lines(d, "firewall")) == 0 || len(d.Withheld) != 0 {
		t.Errorf("lines %q, withheld %q", lines(d, "firewall"), d.Withheld)
	}
	if !fwHas(d.Warnings, "accepts ssh (tcp port 22) from every address") {
		t.Errorf("warnings %q", d.Warnings)
	}
}

// The filters of a block differ between devices: each plan is of the device's
// own filter, and a device that has the term already has nothing to do.
func TestFirewallPlanDiffersBetweenDevices(t *testing.T) {
	a := fwPlan(t, fwDevice(t, fwReal+fwLo0), fwSNMP, fwOpt)
	b := fwPlan(t, fwDevice(t, fwReal+fwSNMP[:strings.Index(fwSNMP, "insert")]+fwLo0), fwSNMP, fwOpt)
	other := strings.ReplaceAll(fwReal, "deny-rest", "drop-all")
	c := fwPlan(t, fwDevice(t, other+fwLo0), fwSNMP, fwOpt)
	if len(lines(a, "firewall")) != 5 || len(lines(b, "firewall")) != 0 || len(lines(c, "firewall")) != 0 || !fwHas(c.Withheld, "the term deny-rest, which the device's filter lacks") {
		t.Errorf("a %q\nb %q\nc %q / %q", lines(a, "firewall"), lines(b, "firewall"), lines(c, "firewall"), c.Withheld)
	}
}

// The guard has to be what holds the lines back: with the lines of the plan
// typed as they are and no guard, the filter would lose the login. This
// reproduces the judgement apart from the planner.
func TestFirewallGuardIsWhatHoldsTheChangeBack(t *testing.T) {
	device := fwDevice(t, fwReal+fwLo0)
	// the same block on a filter applied nowhere is typed whole
	free := fwPlan(t, fwDevice(t, fwReal), fwLock, fwOpt)
	if len(lines(free, "firewall")) != 4 {
		t.Fatalf("not applied: %q", lines(free, "firewall"))
	}
	// applied on lo0, the same four lines are the ones held back
	held := fwPlan(t, device, fwLock, fwOpt)
	if len(lines(held, "firewall")) != 0 {
		t.Fatalf("applied on lo0: %q", lines(held, "firewall"))
	}
}

// Nothing the section types is a delete but for the changed action, and no
// line of any plan or cleanup attaches or detaches a filter (D340).
func TestFirewallPlanNeverRemovesAndNeverAttaches(t *testing.T) {
	for _, block := range []string{fwSNMP, fwLock, "set firewall family inet filter edge-in term icmp then discard\n"} {
		d := fwPlan(t, fwDevice(t, fwReal+fwOther+fwList), block, Options{Scope: "lab", Device: "jsw1", Converge: true})
		for _, l := range d.Lines {
			if l.Op == OpDelete && l.Section == "firewall" && !strings.Contains(l.Text, " then ") {
				t.Errorf("a delete in the section: %q", l.Text)
			}
			if strings.Contains(l.Text, "interfaces") {
				t.Errorf("attaches or detaches: %q", l.Text)
			}
		}
		for _, l := range d.Cleanup.Lines {
			if strings.Contains(l.Text, "firewall") || strings.Contains(l.Text, "interfaces") {
				t.Errorf("the cleanup holds %q", l.Text)
			}
		}
	}
}

// A term holds one counter and one policer, so the set of another name
// replaces the device's: the plan says so, does not list the old one as kept,
// and the back-out puts it back, so that the device is as it was.
func TestFirewallPlanReplacesTheCounterAndThePolicer(t *testing.T) {
	const pre = "set firewall family inet filter edge-in term icmp then "
	// both policers are defined: a term that uses one the device lacks is held
	const pol = "set firewall policer slow if-exceeding bandwidth-limit 1m\nset firewall policer slow then discard\n" +
		"set firewall policer fast if-exceeding bandwidth-limit 10m\nset firewall policer fast then discard\n"
	device := fwDevice(t, fwReal+pre+"count old\n"+pre+"policer slow\n"+pre+"log\n"+fwLo0+pol)
	d := fwPlan(t, device, pre+"count new\n"+pre+"policer fast\n", fwOpt)
	if got := lines(d, "firewall"); len(got) != 2 || got[0] != pre+"count new" || got[1] != pre+"policer fast" {
		t.Fatalf("lines %q", got)
	}
	for _, w := range []string{
		"the term icmp of the firewall filter edge-in (inet) has 'count old' on the device: a term holds one count, so 'count new' replaces it",
		"has 'policer slow' on the device: a term holds one policer, so 'policer fast' replaces it"} {
		if !fwHas(d.Warnings, w) {
			t.Errorf("no warning %q: %q", w, d.Warnings)
		}
	}
	kept := func(d Delta, stmt string) bool {
		for _, k := range d.Kept {
			if k.Text == stmt {
				return true
			}
		}
		return false
	}
	if kept(d, pre+"count old") || kept(d, pre+"policer slow") || !kept(d, pre+"log") {
		t.Errorf("kept: %+v", d.Kept)
	}
	rep := strings.Join(strings.Fields(strings.ReplaceAll(Report(d, Header{}, Wrapper{}), "\n#", "\n")), " ")
	if !strings.Contains(rep, "different: the firewall filter edge-in: 2 statements") || !strings.Contains(rep, "'count new' replaces it") ||
		!strings.Contains(rep, "Kept: firewall 12 statements") {
		t.Errorf("the report does not say what is replaced:\n%s", rep)
	}
	// the device's own difference shows the old names go: no change outside
	// the plan, which an apply would stop at; the counter of another term is one
	cmp := func(term string) CompareText {
		c, err := ParseCompare("[edit firewall family inet filter edge-in term " + term + " then]\n-    count old;\n+    count new;\n")
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	if un := cmp("icmp").Unexplained(d); len(un) != 0 {
		t.Errorf("the replaced counter is a change outside the plan: %q", un)
	}
	if un := cmp("allow-ntp").Unexplained(d); len(un) != 2 {
		t.Errorf("the counter of another term is explained: %q", un)
	}
	before := ParseJunos(device)
	cfg := ParseJunos(device)
	if err := cfg.Apply(d.Lines); err != nil {
		t.Fatal(err)
	}
	after := strings.Join(cfg.Statements(), "\n")
	if strings.Contains(after, pre+"count old") || strings.Contains(after, pre+"policer slow") {
		t.Errorf("the device holds two of one:\n%s", after)
	}
	if err := cfg.Apply(d.Backout); err != nil {
		t.Fatal(err)
	}
	if got, want := strings.Join(cfg.Statements(), "\n"), strings.Join(before.Statements(), "\n"); got != want {
		t.Errorf("after the back-out:\n%s\nwant\n%s", got, want)
	}

	// nothing to replace: the back-out takes the counter away, and the plan
	// says nothing of a replacement
	device = fwDevice(t, fwReal+fwLo0)
	d = fwPlan(t, device, pre+"count new\n", fwOpt)
	if len(lines(d, "firewall")) != 1 || fwHas(d.Warnings, "replaces it") {
		t.Errorf("lines %q, warnings %q", lines(d, "firewall"), d.Warnings)
	}
	cfg = ParseJunos(device)
	if err := cfg.Apply(append(d.Lines, d.Backout...)); err != nil || strings.Contains(cfg.Text(), "count new") {
		t.Errorf("after the back-out (%v):\n%s", err, cfg.Text())
	}
}

// A replacement the joint judgement holds back with the rest of the filter's
// lines leaves the device's counter where it is: kept, and no word of a
// replacement.
func TestFirewallPlanHeldBackReplacesNoCounter(t *testing.T) {
	const pre = "set firewall family inet filter edge-in term "
	dev := fwDevice(t, jp+"a from source-prefix-list mgmt-hosts\n"+jp+"a then count old\n"+jp+"a then accept\n"+jp+"b from source-prefix-list ops-hosts\n"+jp+"b then accept\n"+jp+"rest then discard\n"+
		"set policy-options prefix-list mgmt-hosts 192.0.2.9/32\nset policy-options prefix-list ops-hosts 198.51.100.0/24\n"+fwLo0)
	b := jp + "a then count new\n" + jp + "b from source-prefix-list ops-hosts\n" + jp + "b then discard\n"
	l := "set policy-options prefix-list mgmt-hosts 192.0.2.9/32\n"
	d := jointPlan(t, dev, b, b, l, l, []devices.Removal{poRemoval("mgmt-hosts", "198.51.100.0/24")}, jointOpt)
	if got := lines(d, "firewall"); len(got) != 0 || fwHas(d.Warnings, "replaces it") {
		t.Fatalf("lines %q, warnings %q", got, d.Warnings)
	}
	n := 0
	for _, k := range d.Kept {
		if k.Text == pre+"a then count old" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("the device's counter is listed as kept %d times: %+v", n, d.Kept)
	}
}

// A filter the plan creates whole is backed out with one delete, and a comment
// line before it says what the delete takes and when the commit fails; the
// back-out of a term has no such line.
func TestFirewallBackoutOfAFilterCreatedWholeSaysToLookFirst(t *testing.T) {
	block := `set firewall family inet filter edge-new term icmp from protocol icmp
set firewall family inet filter edge-new term icmp then accept
set firewall family inet filter edge-new term rest then discard
`
	d := fwPlan(t, fwDevice(t, fwReal+fwLo0), block, fwOpt)
	var bo []Line
	for i, l := range d.Backout {
		if strings.HasPrefix(l.Text, "delete firewall") {
			bo = append(bo, d.Backout[max(i-1, 0)], l)
		}
	}
	if len(bo) != 2 || bo[0].Op != OpComment || bo[1].Op != OpDelete || bo[1].Text != "delete firewall family inet filter edge-new" {
		t.Fatalf("the back-out: %q", shownLines(bo))
	}
	for _, want := range []string{"the filter edge-new (inet) was created by this plan", "look at it first", "every term added to it since", "the commit fails while the filter is attached"} {
		if !strings.Contains(bo[0].Text, want) {
			t.Errorf("the comment lacks %q: %s", want, bo[0].Text)
		}
	}
	d = fwPlan(t, fwDevice(t, fwReal+fwLo0), fwSNMP, fwOpt)
	if got := strings.Join(shownLines(d.Backout), "\n"); !strings.Contains(got, "delete firewall family inet filter edge-in term allow-snmp") || strings.Contains(got, "was created by this plan: look") {
		t.Errorf("the back-out of a term: %s", got)
	}
}
