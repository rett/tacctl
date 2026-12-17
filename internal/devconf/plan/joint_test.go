package plan

// The joint lock-out judgement (joint.go): the changes of the policy-options
// and the firewall sections together, against the filters as the pull
// recorded them. Each test here is a plan that every section's own guard lets
// through and that cuts the login off, or one that must still be typed, and
// each fails without the part of the judgement it names.

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/rett/tacctl/internal/devconf"
	"github.com/rett/tacctl/internal/devconf/filtereval"
	"github.com/rett/tacctl/internal/devices"
)

const jp = "set firewall family inet filter edge-in term "

// jointOpt is the plan of an apply, from an address of mgmt-hosts.
var jointOpt = Options{Scope: "lab", Device: "jsw1", From: "198.51.100.7", Apply: true}

// jointPlan plans a device that was pulled with pulledBlock and pulledLists in
// the rendering against block, lists and the removals of the policy-options
// section.
func jointPlan(t *testing.T, device, pulledBlock, block, pulledLists, lists string, rms []devices.Removal, opt Options) Delta {
	t.Helper()
	pulled, exp := fwExpected(t, pulledBlock, pulledLists), fwExpected(t, block, lists)
	for _, e := range [][]devices.Section{pulled, exp} {
		for i := range e {
			if e[i].Name == devconf.SectionPolicyOptions {
				e[i].Removals = rms
			}
		}
	}
	cur, err := devconf.Extract("juniper", device, pulled...)
	if err != nil {
		t.Fatal(err)
	}
	d, err := Plan("juniper", exp, cur, cur, opt)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// heldWith says whether a Withheld entry has the words.
func heldWith(d Delta, words ...string) bool {
	for _, w := range d.Withheld {
		ok := true
		for _, x := range words {
			ok = ok && strings.Contains(w, x)
		}
		if ok {
			return true
		}
	}
	return false
}

// typed lists what the plan types of the two sections.
func typedLines(d Delta) []string {
	return append(lines(d, "firewall"), lines(d, "policy-options")...)
}

// backoutOf lists the back-out lines that name a hierarchy.
func backoutOf(d Delta, hierarchy string) []string {
	var out []string
	for _, l := range d.Backout {
		if strings.Contains(l.Text, hierarchy) {
			out = append(out, l.Shown())
		}
	}
	return out
}

func TestFwLostTable(t *testing.T) {
	hit := func(term string, sure bool) filtereval.Hit { return filtereval.Hit{Term: term, Sure: sure} }
	v := func(a filtereval.Answer, hits ...filtereval.Hit) filtereval.Verdict {
		return filtereval.Verdict{Answer: a, Hits: hits, Why: "x"}
	}
	for _, c := range []struct {
		name          string
		before, after filtereval.Verdict
		lost          bool
	}{
		{"accepted and still accepted", v(filtereval.Accepted, hit("a", true)), v(filtereval.Accepted, hit("a", true)), false},
		{"accepted, then certainly not", v(filtereval.Accepted, hit("a", true)), v(filtereval.NotAccepted), true},
		{"accepted, then cannot tell", v(filtereval.Accepted, hit("a", true)), v(filtereval.CannotTell, hit("a", true)), true},
		{"may be accepted, then certainly not", v(filtereval.CannotTell, hit("a", false)), v(filtereval.NotAccepted), true},
		{"may be accepted and nothing changed", v(filtereval.CannotTell, hit("a", false)), v(filtereval.CannotTell, hit("a", false)), false},
		{"may be accepted by another term", v(filtereval.CannotTell, hit("a", false)), v(filtereval.CannotTell, hit("b", false)), true},
		{"was not accepted", v(filtereval.NotAccepted), v(filtereval.NotAccepted), false},
		{"not accepted, then accepted", v(filtereval.NotAccepted), v(filtereval.Accepted, hit("a", true)), false},
		{"may be accepted, then accepted", v(filtereval.CannotTell, hit("a", false)), v(filtereval.Accepted, hit("a", true)), false},
	} {
		if _, lost := fwLost(c.before, c.after); lost != c.lost {
			t.Errorf("%s: lost is %v, want %v", c.name, lost, c.lost)
		}
	}
}

// 1: after the plan the filter is no longer certain to accept the login (a
// term of only an 'except' may match it): the plan does not type it.
func TestJointRefusesWhenItCannotTellAfterwards(t *testing.T) {
	o := jointOpt
	o.From = "203.0.113.50"
	dev := fwDevice(t, jp+"ops from source-address 203.0.113.0/24\n"+jp+"ops then accept\n"+jp+"rest then discard\n"+fwLo0)
	b := jp + "only from source-prefix-list mgmt-hosts except\n" + jp + "only then discard\ninsert firewall family inet filter edge-in term only before term ops\n"
	d := jointPlan(t, dev, b, b, fwLists, fwLists, nil, o)
	if got := typedLines(d); len(got) != 0 {
		t.Errorf("the plan types %q", got)
	}
	if !heldWith(d, "edge-in", "accepts tcp from 203.0.113.50 to port 22", "would not be certain to after this plan", "could be cut off") {
		t.Errorf("withheld %q", d.Withheld)
	}
	if fwHas(d.Warnings, "cannot tell whether the firewall filter") {
		t.Errorf("the plan only warns: %q", d.Warnings)
	}
	// a login of the list: the 'except' term does not match it, the term is
	// decided for it, and the plan is typed
	o.From = "198.51.100.7"
	d = jointPlan(t, dev, b, b, fwLists, fwLists, nil, o)
	if len(lines(d, "firewall")) != 3 {
		t.Errorf("an address the term decides: the plan types %q", lines(d, "firewall"))
	}
}

// A login that the filter only may have accepted, and a change that leaves
// that as it was, is no loss: the plan types it.
func TestJointTypesAChangeThatLeavesAMaybeAsItWas(t *testing.T) {
	o := jointOpt
	o.From = "203.0.113.50"
	maybe := jp + "maybe from source-prefix-list mgmt-hosts except\n" + jp + "maybe then accept\n"
	dev := fwDevice(t, maybe+jp+"rest then discard\n"+fwLo0)
	b := jp + "icmp from protocol icmp\n" + jp + "icmp then accept\ninsert firewall family inet filter edge-in term icmp before term rest\n"
	d := jointPlan(t, dev, b, b, fwLists, fwLists, nil, o)
	if got := lines(d, "firewall"); len(got) != 3 || len(d.Withheld) != 0 {
		t.Errorf("lines %q, withheld %q", got, d.Withheld)
	}
}

// 2: an entry the block requires absent and a changed action, in one plan:
// the filter is judged with both.
func TestJointJudgesAnAbsentEntryAndAChangedActionTogether(t *testing.T) {
	dev := fwDevice(t, jp+"a from source-prefix-list mgmt-hosts\n"+jp+"a then accept\n"+jp+"b from source-prefix-list ops-hosts\n"+jp+"b then accept\n"+jp+"rest then discard\n"+
		"set policy-options prefix-list mgmt-hosts 192.0.2.9/32\nset policy-options prefix-list ops-hosts 198.51.100.0/24\n"+fwLo0)
	b := jp + "b from source-prefix-list ops-hosts\n" + jp + "b then discard\n"
	l := "set policy-options prefix-list mgmt-hosts 192.0.2.9/32\n"
	d := jointPlan(t, dev, b, b, l, l, []devices.Removal{poRemoval("mgmt-hosts", "198.51.100.0/24")}, jointOpt)
	if got := typedLines(d); len(got) != 0 {
		t.Errorf("the plan types %q", got)
	}
	if !heldWith(d, removalHeldPrefix, "mgmt-hosts 198.51.100.0/24", "could be cut off") || len(d.HeldRemovals()) != 1 {
		t.Errorf("the removal is not held: %q", d.Withheld)
	}
	if !heldWith(d, "the changes of the firewall filter edge-in (inet) are held back", "term b then discard") {
		t.Errorf("the term is not held: %q", d.Withheld)
	}
	if got := append(backoutOf(d, "firewall"), backoutOf(d, "policy-options")...); len(got) != 0 {
		t.Errorf("the back-out undoes what is not typed: %q", got)
	}
	for _, s := range d.Sections {
		if (s.Name == "firewall" || s.Name == "policy-options") && s.Statements != 0 {
			t.Errorf("section %s counts %d statements", s.Name, s.Statements)
		}
	}
	// the device keeps the action it has: it is listed, not deleted
	if !slicesHasKept(d, "set firewall family inet filter edge-in term b then accept") {
		t.Errorf("kept %v", d.Kept)
	}

	// the same removal, an addition and a changed action, where the login stays
	// accepted by the entry that is not touched: everything is typed
	l = "set policy-options prefix-list mgmt-hosts 203.0.113.9/32\n"
	d = jointPlan(t, dev, b, b, l, l, []devices.Removal{poRemoval("mgmt-hosts", "192.0.2.9/32")}, jointOpt)
	if got := typedLines(d); len(got) != 4 || len(d.Withheld) != 0 {
		t.Errorf("lines %q, withheld %q", got, d.Withheld)
	}
}

func slicesHasKept(d Delta, text string) bool {
	for _, k := range d.Kept {
		if k.Text == text {
			return true
		}
	}
	return false
}

// 3: a filter that the block names and the pull did not read is not a filter
// the device lacks: it is held with the reason, nothing of it is created and
// the back-out never deletes it; the filters the pull read are planned.
func TestJointTakesAFilterTheBlockGainedAfterThePullAsUnread(t *testing.T) {
	dev := fwDevice(t, fwReal+fwLo0)
	pulled := "set firewall family inet filter other term t then accept\n"
	b := jp + "allow-ssh from protocol tcp\n" + jp + "allow-ssh then accept\n" + pulled
	d := jointPlan(t, dev, pulled, b, fwLists, fwLists, nil, jointOpt)
	if !heldWith(d, "the firewall filter edge-in (inet) was added to the block after the pull", "term allow-ssh then accept") {
		t.Errorf("withheld %q", d.Withheld)
	}
	if got := lines(d, "firewall"); len(got) != 1 || !strings.Contains(got[0], "filter other term t then accept") {
		t.Errorf("the plan types %q: the filter the pull read is planned, the other is not", got)
	}
	if got := backoutOf(d, "filter edge-in"); len(got) != 0 {
		t.Errorf("the back-out touches the filter: %q", got)
	}
	if got := backoutOf(d, "firewall"); len(got) != 1 || !strings.Contains(got[0], "filter other") {
		t.Errorf("the back-out of the filters: %q", got)
	}
	if len(d.UnreadFilters) != 1 || d.UnreadFilters[0] != "inet edge-in" || !fwHas(d.Warnings, "was not read (a filter that was not read is not one the device lacks)") {
		t.Errorf("unread %q, warnings %q", d.UnreadFilters, d.Warnings)
	}
	if fwHas(d.Warnings, "is not on this device and is created whole") && !fwHas(d.Warnings, "filter other") {
		t.Errorf("warnings %q", d.Warnings)
	}
	for _, it := range d.Items {
		if it.Section == "firewall" && strings.Contains(it.Statement, "filter edge-in") {
			t.Errorf("the compare reports the unread filter: %+v", it)
		}
	}

	// when the pull read none of the filters, the section is left out
	d = jointPlan(t, dev, pulled, jp+"allow-ssh from protocol tcp\n"+jp+"allow-ssh then accept\n", fwLists, fwLists, nil, jointOpt)
	if got := typedLines(d); len(got) != 0 || len(backoutOf(d, "firewall")) != 0 {
		t.Errorf("lines %q, back-out %q", got, d.Backout)
	}
	if !fwHas(d.Warnings, "newer than the pull of this device") {
		t.Errorf("warnings %q", d.Warnings)
	}
}

// 4: two lists, each read by a discard term ahead of the accept: each
// addition alone would cut the login off, and so do both.
func TestJointJudgesTwoAdditionsTogether(t *testing.T) {
	dev := fwDevice(t, jp+"d1 from source-prefix-list bad1\n"+jp+"d1 then discard\n"+jp+"d2 from source-prefix-list bad2\n"+jp+"d2 then discard\n"+
		jp+"a from source-prefix-list mgmt-hosts\n"+jp+"a then accept\n"+
		"set policy-options prefix-list bad1 192.0.2.1/32\nset policy-options prefix-list bad2 192.0.2.2/32\n"+fwLo0)
	l := "set policy-options prefix-list bad1 198.51.100.7/32\nset policy-options prefix-list bad2 198.51.100.7/32\n"
	b := "set firewall family inet filter other term t then accept\n"
	d := jointPlan(t, dev, b, b, l, l, nil, jointOpt)
	if got := lines(d, "policy-options"); len(got) != 0 {
		t.Errorf("the plan types %q", got)
	}
	n := 0
	for _, w := range d.Withheld {
		if strings.HasPrefix(w, additionHeldPrefix) && strings.Contains(w, "could be cut off") {
			n++
		}
	}
	if n != 2 {
		t.Errorf("%d entries held, want 2: %q", n, d.Withheld)
	}
	// the filter that loses nothing is typed
	if got := lines(d, "firewall"); len(got) != 1 {
		t.Errorf("firewall: %q", got)
	}
}

// Two filters, one list each: the one that loses the login is held and the
// other is typed.
func TestJointHoldsOnlyTheFilterThatLosesTheLogin(t *testing.T) {
	two := "set firewall family inet filter edge-two term a from source-prefix-list mgmt-hosts\n" +
		"set firewall family inet filter edge-two term a then accept\n" +
		"set firewall family inet filter edge-two term x from source-prefix-list bad2\n" +
		"set firewall family inet filter edge-two term x then discard\n"
	// edge-two accepts the login before the discard term that reads bad2
	dev := fwDevice(t, jp+"d1 from source-prefix-list bad1\n"+jp+"d1 then discard\n"+jp+"a from source-prefix-list mgmt-hosts\n"+jp+"a then accept\n"+two+
		"set policy-options prefix-list bad1 192.0.2.1/32\nset policy-options prefix-list bad2 192.0.2.2/32\n"+
		fwLo0+"set interfaces me0 unit 0 family inet filter input edge-two\n")
	l := "set policy-options prefix-list bad1 198.51.100.7/32\nset policy-options prefix-list bad2 198.51.100.7/32\n"
	b := "set firewall family inet filter other term t then accept\n"
	d := jointPlan(t, dev, b, b, l, l, nil, jointOpt)
	got := lines(d, "policy-options")
	if len(got) != 1 || !strings.Contains(got[0], "prefix-list bad2 198.51.100.7/32") {
		t.Errorf("the plan types %q: bad2 only", got)
	}
	if !heldWith(d, additionHeldPrefix, "prefix-list bad1 198.51.100.7/32", "edge-in") {
		t.Errorf("withheld %q", d.Withheld)
	}
}

// 5: an entry, a list or the whole hierarchy that is deactivated on the device
// accepts nothing: the term that reads it is not the one that lets the login
// through.
func TestJointCountsADeactivatedEntryAsAbsent(t *testing.T) {
	for _, de := range []string{
		"deactivate policy-options prefix-list mgmt-hosts\n",
		"deactivate policy-options prefix-list mgmt-hosts 198.51.100.0/24\n",
		"deactivate policy-options\n",
	} {
		dev := fwDevice(t, jp+"a from source-prefix-list mgmt-hosts\n"+jp+"a then accept\n"+jp+"b from source-address 198.51.100.0/24\n"+jp+"b then accept\n"+jp+"rest then discard\n"+de+fwLo0)
		b := jp + "b from source-address 198.51.100.0/24\n" + jp + "b then discard\n"
		d := jointPlan(t, dev, b, b, "", "", nil, jointOpt)
		if got := typedLines(d); len(got) != 0 {
			t.Errorf("%s: the plan types %q", strings.TrimSpace(de), got)
		}
		if !heldWith(d, "edge-in", "accepts tcp from 198.51.100.7 to port 22", "by its term b", "could be cut off") {
			t.Errorf("%s: withheld %q", strings.TrimSpace(de), d.Withheld)
		}
	}
}

// What a hold leaves behind must still commit: a term that stays and reads a
// list that only the lines held back would have created is held too.
func TestJointHoldsATermWhoseListIsNoLongerCreated(t *testing.T) {
	dev := fwDevice(t, jp+"a from source-prefix-list mgmt-hosts\n"+jp+"a then accept\n"+jp+"rest then discard\n"+
		"set firewall family inet filter edge-two term x then accept\n"+fwLo0)
	pulled := "set firewall family inet filter edge-two term x then accept\n"
	b := jp + "n1 from source-prefix-list newlist\n" + jp + "n1 then discard\ninsert firewall family inet filter edge-in term n1 before term a\n" +
		"set firewall family inet filter edge-two term y from source-prefix-list newlist\n" +
		"set firewall family inet filter edge-two term y then accept\ninsert firewall family inet filter edge-two term y before term x\n"
	l := "set policy-options prefix-list newlist 198.51.100.7/32\n"
	// the pull read newlist: the device has no entry of it
	d := jointPlan(t, dev, pulled+b, pulled+b, fwLists+"set policy-options prefix-list newlist 192.0.2.99/32\n", l, nil, jointOpt)
	if got := typedLines(d); len(got) != 0 {
		t.Errorf("the plan types %q", got)
	}
	if !heldWith(d, "edge-two", "reads the prefix list newlist", "once the entries held back are left out", "the commit would fail") {
		t.Errorf("withheld %q", d.Withheld)
	}
	if !heldWith(d, "edge-in", "could be cut off") {
		t.Errorf("withheld %q", d.Withheld)
	}
}

// A filter the model cannot read, before or after, is no excuse: it is a
// refusal, with the filter's own words.
func TestLossOfRefusesAFilterItCannotRead(t *testing.T) {
	stmts := []string{
		"set firewall family inet filter edge-in term a from source-address 198.51.100.0/24",
		"set firewall family inet filter edge-in term a then accept",
	}
	key := filtereval.Key{Family: "inet", Name: "edge-in"}
	ok := filtereval.Parse(stmts)[key]
	unsure := filtereval.Parse(append(slices.Clone(stmts), "deactivate firewall family inet filter edge-in"))[key]
	ats := filtereval.Attachments([]string{"set interfaces lo0 unit 0 family inet filter input edge-in"}, "edge-in")
	fl := []flow{{what: "the login", peer: netip.MustParseAddr("198.51.100.7"), proto: filtereval.ProtoTCP, port: 22, peerOpens: true}}
	if why := lossOf(key, ats, fl, ok, ok, nil, nil); why != "" {
		t.Errorf("a filter that does not change: %q", why)
	}
	if why := lossOf(key, ats, fl, unsure, ok, nil, nil); !strings.Contains(why, "cannot tell what the firewall filter edge-in") || !strings.Contains(why, "a deactivate line covers") {
		t.Errorf("unreadable before: %q", why)
	}
	if why := lossOf(key, ats, fl, ok, unsure, nil, nil); !strings.Contains(why, "after the plan") {
		t.Errorf("unreadable after: %q", why)
	}
}
