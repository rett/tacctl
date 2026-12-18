package plan

// What a record cut off at the number of uses it keeps hides, and a record
// that did not look at all: what cannot be told is refused (the additions),
// and a cut record of one kind is no reason to leave the other judged.

import (
	"strings"
	"testing"

	"github.com/rett/tacctl/internal/devconf"
)

// cutPlan is jointPlan with a change of the record before the plan is made.
func cutPlan(t *testing.T, device, block, lists string, opt Options, cut func(*devconf.Extracted)) Delta {
	t.Helper()
	pulled, exp := fwExpected(t, block, lists), fwExpected(t, block, lists)
	cur, err := devconf.Extract("juniper", device, pulled...)
	if err != nil {
		t.Fatal(err)
	}
	cut(&cur)
	d, err := Plan("juniper", exp, cur, cur, opt)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// the filter that reads a list ahead of the term that accepts the login, the
// address of the login added to that list
const (
	cutFilter = jp + "d from source-prefix-list bad\n" + jp + "d then discard\n" + jp + "a from source-prefix-list mgmt-hosts\n" + jp + "a then accept\n" +
		"set policy-options prefix-list bad 192.0.2.1/32\n"
	cutLists = "set policy-options prefix-list bad 198.51.100.7/32\n"
	cutBlock = "set firewall family inet filter other term t then accept\n"
)

// An addition to a list used by more statements than the pull keeps is not
// typed, in a plan and in an apply, as the removal of an entry is not: whether
// it cuts the login off cannot be ruled out.
func TestAdditionToAListOfATruncatedRecordIsHeldBack(t *testing.T) {
	device := fwDevice(t, cutFilter+fwLo0)
	for _, apply := range []bool{false, true} {
		o := fwOpt
		o.Apply = apply
		d := cutPlan(t, device, cutBlock, cutLists, o, func(c *devconf.Extracted) { c.Refs.Truncated = true })
		if got := lines(d, "policy-options"); len(got) != 0 {
			t.Errorf("apply %v: the plan types %q", apply, got)
		}
		if !fwHas(d.Withheld, additionHeldPrefix) || !fwHas(d.Withheld, "used by more statements than a pull records") {
			t.Errorf("apply %v: withheld %q", apply, d.Withheld)
		}
		if fwHas(d.Warnings, "was not checked") {
			t.Errorf("apply %v: the plan only warns: %q", apply, d.Warnings)
		}
	}
	// a list the cut record has no use for is no concern of it (the record
	// still says which lists it looked for): an entry of a list nothing reads
	d := cutPlan(t, device, cutBlock, cutLists+"set policy-options prefix-list unused 203.0.113.9/32\n", fwOpt, func(c *devconf.Extracted) { c.Refs.Truncated = true })
	if got := lines(d, "policy-options"); len(got) != 0 {
		t.Errorf("a cut record: the plan types %q", got)
	}
}

// A record that did not look for the uses of the list (it is older than the
// block) is planned from with a warning, and not applied from.
func TestAdditionToAListThePullDidNotLookAtIsHeldBackInAnApplyOnly(t *testing.T) {
	device := fwDevice(t, cutFilter+fwLo0)
	older := func(c *devconf.Extracted) { c.Refs = nil }
	d := cutPlan(t, device, cutBlock, cutLists, fwOpt, older)
	if got := lines(d, "policy-options"); len(got) != 1 || !fwHas(d.Warnings, "did not look for the firewall filters that read the prefix list bad") {
		t.Errorf("plan: lines %q, warnings %q", got, d.Warnings)
	}
	o := fwOpt
	o.Apply = true
	d = cutPlan(t, device, cutBlock, cutLists, o, older)
	if got := lines(d, "policy-options"); len(got) != 0 || !fwHas(d.Withheld, additionHeldPrefix+"the read of this device did not look for") {
		t.Errorf("apply: lines %q, withheld %q", got, d.Withheld)
	}
}

// With the record of the firewall filters cut off the firewall section types
// nothing, and the additions and removals of the other section are still judged
// together, with the record of the lists.
func TestJointJudgesTheListsWhenTheFilterRecordIsCutOff(t *testing.T) {
	dev := fwDevice(t, jp+"d1 from source-prefix-list bad1\n"+jp+"d1 then discard\n"+jp+"d2 from source-prefix-list bad2\n"+jp+"d2 then discard\n"+
		jp+"a from source-prefix-list mgmt-hosts\n"+jp+"a then accept\n"+
		"set policy-options prefix-list bad1 192.0.2.1/32\nset policy-options prefix-list bad2 192.0.2.2/32\n"+fwLo0)
	l := "set policy-options prefix-list bad1 198.51.100.7/32\nset policy-options prefix-list bad2 198.51.100.7/32\n"
	cut := func(c *devconf.Extracted) { c.FWRefs.Truncated = true }
	d := cutPlan(t, dev, cutBlock, l, jointOpt, cut)
	if got := typedLines(d); len(got) != 0 {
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
	var skipped []string
	for _, k := range d.Skipped {
		skipped = append(skipped, k.Why)
	}
	// and the other way round: with the record of the lists cut off the terms of
	// the firewall block are still judged, with the record of the filters
	d = cutPlan(t, fwDevice(t, fwReal+fwLo0), fwLock, fwLists, jointOpt, func(c *devconf.Extracted) { c.Refs.Truncated = true })
	if got := lines(d, "firewall"); len(got) != 0 || !fwHas(d.Withheld, "could be cut off") {
		t.Errorf("a cut record of the lists: lines %q, withheld %q", got, d.Withheld)
	}
	if !fwHas(skipped, "more places that apply or read a filter than a pull keeps") {
		t.Errorf("the firewall section is not left out: %q", skipped)
	}
}
