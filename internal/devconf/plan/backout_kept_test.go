package plan

// A kept back-out stands for a later plan of the same pull only when it holds
// every line of that plan's own back-out: the lines are compared, not the names
// of the sections.

import (
	"strings"
	"testing"
)

// For every fixture and every one of its sections: the back-out kept from the
// whole plan undoes a plan of that section alone when it holds each of the
// lines of the narrow plan's back-out (checked here by a plain search of the
// text for each line), a plan never undoes more than it holds, and a back-out
// is never taken for the plan of another set of lines.
func TestKeptBackoutUndoesANarrowerPlanByItsLines(t *testing.T) {
	covered, refused := 0, 0
	for _, f := range fixtures(t) {
		exp, cur, plain := f.load(t)
		h, w := f.header(), Wrapper{ConfirmMinutes: 5}
		whole, err := Plan(f.vendor, exp, cur, plain, f.options())
		if err != nil {
			t.Fatal(err)
		}
		kept, kerr := StoredBackout(whole, h, w)
		if kerr != nil {
			continue
		}
		if r := CompareKeptBackout(kept, whole, h, w); r.Loses || r.Undoes == hasMarkedLine(whole, h, w) {
			t.Errorf("%s: the whole plan against its own back-out: %+v", f.name, r)
		}
		for _, sec := range whole.Planned() {
			o := f.options()
			o.Sections = []string{sec}
			d, err := Plan(f.vendor, exp, cur, plain, o)
			if err != nil {
				t.Fatal(err)
			}
			if d.Empty() || !HasBackout(d) || !d.backoutKept() {
				continue
			}
			r := CompareKeptBackout(kept, d, h, w)
			want := true
			for _, l := range BackoutLines(d.kept(), h, w) {
				if !l.Wrapper && !strings.Contains(kept, l.Text) {
					want = false
				}
				if reMarked.MatchString(l.Text) {
					want = false
				}
			}
			if f.vendor != "juniper" {
				// a line can sit in another submode's text, and a unit's steps are
				// numbered: the comparison is stricter than a search, never looser
				if r.Undoes && !want {
					t.Errorf("%s [%s]: the comparison undoes a plan whose lines are not in the text", f.name, sec)
				}
			} else if r.Undoes != want {
				t.Errorf("%s [%s]: undoes %v, the text search says %v", f.name, sec, r.Undoes, want)
			}
			if r.Undoes {
				covered++
			} else {
				refused++
			}
		}
	}
	if covered == 0 {
		t.Errorf("no narrower plan was covered (%d refused): the test proves nothing", refused)
	}
}

func hasMarkedLine(d Delta, h Header, w Wrapper) bool {
	for _, l := range BackoutLines(d.kept(), h, w) {
		if reMarked.MatchString(l.Text) {
			return true
		}
	}
	return false
}

// The lists of the block grown between two plans: the second plan's back-out
// holds the first's lines and more, so the first plan's does not undo it, and
// the second's undoes the first's.
func TestKeptBackoutOfAnEarlierPlanDoesNotUndoAGrownPlan(t *testing.T) {
	one := map[string][]string{"mgmt-hosts": {"192.0.2.50/32"}}
	two := map[string][]string{"mgmt-hosts": {"192.0.2.50/32", "192.0.2.51/32"}}
	only := Options{Scope: "lab", Device: "jsw1", Sections: []string{"policy-options"}}
	h, w := Header{Device: "jsw1", Scope: "lab", Vendor: "juniper", Pulled: tPull, Now: tNow, User: "alice"}, Wrapper{ConfirmMinutes: 5}
	a := planGrown(t, one, one, nil, only)
	b := planGrown(t, one, two, nil, only)
	keptA, err := StoredBackout(a, h, w)
	if err != nil {
		t.Fatal(err)
	}
	keptB, err := StoredBackout(b, h, w)
	if err != nil {
		t.Fatal(err)
	}
	if r := CompareKeptBackout(keptA, b, h, w); r.Undoes || r.Loses {
		t.Errorf("the first plan's back-out against the grown plan: %+v", r)
	}
	if r := CompareKeptBackout(keptB, a, h, w); !r.Undoes || r.Loses != true {
		t.Errorf("the grown plan's back-out against the first plan: %+v", r)
	}
	if r := CompareKeptBackout(keptA, a, h, w); !r.Undoes || r.Loses {
		t.Errorf("a plan against its own back-out: %+v", r)
	}
	// the other direction of the same fact: A is inside B, so B replaces A
	// and loses nothing of what A undid
	for _, want := range []string{"192.0.2.50/32", "192.0.2.51/32"} {
		if !strings.Contains(keptB, "delete policy-options prefix-list mgmt-hosts "+want) {
			t.Errorf("the grown plan's back-out lacks %s", want)
		}
	}
	// a plan whose back-out lines are all secret keeps nothing: never undone
	if r := CompareKeptBackout(keptA, Delta{}, h, w); r.Undoes || r.Loses {
		t.Errorf("an empty plan: %+v", r)
	}
}
