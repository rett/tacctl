package plan

// The firewall section (D339, 0.2.31): the terms of the owner's own filters,
// added where the device lacks them and changed where the block states a
// terminating action the device's term has not. A filter the device lacks is
// created whole; the section never removes a term, a filter or a match, never
// moves a term that exists, and never attaches or detaches a filter (D340: the
// block has no 'interfaces' statement and nothing here says how to attach).
//
// What it types can lock people out: a term inserted before the one that
// accepts the login, a discard where the login was accepted, a prefix list
// entry that an earlier discard term reads. So the filter as it would be after
// the whole plan (the lists, the terms, their order, their actions) is judged
// against the traffic that must keep passing, for every place the filter is
// applied (lock-out guard, firewallGuard), and a change that would lose it is
// held back with its reason.

import (
	"net/netip"
	"slices"
	"strings"

	"github.com/rett/tacctl/internal/blocks"
	"github.com/rett/tacctl/internal/devconf"
	"github.com/rett/tacctl/internal/devconf/filtereval"
	"github.com/rett/tacctl/internal/devices"
)

// fwRowID is the owned row of the section.
const fwRowID = "junos.firewall.filter"

// fwTerm is the statements of one term, as texts, in order.
type fwTerm struct {
	name  string
	lines []string
	raw   []string
}

// fwmFilter is a filter as a set of statements grouped by term.
type fwmFilter struct {
	fam, name  string
	terms      []*fwTerm
	deact      []string
	deactWhole bool
	deactTerms map[string]bool
	// other counts the statements that belong to no term (a filter option).
	other int
}

func (f *fwmFilter) term(name string) *fwTerm {
	for _, t := range f.terms {
		if t.name == name {
			return t
		}
	}
	return nil
}

func (f *fwmFilter) index(name string) int {
	return slices.IndexFunc(f.terms, func(t *fwTerm) bool { return t.name == name })
}

// names are the terms' names, in order.
func (f *fwmFilter) names() []string {
	var out []string
	for _, t := range f.terms {
		out = append(out, t.name)
	}
	return out
}

// fwModel is the filters of a list of statements, in the order of their first
// statement.
type fwModel struct{ filters []*fwmFilter }

func (m *fwModel) filter(fam, name string) *fwmFilter {
	for _, f := range m.filters {
		if f.fam == fam && f.name == name {
			return f
		}
	}
	f := &fwmFilter{fam: fam, name: name, deactTerms: map[string]bool{}}
	m.filters = append(m.filters, f)
	return f
}

func (m *fwModel) find(fam, name string) *fwmFilter {
	for _, f := range m.filters {
		if f.fam == fam && f.name == name {
			return f
		}
	}
	return nil
}

// fwParse groups the 'set' and 'deactivate' statements of the firewall
// hierarchy by filter and term.
func fwParse(lines []string) *fwModel {
	m := &fwModel{}
	for _, raw := range lines {
		t := splitTokens(strings.TrimSpace(raw))
		if len(t) < 6 || t[0] != "set" && t[0] != "deactivate" {
			continue
		}
		path := t[1:]
		if len(path) < 5 || path[0] != "firewall" || path[1] != "family" || path[3] != "filter" {
			continue
		}
		f := m.filter(path[2], path[4])
		text := joinTokens(t)
		if t[0] == "deactivate" {
			f.deact = append(f.deact, text)
			switch {
			case len(path) == 5:
				f.deactWhole = true
			case len(path) >= 7 && path[5] == "term":
				f.deactTerms[path[6]] = true
			}
			continue
		}
		if len(path) >= 7 && path[5] == "term" {
			tm := f.term(path[6])
			if tm == nil {
				tm = &fwTerm{name: path[6]}
				f.terms = append(f.terms, tm)
			}
			tm.lines = append(tm.lines, text)
			tm.raw = append(tm.raw, strings.TrimSpace(raw))
			continue
		}
		f.other++
	}
	return m
}

// fwKind is the statement's kind in its term ('from', 'then') and its words.
func fwKind(text string) (kind, words string) {
	t := splitTokens(text)
	if len(t) < 10 || t[0] != "set" {
		return "", ""
	}
	return t[8], strings.Join(t[9:], " ")
}

func fwTermining(text string) bool {
	k, w := fwKind(text)
	return k == "then" && blocks.IsTerminating(w)
}

// fwReplacedBy is the device's statement that the set of l replaces: the
// counter or the policer of the term, when it has another name ("" when there
// is none).
func fwReplacedBy(dt *fwTerm, l string) string {
	k, w := fwKind(l)
	key := blocks.FirewallSingle(w)
	if k != "then" || key == "" {
		return ""
	}
	for _, dl := range dt.lines {
		if dk, dw := fwKind(dl); dk == "then" && dl != l && blocks.FirewallSingle(dw) == key {
			return dl
		}
	}
	return ""
}

// fwReplaced is the device's statement a typed line of the firewall section
// replaces ("" for none).
func fwReplaced(l Line) string {
	if l.Op == OpSet && len(l.For) == 2 {
		return l.For[1]
	}
	return ""
}

// fwGone are the device's statements that firewall lines delete or replace.
func fwGone(ls []Line) map[string]bool {
	out := map[string]bool{}
	for _, l := range ls {
		if _, _, ok := fwLinePath(l); !ok {
			continue
		}
		if l.Op == OpDelete {
			out[joinTokens(splitTokens(strings.Replace(l.Text, "delete ", "set ", 1)))] = true
		}
		if old := fwReplaced(l); old != "" {
			out[old] = true
		}
	}
	return out
}

// settleReplaced says, once the guards are done, which counter or policer of
// the device each typed line replaces, and lists as kept the ones whose line
// was held back.
func (p *planner) settleReplaced(d *Delta) {
	gone := map[string]bool{}
	for _, l := range d.Lines {
		old := fwReplaced(l)
		if l.Section != devconf.SectionFirewall || old == "" {
			continue
		}
		gone[old] = true
		fam, name, _ := fwLinePath(l)
		_, nw := fwKind(l.Text)
		_, ow := fwKind(old)
		d.Warnings = appendNew(d.Warnings, "the term "+splitTokens(l.Text)[7]+" of the firewall filter "+name+" ("+fam+") has '"+ow+"' on the device: a term holds one "+
			blocks.FirewallSingle(nw)+", so '"+nw+"' replaces it")
	}
	for _, old := range p.fwOld {
		if !gone[old] {
			d.Kept = append(d.Kept, Kept{Section: devconf.SectionFirewall, Text: old})
		}
	}
}

// fwHold withholds statements with the reason: one entry each, the reason, a
// colon and the statement as it would be typed.
func fwHold(o *secOut, wf *fwmFilter, reason string, texts ...string) {
	fwHoldAs(o, wf, reason, reason, texts...)
}

// fwHoldAs is fwHold with the reason the grouped list says (the subject is
// named there already) apart from the one the flat entry says.
func fwHoldAs(o *secOut, wf *fwmFilter, reason, heldWhy string, texts ...string) {
	for _, t := range texts {
		o.withheld = appendNew(o.withheld, reason+": "+t)
		o.held = addHeld(o.held, fwSubject(wf.fam, wf.name), heldWhy, t)
	}
}

// fwAllLines are the statements of a wanted filter.
func fwAllLines(f *fwmFilter) []string {
	var out []string
	for _, t := range f.terms {
		out = append(out, t.lines...)
	}
	return out
}

// firewallRow is the owned row of the section.
func firewallRow() OwnedRow {
	for _, r := range junosOwned {
		if r.ID == fwRowID {
			return r
		}
	}
	return OwnedRow{}
}

// fwWanted is the rendering's filters and, per term, the place it states.
type fwWanted struct {
	m    *fwModel
	pos  map[string]devices.Insert
	view []devices.Insert
}

func (p *planner) fwWanted(exp devices.Section) fwWanted {
	w := fwWanted{m: fwParse(exp.Lines), pos: map[string]devices.Insert{}, view: exp.Inserts}
	for _, in := range exp.Inserts {
		w.pos[in.Family+"\x00"+in.Filter+"\x00"+in.Term] = in
	}
	return w
}

func (w fwWanted) position(fam, filter, term string) (devices.Insert, bool) {
	in, ok := w.pos[fam+"\x00"+filter+"\x00"+term]
	return in, ok
}

// firewallSection plans the section. r is the comparison.
func (p *planner) firewallSection(r devconf.SectionResult) secOut {
	var o secOut
	name := devconf.SectionFirewall
	exp := p.expected(name)
	row := firewallRow()

	// the class: what it cannot see is left out whole, with the reason
	if ok, rule := p.opt.Class.canSee([]string{"firewall", "family", "inet", "filter", "x"}); !ok {
		o.refused = "not visible to class " + p.opt.Class.Name + ": '" + rule.Prefix + "' (" + strings.Join(rule.Bits, ", ") + ")"
		o.refusedKind = KindClassSkip
		return o
	}
	refs := p.cur.FWRefs
	if refs == nil {
		o.refused = "the pull of this device did not record where its filters are applied: run `tacctl device config pull " + p.deviceName() + "` again"
		o.refusedKind = KindNotPlannable
		return o
	}
	if refs.Truncated {
		o.refused = "the device has more places that apply or read a filter than a pull keeps, so what a change does cannot be checked: nothing of the firewall block is planned"
		return o
	}
	want := p.fwWanted(exp)
	dev := fwParse(p.cur.Sections[name].Lines)
	lists := p.fwLists(refs)
	_, fromGiven, badFrom := p.flows()
	if badFrom {
		o.warnings = appendNew(o.warnings, "--from "+p.opt.From+" is not an address: the firewall filters were not checked for it")
	}

	var all []Line
	var kept []Kept
	for _, wf := range want.m.filters {
		if !refs.Reads(wf.fam, wf.name) {
			// the block names the filter and the pull did not look at it: it is
			// not a filter the device lacks, and nothing of it is planned
			fwHold(&o, wf, "the firewall filter "+wf.name+" ("+wf.fam+") was added to the block after the pull of this device, so it was not read: run `tacctl device config pull "+
				p.deviceName()+"` to plan it", fwAllLines(wf)...)
			continue
		}
		df := dev.find(wf.fam, wf.name)
		lines := p.fwFilterPlan(&o, want, wf, df, lists)
		if len(lines) == 0 {
			continue
		}
		if df != nil {
			if why := p.firewallGuard(&o, fromGiven, lists, wf, df, lines, refs); why != "" {
				var texts []string
				for _, l := range lines {
					texts = append(texts, l.Text)
				}
				fwHoldAs(&o, wf, "the changes of the firewall filter "+wf.name+" ("+wf.fam+") are held back: "+why, why, texts...)
				continue
			}
		}
		all = append(all, lines...)
	}
	o.lines = all
	// what the device holds that the block does not state is its own: kept,
	// listed (a statement the plan deletes is not; a deactivated one is a
	// finding)
	deleted := fwGone(all)
	for _, l := range all {
		if old := fwReplaced(l); old != "" {
			p.fwOld = append(p.fwOld, old)
		}
	}
	stated := map[string]bool{}
	for _, wf := range want.m.filters {
		for _, wt := range wf.terms {
			for _, l := range wt.lines {
				stated[l] = true
			}
		}
	}
	for _, raw := range p.cur.Sections[name].Lines {
		text := joinTokens(splitTokens(strings.TrimSpace(raw)))
		switch {
		case strings.HasPrefix(text, "deactivate "):
			kept = append(kept, Kept{Section: name, Text: strings.TrimSpace(raw), Note: "deactivated: left as it is; the plan never activates a statement"})
		case stated[text] || deleted[text]:
		default:
			kept = append(kept, Kept{Section: name, Text: strings.TrimSpace(raw)})
		}
	}
	o.kept = kept
	if len(all) > 0 {
		if w := p.whyOf(row); w != "" {
			o.why = append(o.why, w)
		}
	}
	return o
}

// fwFilterPlan is what one wanted filter needs: the lines to type, in order
// (the new terms with their places, the statements an existing term lacks, the
// delete and set of a changed terminating action), and the findings that go
// to the warnings and the withheld list.
func (p *planner) fwFilterPlan(o *secOut, want fwWanted, wf, df *fwmFilter, lists fwListSet) []Line {
	var out []Line

	// a filter the device lacks is created whole from the block
	if df == nil {
		for _, wt := range wf.terms {
			for _, l := range wt.lines {
				out = append(out, Line{Op: OpSet, Text: l, For: []string{l}})
			}
			if !p.fwListsDefined(o, wf, wt, lists, wt.lines) {
				return nil
			}
		}
		// the places among the block's own terms (a reference the new filter
		// does not have is no place)
		for _, wt := range wf.terms {
			in, ok := want.position(wf.fam, wf.name, wt.name)
			if !ok {
				continue
			}
			if wf.term(in.Ref) == nil {
				o.warnings = appendNew(o.warnings, "the term "+wt.name+" of the firewall filter "+wf.name+" is to stand "+beforeAfter(in)+" "+in.Ref+
					", which the filter is not created with: the term goes where the statements put it")
				continue
			}
			out = append(out, Line{Op: OpInsert, Text: in.Text(), For: []string{in.Text()}})
		}
		o.warnings = appendNew(o.warnings, "the firewall filter "+wf.name+" ("+wf.fam+") is not on this device and is created whole from the block: "+
			"it filters nothing until it is attached, by hand (tacctl never attaches a filter)")
		return out
	}

	if df.deactWhole {
		fwHold(o, wf, strings.TrimSuffix(deactivatedWithheldPrefix, ": ")+" (the filter "+wf.name+")", fwAllLines(wf)...)
		return nil
	}
	if p.checked && p.fwInherited(df) {
		o.inherited = append(o.inherited, "firewall family "+wf.fam+" filter "+wf.name)
		fwHold(o, wf, "the firewall filter "+wf.name+" ("+wf.fam+") is supplied in part by a configuration group: change the group by hand", fwAllLines(wf)...)
		return nil
	}

	// the terms the plan places, in the order they can be: a new term needs a
	// place, and a place needs a term the filter has or is given first
	have := df.names()
	var adds []Line
	pending := []*fwTerm{}
	for _, wt := range wf.terms {
		if df.term(wt.name) == nil {
			pending = append(pending, wt)
		}
	}
	placed := map[string]bool{}
	for progress := true; progress && len(pending) > 0; {
		progress = false
		for i := 0; i < len(pending); i++ {
			wt := pending[i]
			in, ok := want.position(wf.fam, wf.name, wt.name)
			if !ok || !slices.Contains(have, in.Ref) {
				continue
			}
			if df.deactTerms[in.Ref] {
				continue
			}
			if !p.fwListsDefined(o, wf, wt, lists, wt.lines) {
				placed[wt.name] = true // reported
				pending = slices.Delete(pending, i, i+1)
				i--
				progress = true
				continue
			}
			for _, l := range wt.lines {
				adds = append(adds, Line{Op: OpSet, Text: l, For: []string{l}})
			}
			adds = append(adds, Line{Op: OpInsert, Text: in.Text(), For: []string{in.Text()}})
			have = append(have, wt.name)
			placed[wt.name] = true
			pending = slices.Delete(pending, i, i+1)
			i--
			progress = true
		}
	}
	for _, wt := range pending {
		in, ok := want.position(wf.fam, wf.name, wt.name)
		switch {
		case !ok:
			fwHold(o, wf, "the term "+wt.name+" of the firewall filter "+wf.name+" ("+wf.fam+") has no place: the block states none ('insert ... before|after term <name>'), "+
				"and a new term of a filter the device has would go last, after what may be a catch-all", wt.lines...)
		default:
			fwHold(o, wf, "the term "+wt.name+" of the firewall filter "+wf.name+" ("+wf.fam+") has no place: it is to stand "+beforeAfter(in)+" the term "+in.Ref+
				", which the device's filter lacks", wt.lines...)
		}
	}

	// the terms the device has: the statements it lacks, a changed action
	var changes []Line
	for _, wt := range wf.terms {
		dt := df.term(wt.name)
		if dt == nil {
			continue
		}
		if df.deactTerms[wt.name] {
			fwHold(o, wf, strings.TrimSuffix(deactivatedWithheldPrefix, ": ")+" (the term "+wt.name+" of the filter "+wf.name+")", wt.lines...)
			continue
		}
		var tl []Line
		wantTerminating := ""
		for _, l := range wt.lines {
			if fwTermining(l) {
				wantTerminating = l
			}
		}
		// a changed terminating action: the device's is deleted, the block's set
		if wantTerminating != "" {
			var old []string
			for _, dl := range dt.lines {
				if fwTermining(dl) && dl != wantTerminating {
					old = append(old, dl)
				}
			}
			for _, od := range old {
				tl = append(tl, Line{Op: OpDelete, Text: "delete " + strings.TrimPrefix(od, "set "), For: []string{wantTerminating}})
			}
		}
		for _, l := range wt.lines {
			if slices.Contains(dt.lines, l) {
				continue
			}
			sl := Line{Op: OpSet, Text: l, For: []string{l}}
			if old := fwReplacedBy(dt, l); old != "" {
				// one value in a term: the set takes the device's away
				sl.For = append(sl.For, old)
			}
			tl = append(tl, sl)
		}
		var texts []string
		for _, l := range tl {
			if l.Op == OpSet {
				texts = append(texts, l.Text)
			}
		}
		if !p.fwListsDefined(o, wf, wt, lists, texts) {
			continue
		}
		changes = append(changes, tl...)
		// what the device's term has that the block's does not state
		for _, dl := range dt.lines {
			k, w := fwKind(dl)
			if k == "from" && !slices.Contains(wt.lines, dl) {
				o.warnings = appendNew(o.warnings, "the term "+wt.name+" of the firewall filter "+wf.name+" ("+wf.fam+") keeps its match '"+w+
					"', which the block does not state: it is narrower than the block reads")
			}
		}
		// a place the block states for a term the device has: not moved
		if in, ok := want.position(wf.fam, wf.name, wt.name); ok {
			ti, ri := df.index(wt.name), df.index(in.Ref)
			good := ri >= 0 && (in.Before && ti < ri || !in.Before && ti > ri)
			if !good {
				o.warnings = appendNew(o.warnings, "the term "+wt.name+" of the firewall filter "+wf.name+" ("+wf.fam+") is already on the device, not "+
					beforeAfter(in)+" the term "+in.Ref+": it is not moved (moving a term is not built yet)")
			}
		}
	}
	// the new terms last (their sets, then their places): the changes of the
	// existing ones first
	out = append(out, changes...)
	out = append(out, adds...)
	return out
}

func beforeAfter(in devices.Insert) string {
	if in.Before {
		return "before"
	}
	return "after"
}

// fwInherited reports whether a statement of the filter on the device is not
// in the plain view (a group supplies it).
func (p *planner) fwInherited(df *fwmFilter) bool {
	for _, t := range df.terms {
		for _, raw := range t.raw {
			if !p.inPlain(devconf.SectionFirewall, raw) {
				return true
			}
		}
	}
	return false
}

// --- the lists --------------------------------------------------------------------------

// fwListSet are the prefix lists as the device has them and as they are after
// the plan, and the names of every list there is.
type fwListSet struct {
	before, after filtereval.Lists
	defined       map[string]bool
}

// fwLists reads the lists: the statements the pull recorded for the lists the
// filters read, and the lists of the policy-options section, with the entries
// the plan adds to them.
func (p *planner) fwLists(refs *devconf.FirewallRefs) fwListSet {
	var ls fwListSet
	stmts := slices.Concat(refs.Lists, p.cur.Sections[devconf.SectionPolicyOptions].Lines)
	ls.before, ls.defined = fwReadLists(stmts)
	ls.after = ls.before.Clone()
	for name, entries := range p.listAdds {
		l, ok := ls.after[name]
		if !ok {
			l = filtereval.List{Known: true}
		}
		ls.defined[name] = true
		for _, e := range entries {
			if pf, err := netip.ParsePrefix(e); err == nil {
				if !slices.Contains(l.Entries, pf) {
					l.Entries = append(l.Entries, pf)
				}
			} else {
				l.Known = false
			}
		}
		ls.after[name] = l
	}
	return ls
}

var fwListWords = []string{"source-prefix-list", "destination-prefix-list", "prefix-list"}

// fwListsDefined reports whether every prefix list a statement of the term
// reads is on the device or typed by the plan; when not, the term is held back
// (the commit would fail on the list's name).
func (p *planner) fwListsDefined(o *secOut, wf *fwmFilter, wt *fwTerm, lists fwListSet, texts []string) bool {
	ok := true
	for _, text := range texts {
		t := splitTokens(text)
		for i, w := range t {
			if slices.Contains(fwListWords, w) && i+1 < len(t) && !lists.defined[t[i+1]] {
				fwHold(o, wf, "the term "+wt.name+" of the firewall filter "+wf.name+" ("+wf.fam+") reads the prefix list "+t[i+1]+
					", which the device does not have and no entry of this plan creates (the commit would fail)", texts...)
				ok = false
			}
		}
	}
	return ok
}
