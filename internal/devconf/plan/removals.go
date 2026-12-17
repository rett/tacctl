package plan

// The entries a block requires to be absent (D337: 'absent policy-options
// prefix-list <name> <prefix>' and 'absent snmp community <string> clients
// <prefix>'): the one place a plan of these two sections deletes.
//
// The plan deletes exactly the named entry, on each device that has it, and
// only when nothing it can tell says the delete could lock anybody out or
// leave a statement of the device pointing at nothing. Where it cannot be
// sure it types nothing: the entry is named with the reason, and the reason is
// a warning too, so the review shows it. The rules, in the order they are
// held:
//
//   - the login's class must see the hierarchy, the read must not be in doubt,
//     and the record must have been made with the line in force (the lists it
//     looked for the uses of, the removals it labelled), else the plan says to
//     pull;
//   - an entry that is deactivated (or whose list or hierarchy is), that a
//     configuration group supplies, or that a masked login cannot see is
//     named and left alone;
//   - a prefix list that a statement of the configuration uses (or may: a
//     statement that has its name as a word) is never left without an entry,
//     and a removal that is not proved to leave the login and the answers of
//     the authentication servers alone is not typed. Both are the lock-out
//     guard's (joint.go), which judges the whole plan;
//   - a community is never left without a permit client when it had one (it
//     would answer every address), unless it names a client list that holds an
//     address in force once the plan is typed: that is judged last, over the
//     lines every guard left (settleLastClients).
//
// A device that does not have the entry has nothing to do. The deletes come
// after every set of the section, and each is marked (Line.Removal).

import (
	"net/netip"
	"slices"
	"strings"

	"github.com/rett/tacctl/internal/devconf"
	"github.com/rett/tacctl/internal/devices"
)

// remItem is one removal of a section's rendering and what the plan found of
// it on the device.
type remItem struct {
	rm devices.Removal
	// path is the statement as the comparison has it: a community's string
	// is its label.
	path []string
	// entry is the device's statement, when it has it (live, not deactivated).
	entry *jl
	// why is the reason it is not typed ("" when it is).
	why string
}

func (r *remItem) shown() string { return joinTokens(r.path) }

func (r *remItem) isPolicy() bool { return len(r.path) > 0 && r.path[0] == "policy-options" }

// list is the prefix list of a policy-options removal, label the community of
// an snmp one.
func (r *remItem) list() string { return r.path[2] }

func (r *remItem) prefix() string {
	if r.isPolicy() {
		return r.path[3]
	}
	return r.path[4]
}

// removalOut is what the removals of a section give the section's output.
type removalOut struct {
	lines    []Line
	warnings []string
	withheld []string
	held     []Held
}

// removalHeldPrefix starts the Delta.Withheld entry of a removal that is not
// typed: the reason and the statement (a community's string as its label)
// follow.
const removalHeldPrefix = "removal not typed ("

// HeldRemovals are the removals of the block the plan does not type on this
// device, each with its reason, for the lines of a plan or an apply that has
// nothing else to say.
func (d Delta) HeldRemovals() []string {
	var out []string
	for _, w := range d.Withheld {
		if strings.HasPrefix(w, removalHeldPrefix) {
			out = append(out, w)
		}
	}
	return out
}

// requiredKey is the key of the reason a required-absent statement is not
// typed.
func requiredKey(section, stem string) string { return section + "|" + stem }

// junosRemovals plans the removals of a section: policy-options or snmp.
// sets are the lines the section types before them.
func (p *planner) junosRemovals(name string, exp devices.Section, r devconf.SectionResult, live []jl, sets []Line) removalOut {
	var out removalOut
	if len(exp.Removals) == 0 || name != devconf.SectionPolicyOptions && name != devconf.SectionSNMP {
		return out
	}
	var items []*remItem
	for _, rm := range exp.Removals {
		it := &remItem{rm: rm}
		if rm.Secret {
			stem, ok := devconf.RemovalStem(exp, rm)
			if !ok {
				it.path = slices.Clone(rm.Words)
				if len(it.path) > 2 {
					it.path[2] = "<secret>"
				}
				it.why = "the community string cannot be labelled for the comparison: pull the device again"
			} else {
				it.path = splitTokens(stem)
			}
		} else {
			it.path = slices.Clone(rm.Words)
		}
		items = append(items, it)
	}
	held := p.recorded(name)
	for _, it := range items {
		it.entry = removalEntry(live, it)
		if it.why == "" {
			it.why = p.removalBlocked(name, it, r, held)
		}
	}
	if name == devconf.SectionSNMP {
		p.guardSNMP(items, live, held, sets)
	}
	for _, it := range items {
		switch {
		case it.why != "":
			out.withheld = append(out.withheld, removalHeldPrefix+it.why+"): "+it.shown())
			subject := snmpHeldSubject
			if it.isPolicy() {
				subject = listSubject(it.list())
			}
			out.held = addHeld(out.held, subject, it.why, "delete "+it.shown())
			out.warnings = append(out.warnings, "not removed: '"+it.shown()+"' is required absent by the block, and "+it.why)
			if p.removalWhy == nil {
				p.removalWhy = map[string]string{}
			}
			if it.entry != nil {
				p.removalWhy[requiredKey(name, it.entry.stem)] = it.why
			}
			for _, x := range live {
				if x.required && x.deact && slices.Equal(x.path, it.path) {
					p.removalWhy[requiredKey(name, x.stem)] = it.why
				}
			}
		case it.entry != nil:
			out.lines = append(out.lines, p.removalLine(name, it))
			if !it.isPolicy() && len(it.entry.path) == 6 {
				out.warnings = appendNew(out.warnings, "'"+it.shown()+"' is held with restrict (the address is denied today): removing it lets the address use the community")
			}
		}
	}
	return out
}

// recorded are the statements of the section as the pull recorded them, in the
// form the comparison's lines have: what the device holds, whatever the
// rendering names (a section of removals only compares nothing but them).
func (p *planner) recorded(name string) []jl {
	return statementsOf(p.cur.Sections[name].Lines)
}

// statementsOf are 'set' and 'deactivate' statements in the form the
// comparison's lines have.
func statementsOf(lines []string) []jl {
	var out []jl
	for _, s := range lines {
		x := jl{op: devconf.OpSame, stem: s}
		rest := s
		switch {
		case strings.HasPrefix(s, "set "):
			rest = strings.TrimPrefix(s, "set ")
		case strings.HasPrefix(s, "deactivate "):
			rest, x.deact, x.op = strings.TrimPrefix(s, "deactivate "), true, devconf.OpExtra
		}
		x.path = splitTokens(rest)
		out = append(out, x)
	}
	return out
}

// removalEntry is the device's live statement the removal names: the entry as
// it is, or for a community's client with the restrict flag.
func removalEntry(live []jl, it *remItem) *jl {
	for i := range live {
		x := &live[i]
		if !x.required || x.deact || x.op != devconf.OpExtra {
			continue
		}
		if slices.Equal(x.path, it.path) || !it.isPolicy() && len(x.path) == len(it.path)+1 && x.path[len(x.path)-1] == "restrict" && slices.Equal(x.path[:len(it.path)], it.path) {
			return x
		}
	}
	return nil
}

// removalBlocked is why the plan must not type the removal on this device
// whatever else holds ("" when nothing stands against it).
func (p *planner) removalBlocked(name string, it *remItem, r devconf.SectionResult, held []jl) string {
	cls := p.opt.Class
	if ok, rule := cls.canSee(it.path); !ok {
		return "class " + cls.Name + " cannot see '" + rule.Prefix + "'"
	}
	pull := " (run `tacctl device config pull " + p.deviceName() + "`)"
	if it.isPolicy() {
		switch {
		case r.Doubt:
			return "the section was read empty and the pull cannot say whether its login could see the lists, so the entry may be there" + pull
		case slices.Contains(r.UnreadLists, it.list()):
			return "the pull did not read the list " + it.list() + pull
		case !p.cur.Refs.Reads(it.list()):
			return "the pull of this device did not record what uses the list " + it.list() + pull
		}
		if why := p.usesUntold(it.list()); why != "" {
			return why
		}
	} else {
		stem := strings.Join(it.path, " ")
		switch {
		case !p.cur.SecretsVisible:
			return "this login is shown the device's communities masked, so whether the device has the client cannot be told" + pull
		case !slices.Contains(p.cur.Removals, stem):
			return "the pull of this device was made before this line was in the block, so its communities are not labelled for it" + pull
		case len(p.cur.Sections[devconf.SectionSNMP].Lines) == 0 && p.opt.Class == nil:
			return "the snmp section was read empty and the pull cannot say whether its login could see it" + pull
		}
	}
	if deactivatedOver(held, it.path) {
		return "it is deactivated on the device (the entry, its list or a hierarchy above it): a delete does not change that, activate or delete it by hand"
	}
	if !it.isPolicy() && restrictOff(held, it.path) {
		return "the restrict flag of the client is deactivated on the device, so the address is let in today, and the back-out could not put the flag back as it is: delete the client by hand"
	}
	if it.entry != nil {
		switch {
		case !p.checked:
			return "the pull holds no plain view of the configuration, so whether a configuration group supplies the entry cannot be told" + pull
		case !p.inPlain(name, it.entry.stem):
			return "a configuration group supplies it: change the group by hand"
		}
	}
	return ""
}

func (p *planner) deviceName() string {
	if p.opt.Device == "" {
		return "<name>"
	}
	return p.opt.Device
}

// removalLine is the delete of an entry, marked.
func (p *planner) removalLine(name string, it *remItem) Line {
	var l Line
	if it.isPolicy() {
		l = Line{Op: OpDelete, Text: "delete " + joinTokens(it.path)}
	} else {
		l = p.objectDelete("community", it.rm.Words[2], it.list(), []string{"clients", it.prefix()}, false)
	}
	l.Removal = true
	l.For = []string{it.entry.stem}
	return l
}

// --- the guards: prefix lists -------------------------------------------------------------

// usesOf are the recorded statements that use the list.
func usesOf(refs *devconf.PolicyRefs, list string) []string {
	var out []string
	for _, u := range refs.Uses {
		if slices.Contains(splitTokens(u), list) {
			out = append(out, u)
		}
	}
	return out
}

// mayUsesOf are the recorded statements that have the list's name as a word
// and may use it.
func mayUsesOf(refs *devconf.PolicyRefs, list string) []string {
	var out []string
	for _, l := range refs.MayUse {
		if l.Name == list {
			out = append(out, l.Where)
		}
	}
	return out
}

// --- the guards: communities ---------------------------------------------------------------

func (p *planner) guardSNMP(items []*remItem, live, held []jl, sets []Line) {
	type state struct {
		permit int
		list   string
	}
	byLabel := map[string]*state{}
	get := func(label string) *state {
		s := byLabel[label]
		if s == nil {
			s = &state{}
			byLabel[label] = s
			for _, x := range held {
				if len(x.path) < 5 || x.path[0] != "snmp" || x.path[1] != "community" || x.path[2] != label || x.deact {
					continue
				}
				switch {
				case permitClient(held, x.path):
					s.permit++
				case x.path[3] == "client-list-name" && len(x.path) == 5 && !deactivatedOver(held, x.path):
					s.list = x.path[4]
				}
			}
			// a client the plan types (a missing statement some set answers)
			for _, x := range live {
				if x.op != devconf.OpMissing || len(x.path) != 5 || x.path[0] != "snmp" || x.path[1] != "community" || x.path[2] != label || x.path[3] != "clients" {
					continue
				}
				if slices.ContainsFunc(sets, func(l Line) bool { return slices.Contains(l.For, x.stem) }) {
					s.permit++
				}
			}
		}
		return s
	}
	for _, it := range items {
		if it.why == "" && it.entry != nil {
			get(it.list())
		}
	}
	for label, s := range byLabel {
		var its []*remItem
		for _, it := range items {
			if it.list() == label && it.why == "" && it.entry != nil && len(it.entry.path) == 5 {
				its = append(its, it)
			}
		}
		if len(its) == 0 {
			continue
		}
		// with a client list the answer needs the lines of the whole plan:
		// settleLastClients gives it
		if s.permit-len(its) <= 0 && s.list == "" {
			for _, it := range its {
				it.why = "it would leave community " + label + " with no client, and a community with none answers every address: keep one, or state the community with set in the block"
			}
		}
	}
}

// permitClient reports whether a statement of the list is a client of a
// community that is let in: it is live, and it has no restrict flag or one that
// is deactivated.
func permitClient(ls []jl, path []string) bool {
	if len(path) < 5 || path[0] != "snmp" || path[1] != "community" || path[3] != "clients" || deactivatedOver(ls, path[:5]) {
		return false
	}
	return len(path) == 5 || len(path) == 6 && path[5] == "restrict" && deactivatedOver(ls, path)
}

// restrictOff reports whether the device holds the client with a restrict flag
// that is deactivated while the client itself is live: the address is let in.
func restrictOff(ls []jl, client []string) bool {
	flag := append(slices.Clone(client), "restrict")
	return !deactivatedOver(ls, client) && deactivatedOver(ls, flag)
}

// settleLastClients judges, once every other guard is done, the removals that
// take the last permit client of a community that names a client list: they are
// typed only when that list holds an address in force on the device as the plan
// leaves it. The device is the pull's snmp and policy-options statements with
// the lines of this plan typed, so an entry a guard held back, one of a section
// the plan leaves out, a deactivated one and a list with nothing in it do not
// count, and one this very plan types does. A list the pull did not read is not
// known to hold anything.
func (p *planner) settleLastClients(d *Delta) {
	labelled := func(l Line) Line {
		if l.Elided != "" { // the pull's statements have the community's label
			l.Text = l.Elided
		}
		return l
	}
	community := func(l Line) string {
		t := splitTokens(labelled(l).Text)
		if l.Section != devconf.SectionSNMP || !l.Removal || len(t) < 4 {
			return ""
		}
		return t[3]
	}
	var lines []Line
	any := false
	for _, l := range d.Lines {
		if (l.Section == devconf.SectionSNMP || l.Section == devconf.SectionPolicyOptions) && (l.Op == OpSet || l.Op == OpDelete) {
			lines = append(lines, labelled(l))
		}
		any = any || community(l) != ""
	}
	if !any {
		return
	}
	after := ParseJunos(strings.Join(slices.Concat(p.cur.Sections[devconf.SectionSNMP].Lines, p.cur.Sections[devconf.SectionPolicyOptions].Lines), "\n"))
	err := after.Apply(lines)
	stmts := statementsOf(after.Statements())
	why := func(label string) string {
		if err != nil {
			return "tacctl cannot work out the device after the plan (" + err.Error() + "), so whether community " + label + " keeps a client cannot be told"
		}
		list := ""
		for _, x := range stmts {
			if x.deact || len(x.path) < 5 || x.path[0] != "snmp" || x.path[1] != "community" || x.path[2] != label {
				continue
			}
			if permitClient(stmts, x.path) {
				return ""
			}
			if x.path[3] == "client-list-name" && len(x.path) == 5 && !deactivatedOver(stmts, x.path) {
				list = x.path[4]
			}
		}
		if list == "" || listInForce(stmts, list) {
			return "" // with no list at all the section's own guard has judged it
		}
		return "it would leave community " + label + " with no client, and its client list " + list + " is not known to hold an address in force on the device once this plan is typed, " +
			"so the community may answer every address: add an address to the list first (the removal is typed by a plan made once the device has it), keep a client, or state the community with set in the block"
	}
	var keep []Line
	for _, l := range d.Lines {
		label := community(l)
		reason := ""
		if label != "" {
			reason = why(label)
		}
		if reason == "" {
			keep = append(keep, l)
			continue
		}
		shown := strings.TrimPrefix(l.Shown(), "delete ")
		d.Withheld = appendNew(d.Withheld, removalHeldPrefix+reason+"): "+shown)
		d.Held = addHeld(d.Held, snmpHeldSubject, reason, "delete "+shown)
		d.Warnings = appendNew(d.Warnings, "not removed: '"+shown+"' is required absent by the block, and "+reason)
		if p.removalWhy == nil {
			p.removalWhy = map[string]string{}
		}
		for _, f := range l.For {
			p.removalWhy[requiredKey(devconf.SectionSNMP, f)] = reason
		}
	}
	gone := len(d.Lines) - len(keep)
	d.Lines = keep
	for i := range d.Sections {
		if sp := &d.Sections[i]; gone > 0 && sp.Name == devconf.SectionSNMP && sp.State == StatePlanned {
			if sp.Statements -= gone; sp.Statements <= 0 {
				sp.Statements, sp.State, sp.Why = 0, StateNoChange, ""
			}
		}
	}
}

// listInForce reports whether a client list (a prefix list of policy-options or
// an snmp client-list of that name) holds an address that is let in: a live
// entry with nothing after it.
func listInForce(stmts []jl, list string) bool {
	return slices.ContainsFunc(stmts, func(x jl) bool {
		if x.deact || len(x.path) != 4 || x.path[2] != list || deactivatedOver(stmts, x.path) {
			return false
		}
		if kind := x.path[0] + " " + x.path[1]; kind != "policy-options prefix-list" && kind != "snmp client-list" {
			return false
		}
		_, err := netip.ParsePrefix(x.path[3])
		return err == nil
	})
}

// removalBackout is the back-out of a removal: the entry typed again with the
// flag the pull showed it with, and nothing when the pull did not show it.
func (p *planner) removalBackout(l Line, lab []string, before *JunosConfig, push func(Line)) {
	for _, st := range before.stmts {
		if st.head != "set" {
			continue
		}
		flagged := len(st.path) == len(lab)+1 && st.path[len(st.path)-1] == "restrict"
		if len(st.path) != len(lab) && !flagged || !pathHasPrefix(st.path, lab) {
			continue
		}
		if lab[0] == "policy-options" {
			push(Line{Op: OpSet, Text: "set " + joinTokens(st.path)})
			return
		}
		// a community's client: its string is the secret, so the line holds it
		// as the delete did and shows its label
		real := splitTokens(l.Text)
		if len(real) < 3 || len(real) != len(lab)+1 {
			return
		}
		path := slices.Clone(st.path)
		path[2] = real[3]
		u := Line{Op: OpSet, Text: "set " + joinTokens(path), Secret: true, HasValue: l.HasValue, Elided: "set " + joinTokens(st.path)}
		if !l.HasValue {
			u.Text = placeholderOf(u.Elided)
		}
		push(u)
		return
	}
}
