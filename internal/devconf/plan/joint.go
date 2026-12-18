package plan

// The lock-out guard (D343, 0.2.31): a change of a firewall filter, or of a
// prefix list a filter reads, is typed only when it is proved not to stop the
// traffic that must keep passing. Two sections can change what a filter does,
// the policy-options section (an entry of a list) and the firewall section (a
// term, an action), and two changes that are harmless alone can cut a login off
// together, so the judgement is one, over the whole plan: the filters and lists
// as the pull recorded them against the same with every typed line of the two
// sections. The rule itself is filtereval.Change.
//
// It is asked for every filter that a typed line touches, directly or through a
// list, in every place the filter is applied or may be, and for every packet
// of the flows that must keep passing (flows.go). Where it is not proved the
// lines that touch the filter are held back with the reason: the one change
// without which the rest is proved, or the ones that are not proved alone, or
// all of them. The judgement is made again over the lines left, until every
// filter is proved. Two more things go with what is held: an entry whose
// removal would leave a list in use empty, and a term that reads a list
// nothing creates any longer.
//
// The mgmt-acl section is tacctl's own filter, which reads no prefix list: it
// keeps its own guards, and its lines are not part of this judgement.

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/rett/tacctl/internal/devconf"
	"github.com/rett/tacctl/internal/devconf/filtereval"
)

// jointSection says whether the lines of a section are judged and may be held
// back by the guard.
func jointSection(name string) bool {
	return name == devconf.SectionPolicyOptions || name == devconf.SectionFirewall
}

// fwLinePath is the filter a typed line of the firewall hierarchy belongs to.
func fwLinePath(l Line) (fam, name string, ok bool) {
	t := splitTokens(l.Text)
	if len(t) < 2 {
		return "", "", false
	}
	fam, name, _, ok = filtereval.FilterOf(t[1:])
	return fam, name, ok
}

// listLinePath is the prefix list a typed line of policy-options belongs to.
func listLinePath(l Line) (string, bool) {
	t := splitTokens(l.Text)
	if len(t) < 4 || t[1] != "policy-options" || t[2] != "prefix-list" {
		return "", false
	}
	return t[3], true
}

// fwReadLists reads the prefix lists of a set of statements: the entries of
// each list (a deactivated entry, list, or the deactivated hierarchy has none),
// whether the list is known whole (every statement of it is a plain entry) and
// the names of every list there is. It is the one reading of the lists that
// the firewall section and the guard make.
func fwReadLists(stmts []string) (filtereval.Lists, map[string]bool) {
	lists, defined := filtereval.Lists{}, map[string]bool{}
	var off [][]string
	for _, s := range stmts {
		t := splitTokens(s)
		if len(t) >= 2 && t[0] == "deactivate" && t[1] == "policy-options" {
			off = append(off, t[1:])
		}
	}
	for _, s := range stmts {
		t := splitTokens(s)
		if len(t) < 4 || t[0] != "set" || t[1] != "policy-options" || t[2] != "prefix-list" {
			continue
		}
		l, ok := lists[t[3]]
		if !ok {
			l = filtereval.List{Known: true}
		}
		defined[t[3]] = true
		switch {
		case len(t) == 4: // the list itself, with no entry
		case slices.ContainsFunc(off, func(o []string) bool { return pathHasPrefix(t[1:], o) }):
		default:
			pf, err := netip.ParsePrefix(t[4])
			if len(t) != 5 || err != nil {
				l.Known = false
			} else {
				l.Entries = append(l.Entries, pf)
			}
		}
		lists[t[3]] = l
	}
	return lists, defined
}

// usableRefs is the record of the uses of the lists, nil when there is none or
// when it holds fewer uses than the device has (it is cut off, and a part of
// what applies a filter is not a basis to judge from). A cut record of the
// lists is no reason to leave the firewall block unjudged, nor the other way
// round: each is used when it is whole, and what a cut one hides is refused by
// its own section (the additions and the removals are not typed; the firewall
// section is not planned).
func (p *planner) usableRefs() *devconf.PolicyRefs {
	if r := p.cur.Refs; r != nil && !r.Truncated {
		return r
	}
	return nil
}

// usableFWRefs is the same for the record of the filters of the firewall block.
func (p *planner) usableFWRefs() *devconf.FirewallRefs {
	if r := p.cur.FWRefs; r != nil && !r.Truncated {
		return r
	}
	return nil
}

// reading is what the pull recorded of its login and of the device's ports.
func (p *planner) reading() devconf.Reading {
	switch {
	case p.cur.Refs != nil:
		return p.cur.Refs.Reading
	case p.cur.FWRefs != nil:
		return p.cur.FWRefs.Reading
	}
	return devconf.Reading{}
}

// unseen says why what the read lacks of a hierarchy may be on the device all
// the same ("" when nothing says so): the class the plan is for, or the login
// the pull was made with, is not shown it.
func (p *planner) unseen(hierarchy string) string {
	if c := p.opt.Class; !c.shows(hierarchy) {
		return "class " + c.Name + " is not shown the " + hierarchy + " hierarchy"
	}
	if slices.Contains(p.reading().Unseen, hierarchy) {
		return "the login this device was read with is not shown its " + hierarchy + " hierarchy"
	}
	return ""
}

// guard is the judgement of one plan.
type guard struct {
	p     *planner
	lines []Line
	// base is the device as the pull recorded it, filters and lists.
	base    *JunosConfig
	attach  []string
	may     []devconf.Loose
	filters map[filtereval.Key]*filtereval.Filter
	lists   filtereval.Lists
	// blind is set when the lists were read empty and the login may not have
	// been shown them: what a list the read lacks holds is not known.
	blind     bool
	flows     []flow
	fromGiven bool
	// elsewhere says that the device sees the login from another address
	// than --from ("" when nothing says so): see loginElsewhere.
	elsewhere string
}

// jointGuard judges the whole plan (see the top of the file), takes the lines
// it holds back out of the delta, with their reasons, and says what there is
// to say of the filters the others touch.
func (p *planner) jointGuard(d *Delta) {
	if p.fam != devconf.FamilyJunos || p.usableRefs() == nil && p.usableFWRefs() == nil {
		return // nothing recorded that can be judged: the sections say what they could not check
	}
	var live []int
	for i, l := range d.Lines {
		if jointSection(l.Section) && (l.Op == OpSet || l.Op == OpDelete || l.Op == OpInsert) {
			live = append(live, i)
		}
	}
	if len(live) == 0 {
		return
	}
	g := p.newGuard(d.Lines)
	held := map[int]string{}
	for {
		now := g.round(live)
		if len(now) == 0 {
			break
		}
		for i, why := range now {
			held[i] = why
		}
		live = slices.DeleteFunc(live, func(i int) bool { return held[i] != "" })
	}
	if g.elsewhere != "" {
		d.Warnings = appendNew(d.Warnings, g.elsewhereWarning())
	}
	d.Warnings = appendNew(d.Warnings, g.notes(live)...)
	if len(held) > 0 {
		p.dropHeld(d, held)
	}
}

func (p *planner) newGuard(lines []Line) *guard {
	g := &guard{p: p, lines: lines, base: &JunosConfig{}}
	add := func(ss []string) {
		for _, s := range ss {
			if t := splitTokens(s); len(t) > 1 {
				g.base.add(jstmt{head: t[0], path: t[1:]})
			}
		}
	}
	add(p.cur.Sections[devconf.SectionFirewall].Lines)
	add(p.cur.Sections[devconf.SectionPolicyOptions].Lines)
	if r := p.usableRefs(); r != nil {
		add(r.Filters)
		add(r.Other)
		g.attach, g.may = slices.Clone(r.Attach), slices.Clone(r.MayAttach)
	}
	if r := p.usableFWRefs(); r != nil {
		add(r.Lists)
		g.attach = appendNew(g.attach, r.Attach...)
		for _, l := range r.MayAttach {
			if !slices.Contains(g.may, l) {
				g.may = append(g.may, l)
			}
		}
	}
	g.filters, g.lists, _ = g.with(nil)
	v := p.cur.PolicyVisible
	g.blind = len(g.lists) == 0 && (v == nil || !*v) || p.unseen(devconf.HierarchyPolicy) != ""
	g.flows, g.fromGiven, _ = p.flows()
	if g.elsewhere = g.loginElsewhere(); g.elsewhere != "" {
		for i := range g.flows {
			if fl := &g.flows[i]; fl.login {
				fl.unknown = true
				fl.what = fmt.Sprintf("your login to tcp port %d, from the address the device sees", fl.port)
			}
		}
	}
	return g
}

// loginElsewhere says why the device does not see the login from --from (""
// when nothing says so): an input filter that alone decides on lo0 or a
// management port, as the pull recorded it, certainly does not accept the
// login from that address on any of its ports. A login that works was
// accepted there, so the device sees it from another address (a NAT, a VPN, a
// container between tacctl and the device). The login is then judged for an
// address that is not known: what holds for every address, never what holds
// for --from alone.
func (g *guard) loginElsewhere() string {
	var login []flow
	for _, fl := range g.flows {
		if fl.login {
			login = append(login, fl)
		}
	}
	if len(login) == 0 {
		return ""
	}
	from := login[0].peer
	for _, k := range g.keys() {
		f := g.filters[k]
		if !filtereval.Modelled(k.Family) || !filtereval.Sees(k.Family, from) {
			continue
		}
		for _, at := range g.p.places(g.attach, g.may, k) {
			if !at.Alone() || at.Output || at.Kind != filtereval.Loopback && at.Kind != filtereval.Management {
				continue
			}
			// refused: on every port some packet of the login is not accepted
			refused := true
			var ports []string
			for _, fl := range login {
				ports = append(ports, strconv.Itoa(fl.port))
				refused = refused && slices.ContainsFunc(fl.packets(false), func(pk filtereval.Packet) bool {
					return f.Judge(pk, g.lists).Answer == filtereval.NotAccepted
				})
			}
			if refused {
				whose := "the address given with --from"
				if g.p.opt.Apply {
					whose = "the address this apply connects from"
				}
				return fmt.Sprintf("the device seems to see your login from another address than %s, %s (a NAT, a VPN, a container): "+
					"the firewall filter %s (applied on %s) does not accept a login from it (tcp to port %s) as the device has it now",
					from, whose, k.Name, at.Where(), strings.Join(ports, ", "))
			}
		}
	}
	return ""
}

// elsewhereWarning is the warning of a plan whose login the device sees from
// another address than the one it was judged for.
func (g *guard) elsewhereWarning() string {
	return g.elsewhere + "; the changes of the firewall filters were judged for a login from any address, and what is not proved for every address is " +
		"held back: " + elsewhereWayOut
}

// elsewhereWayOut is what to do when the device sees the login from another
// address.
const elsewhereWayOut = "plan with --from <the address the device sees>"

// with are the filters and the lists of the device with the lines typed.
func (g *guard) with(ids []int) (map[filtereval.Key]*filtereval.Filter, filtereval.Lists, error) {
	c := &JunosConfig{stmts: slices.Clone(g.base.stmts)}
	var ls []Line
	for _, i := range ids {
		ls = append(ls, g.lines[i])
	}
	if err := c.Apply(ls); err != nil {
		return nil, nil, err
	}
	stmts := c.Statements()
	lists, _ := fwReadLists(stmts)
	for name, l := range lists {
		if g.blind && !g.lists[name].Known {
			l.Known = false
			lists[name] = l
		}
	}
	return filtereval.Parse(stmts), lists, nil
}

// places are where the filter is applied, or may be.
func (p *planner) places(attach []string, may []devconf.Loose, k filtereval.Key) []filtereval.Attachment {
	out := devconf.AppliedAt(attach, may, k.Family, k.Name)
	if why := p.unseen(devconf.HierarchyInterfaces); why != "" {
		out = append(out, filtereval.Attachment{Kind: filtereval.Hidden, Both: true, Stmt: "a place that was not read: " + why})
	}
	return out
}

// wheres are the places in words.
func wheres(ats []filtereval.Attachment) string {
	var out []string
	for _, at := range ats {
		out = appendNew(out, at.Where())
	}
	return strings.Join(out, "; ")
}

// round judges every filter the lines touch, and returns the lines to hold back
// with their reason.
func (g *guard) round(live []int) map[int]string {
	held := map[int]string{}
	hold := func(ids []int, why string) {
		for _, i := range ids {
			if held[i] == "" {
				held[i] = why
			}
		}
	}
	filters, lists, err := g.with(live)
	if err != nil {
		hold(live, "tacctl cannot work out the device after the plan ("+err.Error()+"), so what it does with your login cannot be checked")
		return held
	}
	for _, k := range g.keys() {
		if why := g.judge(k, g.change(k, filters, lists)); why != "" {
			hold(g.blame(k, g.touching(k, live)), why)
		}
	}
	for _, i := range live {
		l := g.lines[i]
		// an entry is never taken from a list in use when none would be left
		if list, ok := listLinePath(l); ok && l.Removal && len(lists[list].Entries) == 0 {
			if why := g.inUse(list); why != "" {
				hold([]int{i}, why)
			}
		}
		// a term that stays reads a list nothing creates any longer
		fam, name, ok := fwLinePath(l)
		if !ok || l.Op != OpSet {
			continue
		}
		for _, list := range filtereval.ListsOf(splitTokens(l.Text)) {
			if _, ok := lists[list]; !ok {
				hold(g.linesOf(filtereval.Key{Family: fam, Name: name}, live), "the filter "+name+" ("+fam+") reads the prefix list "+list+
					", which the device does not have and no entry of this plan creates once the entries held back are left out (the commit would fail)")
			}
		}
	}
	return held
}

// keys are the filters of the device, in a stable order.
func (g *guard) keys() []filtereval.Key {
	var out []filtereval.Key
	for k := range g.filters {
		out = append(out, k)
	}
	slices.SortFunc(out, func(a, b filtereval.Key) int { return strings.Compare(a.Family+" "+a.Name, b.Family+" "+b.Name) })
	return out
}

func (g *guard) change(k filtereval.Key, filters map[filtereval.Key]*filtereval.Filter, lists filtereval.Lists) *filtereval.Change {
	return filtereval.NewChange(g.filters[k], filters[k], g.lists, lists)
}

// linesOf are the lines of the filter itself.
func (g *guard) linesOf(k filtereval.Key, ids []int) []int {
	return slices.DeleteFunc(slices.Clone(ids), func(i int) bool {
		fam, name, ok := fwLinePath(g.lines[i])
		return !ok || fam != k.Family || name != k.Name
	})
}

// touching are the lines of the filter and of the lists it reads.
func (g *guard) touching(k filtereval.Key, ids []int) []int {
	reads, own := g.filters[k].Lists(), g.linesOf(k, ids)
	for _, i := range own {
		reads = append(reads, filtereval.ListsOf(splitTokens(g.lines[i].Text))...)
	}
	return slices.DeleteFunc(slices.Clone(ids), func(i int) bool {
		if list, ok := listLinePath(g.lines[i]); ok {
			return !slices.Contains(reads, list)
		}
		return !slices.Contains(own, i)
	})
}

// blame chooses, of the lines that touch a filter whose change is not proved,
// the ones to hold back. The lines of the filter are one change, and so are
// the entries added to one list; each removal is one.
func (g *guard) blame(k filtereval.Key, ids []int) []int {
	var units [][]int
	unit := map[string]int{}
	for _, i := range ids {
		key := "filter"
		if list, ok := listLinePath(g.lines[i]); ok {
			key = "list " + list
			if g.lines[i].Removal {
				key = g.lines[i].Text
			}
		}
		if _, ok := unit[key]; !ok {
			unit[key] = len(units)
			units = append(units, nil)
		}
		units[unit[key]] = append(units[unit[key]], i)
	}
	// bounded: a plan of very many removals from one filter's lists is held whole
	if len(units) < 2 || len(units) > 64 {
		return ids
	}
	proved := func(ids []int) bool {
		filters, lists, err := g.with(ids)
		return err == nil && g.judge(k, g.change(k, filters, lists)) == ""
	}
	var one, alone []int
	n := 0
	for _, u := range units {
		if proved(slices.DeleteFunc(slices.Clone(ids), func(i int) bool { return slices.Contains(u, i) })) {
			one, n = u, n+1
		}
		if !proved(u) {
			alone = append(alone, u...)
		}
	}
	switch {
	case n == 1:
		return one
	case len(alone) > 0:
		return alone
	}
	return ids
}

// judge is why the change of the filter is not proved ("" when it is).
func (g *guard) judge(k filtereval.Key, c *filtereval.Change) string {
	if !c.Touched() {
		return ""
	}
	ats := g.p.places(g.attach, g.may, k)
	if len(ats) == 0 || c.Widens() {
		return ""
	}
	if !filtereval.Modelled(k.Family) {
		return fmt.Sprintf("the firewall filter %s (applied on %s) is of family %s, which tacctl does not evaluate, and the change is not one that can only widen "+
			"what it accepts: a lock-out cannot be ruled out", k.Name, wheres(ats), k.Family)
	}
	for _, at := range ats {
		for _, fl := range g.flows {
			if !filtereval.Sees(k.Family, fl.peer) {
				continue
			}
			for _, output := range at.Outputs() {
				for _, pk := range fl.packets(output) {
					// 4 of the rule holds for the servers, never for the
					// login (flow.login)
					if f := c.Judge(pk, at.Alone() && !fl.login); !f.Safe {
						why := unproved(k, at, pk, f) + ": " + fl.what + " could be cut off" + fwKindWords(at) +
							" (judged with every change of this plan to the filter and the prefix lists it reads)"
						if fl.unknown {
							why += "; " + g.elsewhere + ", so it was judged for any address: " + elsewhereWayOut
						}
						return why
					}
				}
			}
		}
	}
	if !g.fromGiven && g.p.opt.Apply {
		return "the address tacctl reaches the device from is not known, so " + notAsked(k, ats)
	}
	return ""
}

// notAsked is what is not checked of a filter without the address of the login.
func notAsked(k filtereval.Key, ats []filtereval.Attachment) string {
	return "whether the firewall filter " + k.Name + " (applied on " + wheres(ats) + ") still accepts the address you are logged in from was not checked"
}

// unproved says what stands against the change for one packet.
func unproved(k filtereval.Key, at filtereval.Attachment, pk filtereval.Packet, f filtereval.Finding) string {
	filter := "the firewall filter " + k.Name + " (applied on " + at.Where() + ")"
	meets := ""
	if f.Meets != "" && f.Meets != f.Before.Term {
		meets = ", and its term " + f.Meets + ", which this plan types or whose list it changes, may meet it"
	}
	// what else has a say there, for a filter that is not alone
	others := ""
	switch {
	case at.Nested != "":
		others = "the filter it is nested in goes on with the packet, and may accept it"
	case at.Shared:
		others = "the unit applies other filters in the same direction, which may accept it, and tacctl does not combine them"
	case !at.Alone():
		others = "what else is applied there cannot be told"
	}
	switch {
	case f.Before.Term == "" && f.Before.Answer == filtereval.CannotTell:
		return "tacctl cannot tell what " + filter + " does with " + describe(pk) + " (" + f.Before.Why + ")"
	case f.Before.Answer == filtereval.NotAccepted:
		if others == "" {
			// only a login gets here: 4 of the rule holds for the servers
			return filter + " does not accept " + describe(pk) + ", and the login, which works, may reach the device another way or from another address" + meets
		}
		return filter + " does not accept " + describe(pk) + " itself (" + others + ")" + meets
	}
	verb := "accepts"
	if f.Before.Answer != filtereval.Accepted {
		verb = "may accept"
	}
	after := "would not after this plan"
	if f.After.Answer == filtereval.CannotTell {
		after = "would not be certain to after this plan (" + f.After.Why + ")"
	}
	s := filter + " " + verb + " " + describe(pk) + " by its term " + f.Before.Term + " and " + after + meets
	if others != "" {
		s += " (" + others + ")"
	}
	return s
}

// inUse is why a list in use is not left empty ("" when nothing uses it).
func (g *guard) inUse(list string) string {
	refs := g.p.usableRefs()
	if refs == nil {
		return ""
	}
	uses, may := usesOf(refs, list), mayUsesOf(refs, list)
	switch {
	case len(uses) > 0:
		return fmt.Sprintf("it would leave the prefix list %s with no entry while %s of the configuration use it (%s): "+
			"keep an entry, or take the use away first", list, plural(len(uses), "statement", "statements"), strings.TrimPrefix(uses[0], "set "))
	case len(may) > 0:
		return fmt.Sprintf("it would leave the prefix list %s with no entry while %s of the configuration may use it (%s has the name, and tacctl cannot tell "+
			"whether it is a use): keep an entry, or check it by hand", list, plural(len(may), "statement", "statements"), strings.TrimPrefix(may[0], "set "))
	}
	return ""
}

// notes is what there is to say of the lines that are typed: what was not
// asked, and what a removal leaves.
func (g *guard) notes(live []int) []string {
	var out []string
	filters, lists, err := g.with(live)
	if err != nil {
		return nil
	}
	asked := false
	for _, k := range g.keys() {
		c := g.change(k, filters, lists)
		ids := g.touching(k, live)
		if !c.Touched() || len(ids) == 0 {
			continue
		}
		ats := g.p.places(g.attach, g.may, k)
		switch {
		case len(ats) == 0:
			for _, i := range ids {
				if list, ok := listLinePath(g.lines[i]); ok {
					out = appendNew(out, "the firewall filter "+k.Name+" uses the prefix list "+list+" and is applied nowhere on this device: it was not considered")
				}
			}
		case c.Widens():
		default:
			asked = true
			if !g.fromGiven {
				out = appendNew(out, "no usable --from address was given: "+notAsked(k, ats)+" (--from <address>); apply checks it with the address it connects from")
			}
		}
	}
	if _, _, bad := g.p.flows(); bad && asked {
		out = appendNew(out, "--from "+g.p.opt.From+" is not an address: the firewall filters were not checked for it")
	}
	if asked && g.p.serversUntold() {
		out = appendNew(out, "the pull does not show which authentication servers the device itself uses: the firewall filters were checked for the servers of "+
			"tacctl's configuration only")
	}
	for _, i := range live {
		list, ok := listLinePath(g.lines[i])
		if !ok || !g.lines[i].Removal {
			continue
		}
		t := splitTokens(g.lines[i].Text)
		if pf, err := netip.ParsePrefix(t[len(t)-1]); err == nil {
			if w, ok := lists[list].Wider(pf); ok {
				out = appendNew(out, fmt.Sprintf("after '%s' the list %s still holds %s, which covers it: the address stays permitted", joinTokens(t[1:]), list, w))
			}
		}
		if refs := g.p.usableRefs(); refs != nil {
			for _, u := range usesOf(refs, list) {
				if f := splitTokens(u); len(f) > 1 && f[1] != "firewall" {
					out = appendNew(out, "the prefix list "+list+" is also used by '"+strings.TrimPrefix(u, "set ")+"': what the removal changes there is not judged")
				}
			}
		}
	}
	return out
}

// dropHeld takes the held lines out of the delta and says why, in the words
// each kind of line has: a removal, an entry added to a list, a statement of
// a filter.
func (p *planner) dropHeld(d *Delta, held map[int]string) {
	var keep []Line
	for i, l := range d.Lines {
		why, ok := held[i]
		if !ok {
			keep = append(keep, l)
			continue
		}
		switch {
		case l.Section == devconf.SectionPolicyOptions && l.Removal:
			shown := strings.TrimPrefix(l.Text, "delete ")
			d.Withheld = appendNew(d.Withheld, removalHeldPrefix+why+"): "+shown)
			d.Held = addHeld(d.Held, listSubjectOf(l.Text), why, "delete "+shown)
			d.Warnings = appendNew(d.Warnings, "not removed: '"+shown+"' is required absent by the block, and "+why)
			if p.removalWhy == nil {
				p.removalWhy = map[string]string{}
			}
			for _, f := range l.For {
				p.removalWhy[requiredKey(devconf.SectionPolicyOptions, f)] = why
			}
		case l.Section == devconf.SectionPolicyOptions:
			d.Withheld = appendNew(d.Withheld, additionHeldPrefix+why+"): "+l.Text)
			d.Held = addHeld(d.Held, listSubjectOf(l.Text), why, l.Shown())
			d.Warnings = appendNew(d.Warnings, "not added: '"+strings.TrimPrefix(l.Text, "set ")+"' would change what a firewall filter does, and "+why)
		default:
			fam, name, _ := fwLinePath(l)
			d.Withheld = appendNew(d.Withheld, "the changes of the firewall filter "+name+" ("+fam+") are held back: "+why+": "+l.Text)
			d.Warnings = appendNew(d.Warnings, "not typed: the changes of the firewall filter "+name+" ("+fam+") are held back, and "+why)
			d.Held = addHeld(d.Held, fwSubject(fam, name), why, l.Shown())
			if l.Op != OpDelete {
				continue
			}
			// the device's statement stays: it is its own, and listed
			for _, s := range p.cur.Sections[devconf.SectionFirewall].Lines {
				if t := splitTokens(s); len(t) > 1 && t[0] == "set" && pathHasPrefix(t[1:], splitTokens(l.Text)[1:]) {
					d.Kept = append(d.Kept, Kept{Section: devconf.SectionFirewall, Text: joinTokens(t)})
				}
			}
		}
	}
	d.Lines = keep
	counts := map[string]int{}
	for _, l := range d.Lines {
		counts[l.Section]++
	}
	for i := range d.Sections {
		sp := &d.Sections[i]
		if !jointSection(sp.Name) || sp.State != StatePlanned {
			continue
		}
		sp.Statements = counts[sp.Name]
		if sp.Statements == 0 {
			sp.State, sp.Why = StateNoChange, ""
		}
	}
}
