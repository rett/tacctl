package plan

// The joint lock-out judgement (D339, 0.2.31). Three sections can change what
// a firewall filter does with the traffic that must keep passing: the
// policy-options section (an entry added to or removed from a list a term
// reads), the firewall section (a term, an action, an order) and, through the
// list, both at once. Each section's own guard judges its part with the rest of
// the device as it is, so two changes that are harmless alone and cut the login
// off together (an entry removed from the list one accepting term reads and the
// action of another accepting term changed; two lists, each read by a discard
// term, that both take the address) pass every guard.
//
// This judgement runs once, after every section is planned and before the
// back-out is made: the filters and lists the pull recorded against the same
// device with every typed policy-options and firewall line applied. For every
// filter that is applied somewhere and that a typed line touches, directly or
// through a list it reads, each flow that must keep passing (the person's
// login, the authentication servers' answers) is asked of the filter before and
// after. When a flow is lost, every typed line that touches that filter is held
// back with the reason, and the judgement is made again over the lines left
// until nothing is lost: each round holds at least one line, so it ends. A term
// that stays and reads a list nothing creates any longer is held back with its
// filter, since the commit would fail on the list's name.
//
// The mgmt-acl section is tacctl's own filter, which reads no prefix list: it
// keeps its own guards, and its lines are not part of this judgement.

import (
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"

	"github.com/rett/tacctl/internal/devconf"
	"github.com/rett/tacctl/internal/devconf/filtereval"
)

// jointSection says whether the lines of a section are judged and may be held
// back by the joint judgement.
func jointSection(name string) bool {
	return name == devconf.SectionPolicyOptions || name == devconf.SectionFirewall
}

// fwLost says whether a change of what a filter does with one packet is for
// the worse: the packet was accepted, or may have been, and the filter is not
// certain to accept it afterwards, and either it certainly does not now, or
// the answer or the terms that accept it changed. A change that leaves a packet
// that may be accepted as it was is no loss.
func fwLost(before, after filtereval.Verdict) (filtereval.Hit, bool) {
	if before.Aborted || after.Aborted || before.Answer == filtereval.NotAccepted || after.Answer == filtereval.Accepted {
		return filtereval.Hit{}, false
	}
	hit := filtereval.Hit{}
	if len(before.Hits) > 0 {
		hit = before.Hits[0]
	}
	if after.Answer == filtereval.NotAccepted || before.Answer != after.Answer {
		return hit, true
	}
	return filtereval.Lost(before, after)
}

// fwLinePath is the filter a typed line of the firewall hierarchy belongs to.
func fwLinePath(l Line) (fam, name string, ok bool) {
	t := splitTokens(l.Text)
	if len(t) < 6 || t[1] != "firewall" || t[2] != "family" || t[4] != "filter" {
		return "", "", false
	}
	return t[3], t[5], true
}

// listLinePath is the prefix list a typed line of policy-options belongs to.
func listLinePath(l Line) (string, bool) {
	t := splitTokens(l.Text)
	if len(t) < 4 || t[1] != "policy-options" || t[2] != "prefix-list" {
		return "", false
	}
	return t[3], true
}

// listsRead are the prefix lists the statements of a filter name.
func listsRead(stmts []string) []string {
	var out []string
	for _, s := range stmts {
		t := splitTokens(s)
		for i, w := range t {
			if slices.Contains(fwListWords, w) && i+1 < len(t) && !slices.Contains(out, t[i+1]) {
				out = append(out, t[i+1])
			}
		}
	}
	return out
}

// fwReadLists reads the prefix lists of a set of statements: the entries of
// each list (a deactivated entry, list, or the deactivated hierarchy has none),
// whether the list is known whole (every statement of it is a plain entry) and
// the names of every list there is. It is the one reading of the lists that
// the firewall section and the joint judgement make.
func fwReadLists(stmts []string) (filtereval.Lists, map[string]bool) {
	lists, defined := filtereval.Lists{}, map[string]bool{}
	var off [][]string
	for _, s := range stmts {
		t := splitTokens(s)
		if len(t) >= 2 && t[0] == "deactivate" && t[1] == "policy-options" {
			off = append(off, t[1:])
		}
	}
	inactive := func(path []string) bool {
		return slices.ContainsFunc(off, func(o []string) bool { return len(o) <= len(path) && slices.Equal(o, path[:len(o)]) })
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
		pf, err := netip.ParsePrefix(func() string {
			if len(t) == 5 {
				return t[4]
			}
			return ""
		}())
		switch {
		case len(t) != 5 || err != nil:
			l.Known = false
		case !inactive(t[1:]):
			l.Entries = append(l.Entries, pf)
		}
		lists[t[3]] = l
	}
	return lists, defined
}

// flows are the traffic that must keep passing, the same for every guard: the
// person's login from the address tacctl reaches the device from (when there
// is one), and what the authentication servers answer. bad is set when
// --from is given and is not an address.
func (p *planner) flows() (fl []flow, fromGiven, bad bool) {
	if p.opt.From != "" {
		if a, err := netip.ParseAddr(p.opt.From); err == nil {
			a = a.Unmap()
			fromGiven = true
			for _, port := range p.loginPorts() {
				fl = append(fl, flow{what: fmt.Sprintf("the address you are logged in from (%s) reaching tcp port %d", a, port),
					peer: a, proto: filtereval.ProtoTCP, port: port, peerOpens: true})
			}
		} else {
			bad = true
		}
	}
	return append(fl, p.authFlows()...), fromGiven, bad
}

// usableRefs is the record of the uses of the lists, nil when there is none or
// when it holds fewer uses than the device has (it is cut off, and a part of
// what applies a filter is not a basis to judge from). A cut record of the
// lists is no reason to leave the firewall block unjudged, nor the other way
// round: each is used when it is whole, and what a cut one hides is refused by
// the guard of its own section (the additions and the removals are not typed;
// the firewall section is not planned).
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

// jointBase are the statements of the device the joint judgement starts from:
// every statement the pull recorded of the filters (the firewall section's and
// those that read the lists), of the lists, and where they are applied.
func (p *planner) jointBase() (stmts []string, attach []string, loose []devconf.Loose) {
	seen := map[string]bool{}
	add := func(ss ...string) {
		for _, s := range ss {
			s = joinTokens(splitTokens(s))
			if s != "" && !seen[s] {
				seen[s] = true
				stmts = append(stmts, s)
			}
		}
	}
	add(p.cur.Sections[devconf.SectionFirewall].Lines...)
	add(p.cur.Sections[devconf.SectionPolicyOptions].Lines...)
	if r := p.usableRefs(); r != nil {
		add(r.Filters...)
		add(r.Other...)
		attach = append(attach, r.Attach...)
		loose = append(loose, r.MayAttach...)
	}
	if r := p.usableFWRefs(); r != nil {
		add(r.Lists...)
		for _, a := range r.Attach {
			if !slices.Contains(attach, a) {
				attach = append(attach, a)
			}
		}
		for _, l := range r.MayAttach {
			if !slices.Contains(loose, l) {
				loose = append(loose, l)
			}
		}
	}
	return stmts, attach, loose
}

// firewallOnly are the statements of the firewall hierarchy.
func firewallOnly(stmts []string) []string {
	var out []string
	for _, s := range stmts {
		if t := splitTokens(s); len(t) > 2 && t[1] == "firewall" {
			out = append(out, s)
		}
	}
	return out
}

// jointGuard judges the whole plan (see the top of the file) and takes the
// lines it holds back out of the delta, with their reasons.
func (p *planner) jointGuard(d *Delta) {
	if p.fam != devconf.FamilyJunos || p.usableRefs() == nil && p.usableFWRefs() == nil {
		return // nothing recorded that can be judged: the section guards say what they could not check
	}
	var idx []int
	for i, l := range d.Lines {
		if jointSection(l.Section) && (l.Op == OpSet || l.Op == OpDelete || l.Op == OpInsert) {
			idx = append(idx, i)
		}
	}
	if len(idx) == 0 {
		return
	}
	base, attach, loose := p.jointBase()
	ctx := &lockCtx{attach: attach, loose: loose}
	flows, _, _ := p.flows()
	before := ParseJunos(strings.Join(base, "\n"))
	held := map[int]string{}

	live := func() (lines []Line, ids []int) {
		for _, i := range idx {
			if _, h := held[i]; !h {
				lines = append(lines, d.Lines[i])
				ids = append(ids, i)
			}
		}
		return lines, ids
	}
	// hold takes every live line for which touches is true
	hold := func(ids []int, touches func(Line) bool, why string) bool {
		held1 := false
		for _, i := range ids {
			if touches(d.Lines[i]) {
				held[i] = why
				held1 = true
			}
		}
		return held1
	}
	for {
		lines, ids := live()
		if len(lines) == 0 {
			break
		}
		after := &JunosConfig{stmts: slices.Clone(before.stmts)}
		if err := after.Apply(lines); err != nil {
			hold(ids, func(Line) bool { return true }, "tacctl cannot work out the device after the plan ("+err.Error()+"), so what it does with your login cannot be checked")
			break
		}
		if !p.jointRound(ctx, flows, before.Statements(), after.Statements(), d, ids, hold) {
			break
		}
	}
	if len(held) == 0 {
		return
	}
	p.dropHeld(d, idx, held)
}

// jointRound judges the filters once; it reports whether it held a line back.
func (p *planner) jointRound(ctx *lockCtx, flows []flow, bStmts, aStmts []string, d *Delta, ids []int, hold func([]int, func(Line) bool, string) bool) bool {
	bf, af := filtereval.Parse(firewallOnly(bStmts)), filtereval.Parse(firewallOnly(aStmts))
	bl, _ := fwReadLists(bStmts)
	al, adef := fwReadLists(aStmts)
	var keys []filtereval.Key
	for k := range bf {
		if af[k] != nil {
			keys = append(keys, k)
		}
	}
	sort.Slice(keys, func(i, j int) bool {
		return keys[i].Family+" "+keys[i].Name < keys[j].Family+" "+keys[j].Name
	})
	stmtsOf := func(all []string, k filtereval.Key) []string {
		var out []string
		for _, s := range firewallOnly(all) {
			if t := splitTokens(s); len(t) >= 6 && t[2] == "family" && t[3] == k.Family && t[5] == k.Name {
				out = append(out, s)
			}
		}
		return out
	}
	changed := false
	for _, k := range keys {
		if k.Family != "inet" && k.Family != "inet6" && k.Family != "any" {
			continue
		}
		reads := listsRead(append(stmtsOf(bStmts, k), stmtsOf(aStmts, k)...))
		touches := func(l Line) bool {
			if fam, name, ok := fwLinePath(l); ok {
				return name == k.Name && fam == k.Family
			}
			if list, ok := listLinePath(l); ok {
				return slices.Contains(reads, list)
			}
			return false
		}
		if !slices.ContainsFunc(ids, func(i int) bool { return touches(d.Lines[i]) }) {
			continue
		}
		ats := ctx.attachments(k)
		if len(ats) == 0 {
			continue
		}
		if why := lossOf(k, ats, flows, bf[k], af[k], bl, al); why != "" {
			if hold(ids, touches, why+" (judged with every change of this plan to the filter and the prefix lists it reads)") {
				changed = true
			}
		}
	}
	if changed {
		return true
	}
	// a term that stays reads a list nothing creates any longer
	for _, i := range ids {
		l := d.Lines[i]
		fam, name, ok := fwLinePath(l)
		if !ok || l.Op != OpSet {
			continue
		}
		for _, list := range listsRead([]string{l.Text}) {
			if !adef[list] {
				why := "the filter " + name + " (" + fam + ") reads the prefix list " + list +
					", which the device does not have and no entry of this plan creates once the entries held back are left out (the commit would fail)"
				if hold(ids, func(x Line) bool {
					f2, n2, ok := fwLinePath(x)
					return ok && f2 == fam && n2 == name
				}, why) {
					changed = true
				}
			}
		}
	}
	return changed
}

// lossOf asks the filter, before and after, about every packet of every flow
// on every place it is applied, and says what the first loss is ("" when
// there is none).
func lossOf(k filtereval.Key, ats []filtereval.Attachment, flows []flow, fb, fa *filtereval.Filter, lb, la filtereval.Lists) string {
	for _, at := range ats {
		w := fwWhere(at)
		for _, fl := range flows {
			if k.Family == "inet" && !fl.peer.Is4() || k.Family == "inet6" && !fl.peer.Is6() {
				continue
			}
			for _, pk := range fl.packets(at.Output) {
				vb, va := fb.Judge(pk, lb), fa.Judge(pk, la)
				switch {
				case vb.Aborted:
					return fmt.Sprintf("tacctl cannot tell what the firewall filter %s (applied on %s) does with %s: %s", k.Name, w, describe(pk), vb.Why)
				case va.Aborted:
					return fmt.Sprintf("tacctl cannot tell what the firewall filter %s (applied on %s) would do with %s after the plan: %s", k.Name, w, describe(pk), va.Why)
				}
				hit, lost := fwLost(vb, va)
				if !lost {
					continue
				}
				verb := "accepts"
				if vb.Answer != filtereval.Accepted {
					verb = "may accept"
				}
				by := ""
				if hit.Term != "" {
					by = " by its term " + hit.Term
				}
				after := "would not after this plan"
				if va.Answer == filtereval.CannotTell {
					after = "would not be certain to after this plan (" + va.Why + ")"
				}
				msg := fmt.Sprintf("the filter %s (applied on %s) %s %s%s and %s: %s could be cut off", k.Name, w, verb, describe(pk), by, after, fl.what)
				if at.Shared {
					msg += " (the unit applies other filters in the same direction, which may accept it, and tacctl does not combine them)"
				}
				return msg + fwKindWords(at)
			}
		}
	}
	return ""
}

// dropHeld takes the held lines out of the delta and says why, in the words
// each kind of line has: a removal, an entry added to a list, a statement of
// a filter.
func (p *planner) dropHeld(d *Delta, idx []int, held map[int]string) {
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
			if l.Op == OpDelete {
				// the device's statement stays: it is its own, and listed
				d.Kept = append(d.Kept, Kept{Section: devconf.SectionFirewall, Text: "set " + strings.TrimPrefix(l.Text, "delete ")})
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
