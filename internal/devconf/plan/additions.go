package plan

// The lock-out guard of the entries a policy-options block adds (0.2.31). A
// removal of an entry can cut a login off (removals.go); so can an addition,
// when a discard term or an 'except' reads the list: the added address turns
// from one a later term accepted into one the earlier term drops. The filters
// that read the list are judged with the list as it is and as the plan leaves
// it, for the traffic that must keep passing, as the removal's guard does; an
// entry is held back with the reason when it would lose it. A list no filter
// reads is no concern of the guard, and a record that did not look for the
// list's uses is typed as before, with a note to pull again.

import (
	"net/netip"
	"slices"
	"sort"
	"strings"

	"github.com/rett/tacctl/internal/devconf"
	"github.com/rett/tacctl/internal/devconf/filtereval"
)

// additionHeldPrefix starts the Delta.Withheld entry of an entry that is not
// typed: the reason and the statement follow.
const additionHeldPrefix = "entry not typed ("

// guardAdditions returns the lines of sets that the guard lets through; the
// others are withheld with their reason in o.
func (p *planner) guardAdditions(name string, r devconf.SectionResult, held []jl, sets []Line, o *secOut) []Line {
	if name != devconf.SectionPolicyOptions {
		return sets
	}
	adds := map[string][]int{}
	for i, l := range sets {
		if t := splitTokens(l.Text); l.Op == OpSet && len(t) == 5 && t[1] == "policy-options" && t[2] == "prefix-list" {
			adds[t[3]] = append(adds[t[3]], i)
		}
	}
	if len(adds) == 0 {
		return sets
	}
	refs := p.cur.Refs
	var lists []string
	for l := range adds {
		lists = append(lists, l)
	}
	sort.Strings(lists)
	var judged []string
	// blocked are the lists whose additions are not typed because what reads
	// them cannot be told: what cannot be told is refused, as for a removal
	blocked := map[string]string{}
	for _, l := range lists {
		pull := " (run `tacctl device config pull " + p.deviceName() + "`)"
		switch {
		case !refs.Reads(l) && p.opt.Apply:
			// an apply plans from the read it made itself, which has them; a
			// record that has not is not planned from
			blocked[l] = "the read of this device did not look for the firewall filters that read the prefix list " + l + ", so a lock-out cannot be ruled out"
		case !refs.Reads(l):
			o.warnings = appendNew(o.warnings, "the pull of this device did not look for the firewall filters that read the prefix list "+l+
				", so whether the entries added to it can cut off a login was not checked: pull the device again (`tacctl device config pull "+p.deviceName()+"`)")
		case refs.Truncated:
			blocked[l] = "the list " + l + " is used by more statements than a pull records, so a lock-out cannot be ruled out" + pull
		case len(usesOf(refs, l))+len(mayUsesOf(refs, l)) > 0:
			judged = append(judged, l)
		}
	}
	if len(judged) == 0 && len(blocked) == 0 {
		return sets
	}

	// the entries the device has, and those the plan types
	have := map[string][]string{}
	for _, s := range p.cur.Sections[devconf.SectionPolicyOptions].Lines {
		if t := splitTokens(s); len(t) == 5 && t[0] == "set" && t[1] == "policy-options" && t[2] == "prefix-list" {
			have[t[3]] = append(have[t[3]], t[4])
		}
	}
	for _, l := range sets {
		if t := splitTokens(l.Text); len(t) == 5 && t[1] == "policy-options" && t[2] == "prefix-list" && !slices.Contains(have[t[3]], t[4]) {
			have[t[3]] = append(have[t[3]], t[4])
		}
	}
	var out removalOut
	drop := map[int]string{}
	for l, why := range blocked {
		for _, i := range adds[l] {
			drop[i] = why
		}
	}
	var ctx *lockCtx
	var after filtereval.Lists
	if len(judged) > 0 {
		ctx = p.lockContext(r, held, have, &out)
		after = ctx.lists
	}
	for _, l := range judged {
		before := after.Clone()
		le := before[l]
		for _, i := range adds[l] {
			e := splitTokens(sets[i].Text)[4]
			le.Entries = slices.DeleteFunc(slices.Clone(le.Entries), func(x netip.Prefix) bool { return x.String() == e })
		}
		before[l] = le
		it := &remItem{path: []string{"policy-options", "prefix-list", l}}
		if why := ctx.lockoutAdd(it, before, after, &out); why != "" {
			for _, i := range adds[l] {
				drop[i] = why
			}
		}
	}
	o.warnings = appendNew(o.warnings, out.warnings...)
	var keep []Line
	for i, l := range sets {
		if why, ok := drop[i]; ok {
			o.withheld = append(o.withheld, additionHeldPrefix+why+"): "+l.Text)
			o.held = addHeld(o.held, listSubjectOf(l.Text), why, l.Shown())
			o.warnings = appendNew(o.warnings, "not added: '"+strings.TrimPrefix(l.Text, "set ")+"' would change what a firewall filter does, and "+why)
			continue
		}
		keep = append(keep, l)
	}
	return keep
}

// lockoutAdd is lockout for an addition: the filters that read the list, the
// list as it is (cur) and as the plan leaves it (next).
func (c *lockCtx) lockoutAdd(it *remItem, cur, next filtereval.Lists, out *removalOut) string {
	c.after = "the addition"
	defer func() { c.after = "" }()
	return c.lockout(it, cur, next, out)
}
