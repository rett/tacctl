package devconf

// The entries a block requires to be absent (D337, the 'absent' lines of the
// Junos policy-options and snmp blocks): what the rendering says
// (devices.Section.Removals), what the pull records of it, and what the
// comparison does with a device statement that is one.
//
//   - A removal is matched by its exact words: a prefix list entry by the
//     list and the prefix, a community's client by the community's label and
//     the prefix, with or without the restrict flag the device holds it with.
//   - A community string is a secret: the pull labels it ('<secret:N>', as it
//     labels every community of the rendering) and the record holds the label
//     only. The labels count the strings of the rendering in order, so a
//     string only an absent line names is counted after every other (the
//     rendering's lines are followed by one pseudo line of each).
//   - The pull records what it needs to tell, later, whether a removal
//     would lock anybody out (PolicyRefs): the statements that use the lists
//     the rendering names for removal (a word after a keyword that takes a
//     prefix list), the filters among them, and where those filters are
//     attached (a word after a keyword that applies a filter). A statement
//     that has the name of a list or of a filter as a word anywhere else may
//     be a use, and is recorded as one that may be (Loose), cut before the
//     word: its other words are not kept, so no value of a secret can be.
//     Nothing else of the device is kept.

import (
	"net/netip"
	"slices"
	"sort"
	"strings"

	"github.com/rett/tacctl/internal/devices"
)

// noteRequiredAbsent ends the text of an extra statement that the rendering
// requires to be absent.
const noteRequiredAbsent = " (required absent)"

// LabelLines are the lines the community labels of a section are counted
// over: its statements, then one pseudo line for each community string only a
// removal names (it never holds a statement the device could be compared with).
// The labels of the section's own strings are the same with or without them.
func LabelLines(sec devices.Section) []string {
	out := slices.Clone(sec.Lines)
	for _, r := range sec.Removals {
		if r.Secret && len(r.Words) >= 3 && r.Words[0] == "snmp" && r.Words[1] == "community" {
			out = append(out, "set snmp community "+token{s: r.Words[2]}.render())
		}
	}
	return out
}

// removalsOf are the removals of the named section of a rendering.
func removalsOf(expected []devices.Section, name string) []devices.Removal {
	return sectionOf(expected, name).Removals
}

// removalStem is a removal in the form the comparison and the record have it:
// the statement's words, a community's string as its label. ok is false for a
// removal that cannot be labelled (a record of an older tacctl compares the
// communities by presence).
func removalStem(r devices.Removal, lb *labels) (string, bool) {
	if !r.Secret {
		return strings.Join(r.Words, " "), true
	}
	if lb == nil || len(r.Words) != 5 {
		return "", false
	}
	w := slices.Clone(r.Words)
	w[2] = lb.of(w[2])
	return strings.Join(w, " "), true
}

// removalTargets are the removal stems of a rendered section.
func removalTargets(sec devices.Section, lb *labels) map[string]bool {
	out := map[string]bool{}
	for _, r := range sec.Removals {
		if s, ok := removalStem(r, lb); ok {
			out[s] = true
		}
	}
	return out
}

// isRemoval reports whether a device statement (its words) is one a removal
// target names: the target's words exactly, and for a client of a community
// the restrict flag the device may hold it with.
func isRemoval(targets map[string]bool, words []string) bool {
	if len(targets) == 0 {
		return false
	}
	if len(words) == 6 && words[0] == "snmp" && words[5] == "restrict" {
		words = words[:5]
	}
	return targets[strings.Join(words, " ")]
}

// RemovalStems are the removals of the rendering as the pull records them (a
// community string as its label, a statement without the verb), sorted. For
// the rendering a pull is made with.
func removalStems(expected []devices.Section, lb *labels) []string {
	var out []string
	for _, n := range []string{SectionPolicyOptions, SectionSNMP} {
		sec := sectionOf(expected, n)
		for s := range removalTargets(sec, lb) {
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

// RemovalStem is the removal as the record has it, for a rendering's labels
// (the planner asks it): the community's string as the label it has in the
// rendering. ok is false when the removal cannot be labelled.
func RemovalStem(sec devices.Section, r devices.Removal) (string, bool) {
	return removalStem(r, newLabels(FamilyJunos, LabelLines(sec)))
}

// maxRefs bounds what the pull keeps of the uses of a list: a configuration
// that uses it in more statements is recorded as truncated, and a plan then
// says it cannot tell.
const maxRefs = 400

// PolicyRefs is what a pull records of the use of the prefix lists the
// rendering requires an entry absent from. Every statement is in the form of
// the compared sections (a community string a label); no statement holds a
// secret.
type PolicyRefs struct {
	// Lists are the lists the pull looked for (the lists of the removals).
	Lists []string `json:"lists,omitempty"`
	// Uses are the statements, but the entries of the lists themselves, that
	// use one of Lists: a word of the list's name after a keyword that takes
	// a prefix list (a filter's term, an snmp client list name, a policy
	// statement), and a statement of the list that is not an entry
	// (apply-path).
	Uses []string `json:"uses,omitempty"`
	// MayUse are the statements that have the name of one of Lists as a word
	// anywhere else: a login user or a group of that name, say. They may or
	// may not use the list, and the plan treats them as if they did.
	MayUse []Loose `json:"may_use,omitempty"`
	// Filters are every statement of each firewall filter that is in Uses
	// (the whole filter: its terms in order decide what it accepts).
	Filters []string `json:"filters,omitempty"`
	// Other are the statements of the prefix lists those filters use besides
	// Lists (their entries, and any other statement of them).
	Other []string `json:"other,omitempty"`
	// Attach are the statements outside the firewall hierarchy that apply one
	// of the filters of Filters (the name after filter, input, output,
	// input-list or output-list: an interface's unit, a forwarding-options
	// statement).
	Attach []string `json:"attach,omitempty"`
	// MayAttach are the statements outside the firewall hierarchy that have
	// the name of one of the filters as a word anywhere else.
	MayAttach []Loose `json:"may_attach,omitempty"`
	// Truncated is set when the configuration has more uses than are kept.
	Truncated bool `json:"truncated,omitempty"`
}

// Loose is a statement that has a name as a word where no keyword makes it a
// reference: Name is the list or the filter, Where the statement cut before
// the word ('set system login ...'), never more of it.
type Loose struct {
	Name  string `json:"name"`
	Where string `json:"where"`
}

// Clone is a deep copy.
func (r *PolicyRefs) Clone() *PolicyRefs {
	if r == nil {
		return nil
	}
	c := *r
	c.Lists = slices.Clone(r.Lists)
	c.Uses = slices.Clone(r.Uses)
	c.MayUse = slices.Clone(r.MayUse)
	c.MayAttach = slices.Clone(r.MayAttach)
	c.Filters = slices.Clone(r.Filters)
	c.Other = slices.Clone(r.Other)
	c.Attach = slices.Clone(r.Attach)
	return &c
}

// Reads reports whether the record has looked for the uses of the list.
func (r *PolicyRefs) Reads(list string) bool {
	return r != nil && slices.Contains(r.Lists, list)
}

// removalLists are the lists the rendering's policy-options removals are of.
func removalLists(expected []devices.Section) []string {
	var out []string
	for _, r := range removalsOf(expected, SectionPolicyOptions) {
		if len(r.Words) == 4 && !slices.Contains(out, r.Words[2]) {
			out = append(out, r.Words[2])
		}
	}
	slices.Sort(out)
	return out
}

// refLists are the lists whose uses a pull looks for: the lists of the
// rendering's removals and the lists its entries are added to (an entry added
// to a list that a filter reads may change what the filter does).
func refLists(expected []devices.Section) []string {
	out := removalLists(expected)
	for _, l := range sectionOf(expected, SectionPolicyOptions).Lines {
		f := strings.Fields(l)
		if len(f) >= 4 && f[0] == "set" && f[1] == "policy-options" && f[2] == "prefix-list" && !slices.Contains(out, f[3]) {
			out = append(out, f[3])
		}
	}
	slices.Sort(out)
	return out
}

// firewallFilter is the family and the name of the filter a statement of the
// firewall hierarchy belongs to ("" when it is none): 'firewall family <f>
// filter <name> ...', and the older 'firewall filter <name> ...' (inet).
func firewallFilter(p []string) (family, name string) {
	switch {
	case len(p) >= 5 && p[0] == "firewall" && p[1] == "family" && p[3] == "filter":
		return p[2], p[4]
	case len(p) >= 3 && p[0] == "firewall" && p[1] == "filter":
		return "inet", p[2]
	}
	return "", ""
}

// listRefKeys are the keywords of a filter's term whose next word is the name
// of a prefix list.
var listRefKeys = []string{"source-prefix-list", "destination-prefix-list", "prefix-list"}

// useKeys are the keywords after which the name of a prefix list is a use of
// it: the terms of a firewall filter and of a service rule, a policy
// statement's prefix-list and prefix-list-filter, an snmp community's
// client-list-name.
var useKeys = append(slices.Clone(listRefKeys), "prefix-list-filter", "client-list-name")

// applyKeys are the keywords after which the name of a filter is applied by
// the statement: an interface unit's filter input|output|input-list|
// output-list, and the same words under forwarding-options and vlans.
var applyKeys = []string{"filter", "input", "output", "input-list", "output-list"}

// follows reports whether the statement has the name as the word after one of
// the keywords.
func follows(p []string, keys []string, name string) bool {
	for i := 0; i+1 < len(p); i++ {
		if p[i+1] == name && slices.Contains(keys, p[i]) {
			return true
		}
	}
	return false
}

// looseOf is the statement cut before the first word that is the name (at the
// second word at most), so that nothing after it, which may be a secret, is
// kept.
func looseOf(x stmt, name string) Loose {
	n := min(2, slices.Index(x.path, name))
	verb := "set"
	if f := strings.Fields(x.stem); len(f) > 0 {
		verb = f[0]
	}
	return Loose{Name: name, Where: verb + " " + strings.Join(x.path[:max(n, 0)], " ") + " ..."}
}

func addLoose(l []Loose, x Loose) []Loose {
	if slices.Contains(l, x) {
		return l
	}
	return append(l, x)
}

// collectRefs reads the uses of the lists from the statements of the whole
// configuration as the pull has them.
func collectRefs(got []stmt, lists []string) *PolicyRefs {
	if len(lists) == 0 {
		return nil
	}
	r := &PolicyRefs{Lists: slices.Clone(lists)}
	named := func(p []string) bool {
		return slices.ContainsFunc(p, func(w string) bool { return slices.Contains(lists, w) })
	}
	type fkey struct{ fam, name string }
	var filters []fkey
	var uses []stmt
	for _, x := range got {
		p := x.path
		if len(p) == 0 || p[0] == "groups" || p[0] == "apply-groups" || p[0] == "apply-groups-except" {
			continue
		}
		if p[0] == "policy-options" && len(p) >= 3 && p[1] == "prefix-list" && slices.Contains(lists, p[2]) {
			// the list's own entries are the section's; anything else of the
			// list (apply-path, a deactivated list) is a use
			if len(p) == 4 {
				if _, err := netip.ParsePrefix(p[3]); err == nil {
					continue
				}
			}
			uses = append(uses, x)
			continue
		}
		if !named(p) {
			continue
		}
		used := false
		for _, l := range lists {
			switch {
			case follows(p, useKeys, l):
				used = true
			case slices.Contains(p, l):
				r.MayUse = addLoose(r.MayUse, looseOf(x, l))
			}
		}
		if !used {
			continue
		}
		uses = append(uses, x)
		if fam, name := firewallFilter(p); name != "" {
			k := fkey{fam, name}
			if !slices.Contains(filters, k) {
				filters = append(filters, k)
			}
		}
	}
	if len(uses) > maxRefs || len(r.MayUse) > maxRefs {
		uses, r.Truncated = uses[:min(len(uses), maxRefs)], true
	}
	for _, x := range uses {
		r.Uses = append(r.Uses, x.stem)
	}
	var others []string
	var names []string
	for _, x := range got {
		fam, name := firewallFilter(x.path)
		if name == "" || !slices.Contains(filters, fkey{fam, name}) {
			continue
		}
		r.Filters = append(r.Filters, x.stem)
		for i, w := range x.path[:len(x.path)-1] {
			if slices.Contains(listRefKeys, w) && !slices.Contains(lists, x.path[i+1]) && !slices.Contains(others, x.path[i+1]) {
				others = append(others, x.path[i+1])
			}
		}
		if !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	for _, x := range got {
		p := x.path
		switch {
		case len(p) == 0 || p[0] == "groups" || p[0] == "apply-groups" || p[0] == "apply-groups-except":
		case p[0] == "policy-options" && len(p) >= 3 && p[1] == "prefix-list" && slices.Contains(others, p[2]):
			r.Other = append(r.Other, x.stem)
		case p[0] == "policy-options" && len(p) == 1 && len(others) > 0 && strings.HasPrefix(x.text, "deactivate "):
			// the whole hierarchy deactivated: no list is in force
			r.Other = append(r.Other, x.stem)
		case p[0] != "firewall":
			applied := false
			for _, n := range names {
				switch {
				case follows(p, applyKeys, n):
					applied = true
				case slices.Contains(p, n):
					r.MayAttach = addLoose(r.MayAttach, looseOf(x, n))
				}
			}
			if applied {
				r.Attach = append(r.Attach, x.stem)
			}
		}
	}
	// the other filters a unit applies beside one of them, in the same
	// direction: the unit's answer is theirs together
	unitOf := func(p []string) string {
		if len(p) == 9 && p[0] == "interfaces" && p[2] == "unit" && p[4] == "family" && p[6] == "filter" {
			return strings.Join(p[:5], " ") + " " + strings.TrimSuffix(p[7], "-list")
		}
		return ""
	}
	var units []string
	for _, a := range r.Attach {
		if u := unitOf(strings.Fields(a)[1:]); u != "" && !slices.Contains(units, u) {
			units = append(units, u)
		}
	}
	for _, x := range got {
		if u := unitOf(x.path); u != "" && slices.Contains(units, u) && !slices.Contains(r.Attach, x.stem) {
			r.Attach = append(r.Attach, x.stem)
		}
	}
	if len(r.Filters) > 4*maxRefs || len(r.Other) > 4*maxRefs || len(r.Attach) > maxRefs || len(r.MayAttach) > maxRefs {
		r.Truncated = true
		r.Filters, r.Other, r.Attach, r.MayAttach = nil, nil, nil, nil
	}
	return r
}
