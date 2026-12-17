package devconf

// The Junos firewall section (D339): the statements of the filters the
// firewall block names, as 'display set' prints them, in the device's order
// (the order of the terms is what a filter means), with the 'deactivate' lines
// that cover them.
//
//   - A filter is in the section when the rendering names it (a statement of it
//     in the block), by its family and name, and not when tacctl renders it
//     itself (the management filter is the mgmt-acl section's). Every statement
//     of the filter is extracted, the terms the block does not name included:
//     they are the device's own, never a difference, and the plan needs them
//     to know what the filter does.
//   - What the pull records beside it (FirewallRefs) is what applies the
//     filters (outside the firewall hierarchy, and the terms of other filters
//     that refer to them), the prefix lists they read and the policers there
//     are: the guard of the plan reasons from it. The read asks for 'display
//     inheritance', so an attachment a configuration group supplies is a
//     statement at its normal path, and a group that only defines one is
//     recorded as a statement that may apply the filter.

import (
	"slices"
	"strconv"
	"strings"

	"github.com/rett/tacctl/internal/devconf/filtereval"
	"github.com/rett/tacctl/internal/devices"
)

// FirewallRefs is what a pull records of the use of the filters of the
// firewall section: where they are applied and which prefix lists they read.
// Every statement is in the form of the compared sections; none holds a
// secret.
type FirewallRefs struct {
	// Filters are the filters the pull looked at, as "<family> <name>".
	Filters []string `json:"filters,omitempty"`
	// Attach are the statements that apply one of the filters: outside the
	// firewall hierarchy the name after filter, input, output, input-list or
	// output-list (an interface's unit, a forwarding-options statement), with
	// the others a unit applies in the same direction; inside it a term that
	// refers to the filter ('term t filter x'), with the statements that apply
	// the filter of that term, and so on outwards.
	Attach []string `json:"attach,omitempty"`
	// MayAttach are the statements outside the firewall hierarchy that have
	// the name of one of the filters as a word anywhere else, and the
	// statements of a configuration group that name it after a keyword that
	// applies a filter: they may apply it.
	MayAttach []Loose `json:"may_attach,omitempty"`
	// ListNames are the prefix lists the pull looked for: those the filters
	// read on the device and those the block's statements read.
	ListNames []string `json:"list_names,omitempty"`
	// Lists are the statements of those lists (policy-options prefix-list
	// <name> ...), every statement of each.
	Lists []string `json:"lists,omitempty"`
	// Policers are the policers the device has ('firewall policer <name>').
	Policers []string `json:"policers,omitempty"`
	// Truncated is set when the configuration has more than are kept: the
	// guards cannot tell, and the plan says so.
	Truncated bool `json:"truncated,omitempty"`
	Reading
}

// Reading is what a read says of the login it was made with and of the ports
// the device listens on.
type Reading struct {
	// Unseen are the hierarchies the login was not shown ('interfaces',
	// 'firewall', 'policy-options', 'aaa'), as far as it is known: what the
	// text lacks of them may be on the device.
	Unseen []string `json:"unseen,omitempty"`
	// LoginPorts are the ports the device's own ssh and NETCONF services are
	// set to ('system services ssh port', 'system services netconf ssh port').
	LoginPorts []int `json:"login_ports,omitempty"`
}

func (f Reading) clone() Reading {
	return Reading{Unseen: slices.Clone(f.Unseen), LoginPorts: slices.Clone(f.LoginPorts)}
}

// The hierarchies a Reading may name.
const (
	HierarchyInterfaces = "interfaces"
	HierarchyFirewall   = "firewall"
	HierarchyPolicy     = "policy-options"
	HierarchyAAA        = "aaa"
)

// readingOf reads them from the statements of the whole configuration and from
// what the caller knows of the login. A configuration with no interfaces
// statement at all is one whose login was not shown them: the device was
// reached through one.
func readingOf(got []stmt, unseen []string) Reading {
	f := Reading{Unseen: slices.Clone(unseen)}
	if !slices.Contains(f.Unseen, HierarchyInterfaces) &&
		!slices.ContainsFunc(got, func(x stmt) bool { return len(x.path) > 1 && x.path[0] == "interfaces" }) {
		f.Unseen = append(f.Unseen, HierarchyInterfaces)
	}
	var off [][]string
	for _, x := range got {
		if strings.HasPrefix(x.text, "deactivate ") {
			off = append(off, x.path)
		}
	}
	for _, x := range got {
		p := x.path
		if len(p) < 5 || p[0] != "system" || p[1] != "services" || p[len(p)-2] != "port" ||
			!(len(p) == 5 && p[2] == "ssh" || len(p) == 6 && p[2] == "netconf" && p[3] == "ssh") ||
			slices.ContainsFunc(off, func(d []string) bool { return len(d) <= len(p) && slices.Equal(d, p[:len(d)]) }) {
			continue
		}
		if n, err := strconv.Atoi(p[len(p)-1]); err == nil && n > 0 && n < 65536 && !slices.Contains(f.LoginPorts, n) {
			f.LoginPorts = append(f.LoginPorts, n)
		}
	}
	return f
}

// Clone is a deep copy.
func (r *FirewallRefs) Clone() *FirewallRefs {
	if r == nil {
		return nil
	}
	c := *r
	c.Filters = slices.Clone(r.Filters)
	c.Attach = slices.Clone(r.Attach)
	c.MayAttach = slices.Clone(r.MayAttach)
	c.Lists = slices.Clone(r.Lists)
	c.ListNames = slices.Clone(r.ListNames)
	c.Policers = slices.Clone(r.Policers)
	c.Reading = r.Reading.clone()
	return &c
}

// Reads reports whether the record has looked at the filter.
func (r *FirewallRefs) Reads(family, name string) bool {
	return r != nil && slices.Contains(r.Filters, family+" "+name)
}

// firewallFiltersOf are the filters the rendering's firewall section names, as
// "<family> <name>", in the order of their first statement.
func firewallFiltersOf(expected []devices.Section) []string {
	var out []string
	for _, l := range sectionOf(expected, SectionFirewall).Lines {
		f := filtereval.Words(l)
		if len(f) >= 6 && f[0] == "set" && f[1] == "firewall" && f[2] == "family" && f[4] == "filter" {
			if k := f[3] + " " + f[5]; !slices.Contains(out, k) {
				out = append(out, k)
			}
		}
	}
	return out
}

// firewallListsOf are the prefix lists the statements of the rendering's
// firewall section read.
func firewallListsOf(expected []devices.Section) []string {
	var out []string
	for _, l := range sectionOf(expected, SectionFirewall).Lines {
		out = append(out, filtereval.ListsOf(filtereval.Words(l))...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// nestedRef reads a term that refers to another filter ('firewall family F
// filter <outer> term T filter <inner>', or the older form).
func nestedRef(p []string) (family, outer, inner string, ok bool) {
	family, outer, rest, ok := filtereval.FilterOf(p)
	if !ok || len(rest) != 4 || rest[0] != "term" || rest[2] != "filter" {
		return "", "", "", false
	}
	return family, outer, rest[3], true
}

// attachOf reads, from the statements of the whole configuration, the ones
// that apply one of the filters, or a filter one of them is nested in (a word
// of the name after a keyword that applies a filter, a term that refers to
// it), the ones that may (the name as a word anywhere else, cut before it), and
// the other filters a unit applies beside one of them in the same direction
// (the unit's answer is theirs together).
func attachOf(got []stmt, names []string) (attach []string, may []Loose) {
	if len(names) == 0 {
		return nil, nil
	}
	names = slices.Clone(names)
	for grown := true; grown; {
		grown = false
		for _, x := range got {
			if _, outer, inner, ok := nestedRef(x.path); ok && slices.Contains(names, inner) && !slices.Contains(names, outer) {
				names, grown = append(names, outer), true
			}
		}
	}
	unitOf := func(p []string) string {
		if len(p) == 9 && p[0] == "interfaces" && p[2] == "unit" && p[4] == "family" && p[6] == "filter" {
			return strings.Join(p[:6], " ") + " " + strings.TrimSuffix(p[7], "-list")
		}
		return ""
	}
	var units []string
	for _, x := range got {
		p := x.path
		switch {
		case len(p) == 0 || p[0] == "apply-groups" || p[0] == "apply-groups-except":
		case p[0] == "groups":
			// a group that defines an application: whether and where it
			// applies is the inheritance's to say, and the read shows what it
			// applied at the normal path; the definition is recorded as a
			// statement that may. (A filter the group defines, or one it nests
			// in another, applies nothing by itself.)
			if len(p) > 2 && p[2] == "firewall" {
				continue
			}
			for _, n := range names {
				if follows(p, applyKeys, n) {
					may = addLoose(may, Loose{Name: n, Where: "set groups " + groupName(p) + " ...", Dir: directionOf(p, n)})
				}
			}
		case p[0] == "firewall":
			if _, _, inner, ok := nestedRef(p); ok && slices.Contains(names, inner) {
				attach = append(attach, x.stem)
			}
		default:
			applied := false
			for _, n := range names {
				switch {
				case follows(p, applyKeys, n):
					applied = true
				case slices.Contains(p, n):
					may = addLoose(may, looseOf(x, n))
				}
			}
			if applied {
				attach = append(attach, x.stem)
				if u := unitOf(p); u != "" && !slices.Contains(units, u) {
					units = append(units, u)
				}
			}
		}
	}
	for _, x := range got {
		if u := unitOf(x.path); u != "" && slices.Contains(units, u) && !slices.Contains(attach, x.stem) {
			attach = append(attach, x.stem)
		}
	}
	return attach, may
}

// directionOf is the direction the statement applies the filter in ("" when it
// does not say).
func directionOf(p []string, name string) string {
	for i := 1; i < len(p); i++ {
		if output, known := filtereval.Direction(p[i-1]); known && p[i] == name {
			return map[bool]string{false: "input", true: "output"}[output]
		}
	}
	return ""
}

func groupName(p []string) string {
	if len(p) >= 2 {
		return p[1]
	}
	return ""
}

// collectFirewallRefs reads, from the statements of the whole configuration,
// where the filters (each "<family> <name>") are applied and which prefix lists
// they read; lists are those the block reads beside them.
func collectFirewallRefs(got []stmt, filters, lists []string, facts Reading) *FirewallRefs {
	if len(filters) == 0 {
		return nil
	}
	r := &FirewallRefs{Filters: slices.Clone(filters), Reading: facts}
	var names []string
	for _, k := range filters {
		if _, n, ok := strings.Cut(k, " "); ok && !slices.Contains(names, n) {
			names = append(names, n)
		}
	}
	for _, x := range got {
		fam, name := firewallFilter(x.path)
		if name == "" || !slices.Contains(filters, fam+" "+name) {
			continue
		}
		for _, l := range filtereval.ListsOf(x.path) {
			if !slices.Contains(lists, l) {
				lists = append(lists, l)
			}
		}
	}
	for _, x := range got {
		p := x.path
		switch {
		case len(p) >= 3 && p[0] == "policy-options" && p[1] == "prefix-list" && slices.Contains(lists, p[2]):
			r.Lists = append(r.Lists, x.stem)
		case len(lists) > 0 && len(p) == 1 && p[0] == "policy-options" && strings.HasPrefix(x.text, "deactivate "):
			// the whole hierarchy deactivated: no list is in force
			r.Lists = append(r.Lists, x.stem)
		case len(p) >= 3 && p[0] == "firewall" && p[1] == "policer" && !slices.Contains(r.Policers, p[2]):
			r.Policers = append(r.Policers, p[2])
		}
	}
	r.ListNames = lists
	r.Attach, r.MayAttach = attachOf(got, names)
	if len(r.Attach) > maxRefs || len(r.MayAttach) > maxRefs || len(r.Lists) > 4*maxRefs {
		r.Truncated = true
		r.Attach, r.MayAttach, r.Lists = nil, nil, nil
	}
	return r
}

// AppliedAt are the places where the named filter sees packets, from the
// statements a record keeps (Attach and MayAttach): where a statement applies
// it, never that of another family's unit, where one may, and where a filter
// that refers to it in a term is applied, at any depth.
func AppliedAt(attach []string, may []Loose, family, name string) []filtereval.Attachment {
	var out []filtereval.Attachment
	seen := map[string]bool{name: true}
	// walk adds the places of a filter; nested is the filter of the place
	// when it is not the one asked about
	var walk func(filter, nested string)
	walk = func(filter, nested string) {
		add := func(at filtereval.Attachment) {
			at.Nested = nested
			out = append(out, at)
		}
		for _, at := range filtereval.Attachments(attach, filter) {
			if at.Family == "" || family == "any" || at.Family == family {
				add(at) // a unit's filter of another family only has the name
			}
		}
		for _, l := range may {
			if l.Name == filter {
				output, known := filtereval.Direction(l.Dir)
				add(filtereval.Attachment{Kind: filtereval.Other, Stmt: l.Where, Output: output, Both: !known})
			}
		}
		for _, s := range attach {
			w := filtereval.Words(s)
			if len(w) < 2 || w[0] != "set" {
				continue
			}
			if fam, outer, inner, ok := nestedRef(w[1:]); ok && inner == filter && fam == family && !seen[outer] {
				seen[outer] = true
				walk(outer, outer)
			}
		}
	}
	walk(name, "")
	return out
}

// applied is AppliedAt from the record.
func (r *FirewallRefs) applied(family, name string) []filtereval.Attachment {
	return AppliedAt(r.Attach, r.MayAttach, family, name)
}

// firewallNotes are the notes of the firewall section that are no drift, from
// the record: a filter of the block the device holds and applies nowhere ("it
// filters nothing"), and one applied on a data interface, which also drops the
// traffic that passes through. Nothing here attaches or detaches a filter
// (D340): the notes name no command that does.
func firewallNotes(expected []devices.Section, got Extracted) []string {
	var out []string
	r := got.FWRefs
	if r == nil || r.Truncated {
		return nil
	}
	have := got.Sections[SectionFirewall].Lines
	for _, k := range firewallFiltersOf(expected) {
		fam, name, _ := strings.Cut(k, " ")
		if !slices.ContainsFunc(have, func(l string) bool {
			f, n := firewallFilter(filtereval.Words(strings.TrimPrefix(l, "set ")))
			return f == fam && n == name
		}) {
			continue // not on the device: the plan creates it
		}
		if slices.Contains(r.Unseen, HierarchyInterfaces) {
			out = append(out, "where the filter "+name+" ("+fam+") is applied cannot be told: the login of the pull was not shown the interfaces of the device")
			continue
		}
		ats := r.applied(fam, name)
		if len(ats) == 0 {
			out = append(out, "the filter "+name+" ("+fam+") is defined on this device and applied to no interface: it filters nothing "+
				"(tacctl never attaches a filter: that is manual and device specific)")
		}
		for _, at := range ats {
			if at.Kind == filtereval.Data {
				out = append(out, "the filter "+name+" ("+fam+") is applied on "+at.Where()+", a data interface: it also drops the traffic that passes "+
					"through the device and that it does not accept")
				break
			}
		}
	}
	return out
}

// withoutFirewallFilters is the rendering's section without the statements
// and the places of the named filters ("<family> <name>"; every per-line slice
// follows the lines).
func withoutFirewallFilters(sec devices.Section, drop []string) devices.Section {
	if len(drop) == 0 {
		return sec
	}
	out := sec
	out.Inserts = slices.DeleteFunc(slices.Clone(sec.Inserts), func(in devices.Insert) bool {
		return slices.Contains(drop, in.Family+" "+in.Filter)
	})
	out.Lines, out.Secret, out.Block, out.Added, out.Origin = nil, nil, nil, nil, nil
	for i, l := range sec.Lines {
		f := filtereval.Words(l)
		if len(f) >= 6 && f[0] == "set" && f[1] == "firewall" && f[2] == "family" && f[4] == "filter" && slices.Contains(drop, f[3]+" "+f[5]) {
			continue
		}
		out.Lines = append(out.Lines, l)
		if sec.Secret != nil {
			out.Secret = append(out.Secret, markAt(sec.Secret, i))
		}
		if sec.Block != nil {
			out.Block = append(out.Block, markAt(sec.Block, i))
		}
		if sec.Added != nil {
			out.Added = append(out.Added, markAt(sec.Added, i))
		}
		if sec.Origin != nil {
			o := ""
			if i < len(sec.Origin) {
				o = sec.Origin[i]
			}
			out.Origin = append(out.Origin, o)
		}
	}
	return out
}
