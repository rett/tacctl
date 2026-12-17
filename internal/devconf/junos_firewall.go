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
//     filters, outside the firewall hierarchy, and the prefix lists they read:
//     the guards of the plan reason from it. The read asks for 'display
//     inheritance', so an attachment a configuration group supplies is a
//     statement at its normal path, and a group that only defines one is
//     recorded as a statement that may apply the filter.

import (
	"slices"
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
	// Attach are the statements outside the firewall hierarchy that apply one
	// of the filters (the name after filter, input, output, input-list or
	// output-list: an interface's unit, a forwarding-options statement), and
	// the others a unit applies in the same direction.
	Attach []string `json:"attach,omitempty"`
	// MayAttach are the statements outside the firewall hierarchy that have
	// the name of one of the filters as a word anywhere else, and the
	// statements of a configuration group that name it after a keyword that
	// applies a filter: they may apply it.
	MayAttach []Loose `json:"may_attach,omitempty"`
	// Lists are the statements of the prefix lists the filters read
	// (policy-options prefix-list <name> ...), every statement of each list.
	Lists []string `json:"lists,omitempty"`
	// Truncated is set when the configuration has more than are kept: the
	// guards cannot tell, and the plan says so.
	Truncated bool `json:"truncated,omitempty"`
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
		f := strings.Fields(l)
		if len(f) >= 6 && f[0] == "set" && f[1] == "firewall" && f[2] == "family" && f[4] == "filter" {
			if k := f[3] + " " + f[5]; !slices.Contains(out, k) {
				out = append(out, k)
			}
		}
	}
	return out
}

// attachOf reads, from the statements of the whole configuration, the ones
// that apply one of the filters (a word of the name after a keyword that
// applies a filter), the ones that may (the name as a word anywhere else, cut
// before it), and the other filters a unit applies beside one of them in the
// same direction (the unit's answer is theirs together).
func attachOf(got []stmt, names []string) (attach []string, may []Loose) {
	for _, x := range got {
		p := x.path
		switch {
		case len(p) == 0 || p[0] == "apply-groups" || p[0] == "apply-groups-except":
		case p[0] == "groups":
			// a group that defines an application: whether and where it
			// applies is the inheritance's to say, and the read shows what it
			// applied at the normal path; the definition is recorded as a
			// statement that may
			for _, n := range names {
				if follows(p, applyKeys, n) {
					may = addLoose(may, Loose{Name: n, Where: "set groups " + groupName(p) + " ..."})
				}
			}
		case p[0] != "firewall":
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
			}
		}
	}
	unitOf := func(p []string) string {
		if len(p) == 9 && p[0] == "interfaces" && p[2] == "unit" && p[4] == "family" && p[6] == "filter" {
			return strings.Join(p[:5], " ") + " " + strings.TrimSuffix(p[7], "-list")
		}
		return ""
	}
	var units []string
	for _, a := range attach {
		if u := unitOf(strings.Fields(a)[1:]); u != "" && !slices.Contains(units, u) {
			units = append(units, u)
		}
	}
	for _, x := range got {
		if u := unitOf(x.path); u != "" && slices.Contains(units, u) && !slices.Contains(attach, x.stem) {
			attach = append(attach, x.stem)
		}
	}
	return attach, may
}

func groupName(p []string) string {
	if len(p) >= 2 {
		return p[1]
	}
	return ""
}

// collectFirewallRefs reads, from the statements of the whole configuration,
// where the filters (each "<family> <name>") are applied and which prefix lists
// they read.
func collectFirewallRefs(got []stmt, filters []string) *FirewallRefs {
	if len(filters) == 0 {
		return nil
	}
	r := &FirewallRefs{Filters: slices.Clone(filters)}
	var names, lists []string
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
		for i, w := range x.path[:len(x.path)-1] {
			if slices.Contains(listRefKeys, w) && !slices.Contains(lists, x.path[i+1]) {
				lists = append(lists, x.path[i+1])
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
		}
	}
	r.Attach, r.MayAttach = attachOf(got, names)
	if len(r.Attach) > maxRefs || len(r.MayAttach) > maxRefs || len(r.Lists) > 4*maxRefs {
		r.Truncated = true
		r.Attach, r.MayAttach, r.Lists = nil, nil, nil
	}
	return r
}

// firewallAttachments are the places the filter is applied on the device, from
// the record: the statements that apply it, never those of another family's
// unit. The statements that may are the caller's to read (FirewallRefs).
func firewallAttachments(r *FirewallRefs, family, name string) []filtereval.Attachment {
	var out []filtereval.Attachment
	if r == nil {
		return nil
	}
	for _, at := range filtereval.Attachments(r.Attach, name) {
		if at.Family != "" && family != "any" && at.Family != family {
			continue // the unit's filter of another family has this name
		}
		out = append(out, at)
	}
	return out
}

// FirewallAttachments is firewallAttachments for the planner.
func FirewallAttachments(r *FirewallRefs, family, name string) []filtereval.Attachment {
	return firewallAttachments(r, family, name)
}

// MayApply are the recorded statements that only have the filter's name as a
// word, or a group that names it after a keyword that applies a filter.
func (r *FirewallRefs) MayApply(name string) []Loose {
	var out []Loose
	if r == nil {
		return nil
	}
	for _, l := range r.MayAttach {
		if l.Name == name {
			out = append(out, l)
		}
	}
	return out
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
		prefix := "set firewall family " + fam + " filter " + name + " "
		if !slices.ContainsFunc(have, func(l string) bool { return strings.HasPrefix(l, prefix) }) {
			continue // not on the device: the plan creates it
		}
		ats := firewallAttachments(r, fam, name)
		if len(ats) == 0 {
			if len(r.MayApply(name)) == 0 {
				out = append(out, "the filter "+name+" ("+fam+") is defined on this device and applied to no interface: it filters nothing "+
					"(tacctl never attaches a filter: that is manual and device specific)")
			}
			continue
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
		f := strings.Fields(l)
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
