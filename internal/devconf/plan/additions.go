package plan

// The entries a policy-options block adds (0.2.31). A removal of an entry can
// cut a login off, and so can an addition, when a discard term or an 'except'
// reads the list: the lock-out guard judges both with the rest of the plan
// (joint.go). What stands here is what it needs to know first: an entry of a
// list whose readers cannot be told is not typed.

import (
	"slices"
	"strings"

	"github.com/rett/tacctl/internal/devconf"
	"github.com/rett/tacctl/internal/devconf/filtereval"
)

// additionHeldPrefix starts the Delta.Withheld entry of an entry that is not
// typed: the reason and the statement follow.
const additionHeldPrefix = "entry not typed ("

// guardAdditions returns the lines of sets whose lists' readers are known; the
// others are withheld with their reason in o. A record that did not look for
// them is planned from with a note to pull again, and not applied from (an
// apply plans from the read it made itself, which has them).
func (p *planner) guardAdditions(name string, sets []Line, o *secOut) []Line {
	if name != devconf.SectionPolicyOptions {
		return sets
	}
	return slices.DeleteFunc(slices.Clone(sets), func(l Line) bool {
		list, ok := listLinePath(l)
		if !ok {
			return false
		}
		why := ""
		switch {
		case p.cur.Refs.Reads(list):
			why = p.usesUntold(list)
		case p.opt.Apply:
			why = "the read of this device did not look for the firewall filters that read the prefix list " + list + ", so a lock-out cannot be ruled out"
		default:
			o.warnings = appendNew(o.warnings, "the pull of this device did not look for the firewall filters that read the prefix list "+list+
				", so whether the entries added to it can cut off a login was not checked: pull the device again (`tacctl device config pull "+p.deviceName()+"`)")
		}
		if why == "" {
			return false
		}
		o.withheld = append(o.withheld, additionHeldPrefix+why+"): "+l.Text)
		o.held = addHeld(o.held, listSubjectOf(l.Text), why, l.Shown())
		o.warnings = appendNew(o.warnings, "not added: '"+strings.TrimPrefix(l.Text, "set ")+"' would change what a firewall filter does, and "+why)
		return true
	})
}

// usesUntold is why what reads the list cannot be told from the record, so that
// no entry of it is added or removed ("" when it can).
func (p *planner) usesUntold(list string) string {
	refs := p.cur.Refs
	if refs.Truncated {
		return "the list " + list + " is used by more statements than a pull records, so a lock-out cannot be ruled out"
	}
	if why := p.unseen(devconf.HierarchyFirewall); why != "" {
		return "the firewall filters that read the prefix list " + list + " cannot be told (" + why + "), so a lock-out cannot be ruled out"
	}
	for _, u := range usesOf(refs, list) {
		t := splitTokens(u)
		if len(t) < 2 || t[1] != "firewall" {
			continue
		}
		if _, _, _, ok := filtereval.FilterOf(t[1:]); !ok {
			return "'" + strings.TrimPrefix(u, "set ") + "' reads the prefix list " + list + " and is no statement of a filter tacctl reads, so a lock-out cannot be ruled out"
		}
	}
	return ""
}
