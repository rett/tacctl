package plan

// The blocks-only selection (D342, 0.2.31): what a scope or device block
// states, and nothing else of what tacctl renders. It is made on the
// comparison, before any section is planned, so every guard, the joint
// lock-out judgement, the back-out, the allow-list and an apply's read-back
// work on exactly the statements that are typed, and none of them counts a
// line this selection leaves out (an added poller the structured settings
// would state, a client the removal's last-permit rule would have counted).
//
// What a block states, by section:
//
//   - system, policy-options and firewall (Junos) and system (IOS): the whole
//     section, every statement of it is a block's;
//   - snmp: the statements of the rendering that carry a block's mark
//     (devices.Section.Block), the devices' statements under an object a block
//     owns (the rows of the ownership table with Block set) and the entries a
//     block requires absent. The structured settings (tacctl's community and
//     client list, the v3 user, the location, contact and description) are
//     not;
//   - aaa, roles, mgmt-acl, netconf and breakglass: no block, never selected.
//
// The differences outside the selection are counted, never listed or planned:
// "blocks only: N other differences left".

import (
	"fmt"
	"slices"
	"strings"

	"github.com/rett/tacctl/internal/devconf"
	"github.com/rett/tacctl/internal/devices"
)

// BlockSections are the sections of a vendor family that a configuration
// block states (--blocks), in plan order; none for a family with no block.
func BlockSections(family string) []string {
	switch family {
	case devconf.FamilyJunos:
		return []string{devconf.SectionSNMP, devconf.SectionSystem, devconf.SectionPolicyOptions, devconf.SectionFirewall}
	case devconf.FamilyIOS:
		return []string{devconf.SectionSNMP, devconf.SectionSystem}
	}
	return nil
}

// BlocksSectionsWhy is the usage error of --section with --blocks, when no
// section named has a block.
func BlocksSectionsWhy(family string) string {
	return "--blocks selects the statements of the blocks, and none of the sections named has one (the sections with a block are " +
		strings.Join(BlockSections(family), ", ") + ")"
}

// narrowBlockSections is the sections a --blocks plan looks at: the sections
// with a block, narrowed by --section (nil Sections: all of them).
func narrowBlockSections(family string, sections []string) []string {
	all := BlockSections(family)
	if len(sections) == 0 {
		return all
	}
	return slices.DeleteFunc(slices.Clone(all), func(s string) bool { return !slices.Contains(sections, s) })
}

// isDifference reports whether a line of a comparison is a difference the way
// a diff counts it: a statement missing, extra (not the device's own, kept by
// rule) or out of order.
func isDifference(l devconf.DiffLine) bool {
	switch l.Op {
	case devconf.OpMissing, devconf.OpOrder:
		return true
	case devconf.OpExtra:
		return !l.Unmanaged
	}
	return false
}

func countDifferences(ls []devconf.DiffLine) int {
	n := 0
	for _, l := range ls {
		if isDifference(l) {
			n++
		}
	}
	return n
}

// SelectBlocks returns the comparison of the sections with a block, narrowed
// to the statements the blocks state, and the number of differences it leaves
// out (the other sections' and the structured statements of the snmp
// section's). The sections with no block are left out of the result.
//
// vendor is a vendor or a family; a WTI unit has no block.
func SelectBlocks(vendor string, expected []devices.Section, results []devconf.SectionResult, scope string) ([]devconf.SectionResult, int, error) {
	fam, err := devconf.Family(vendor)
	if err != nil {
		return nil, 0, fmt.Errorf("%w: %q", ErrUnsupported, vendor)
	}
	keep := BlockSections(fam)
	if len(keep) == 0 {
		return nil, 0, fmt.Errorf("%w: --blocks is for Junos and Cisco devices: a %s has no configuration block", ErrUsage, vendor)
	}
	var out []devconf.SectionResult
	other := 0
	for _, r := range results {
		switch {
		case r.Name == devconf.SectionBreakGlass:
			// the walkthrough's step: never planned, and not a difference of the plan
			continue
		case !slices.Contains(keep, r.Name):
			other += countDifferences(r.Lines)
			continue
		case r.Name == devconf.SectionSNMP:
			var dropped int
			r, dropped = selectSNMP(fam, expected, scope, r)
			other += dropped
		}
		out = append(out, r)
	}
	return out, other, nil
}

// selectSNMP keeps the block statements of the snmp comparison and counts the
// differences of the others.
func selectSNMP(fam string, expected []devices.Section, scope string, r devconf.SectionResult) (devconf.SectionResult, int) {
	var exp devices.Section
	for _, s := range expected {
		if s.Name == devconf.SectionSNMP {
			exp = s
		}
	}
	var block func(devconf.DiffLine) bool
	if fam == devconf.FamilyIOS {
		block = iosBlockLine(blockObjectsOfIOS(expected, scope))
	} else {
		block = junosBlockLine(exp)
	}
	kept := r
	kept.Lines = nil
	dropped := 0
	chosen := make([]bool, len(r.Lines))
	for i, l := range r.Lines {
		chosen[i] = block(l)
	}
	// A fact about the device that a guard needs is no one's difference to
	// leave out: a 'deactivate' of a statement a block states, or of a
	// hierarchy above it, says the statement is not live, and the planner
	// reads it from the comparison (it holds a client back, and warns).
	var paths [][]string
	for i, l := range r.Lines {
		if chosen[i] && !isDeactivate(l) {
			paths = append(paths, splitTokens(strings.TrimPrefix(stemOf(l), "set ")))
		}
	}
	for i, l := range r.Lines {
		if !chosen[i] && isDeactivate(l) {
			over := splitTokens(strings.TrimPrefix(stemOf(l), "deactivate "))
			chosen[i] = slices.ContainsFunc(paths, func(p []string) bool {
				return len(over) <= len(p) && slices.Equal(over, p[:len(over)])
			})
		}
	}
	for i, l := range r.Lines {
		if chosen[i] {
			kept.Lines = append(kept.Lines, l)
		} else if isDifference(l) {
			dropped++
		}
	}
	kept.NotVisible = 0
	for _, l := range kept.Lines {
		if l.Op == devconf.OpNotVisible {
			kept.NotVisible++
		}
	}
	kept.Unmanaged = 0
	for _, l := range kept.Lines {
		if l.Unmanaged {
			kept.Unmanaged++
		}
	}
	// the state of the statements kept: a section with a difference of a block
	// differs, one whose block statements are all there is ok (what the device
	// holds beside them is not this selection's). A device with no snmp
	// statement is missing only what a block states: with no difference of a
	// block it is ok too.
	missing := kept.State == devconf.StateMissing && countDifferences(kept.Lines) == 0
	if kept.State == devconf.StateDiffers || kept.State == devconf.StateOK || missing {
		kept.State = devconf.StateOK
		if countDifferences(kept.Lines) > 0 {
			kept.State = devconf.StateDiffers
		}
	}
	return kept, dropped
}

// isDeactivate reports whether a line of a Junos comparison is a statement the
// device holds deactivated.
func isDeactivate(l devconf.DiffLine) bool {
	return l.Op == devconf.OpExtra && strings.HasPrefix(stemOf(l), "deactivate ")
}

// junosBlockLine says whether a line of the snmp comparison of a Junos device
// is a block's. A statement the rendering has (missing, or a secret present)
// is a block's when the rendering marks it; one the device has and the
// rendering has not is a block's when it is under an object an owned row with
// Block set owns, or when the block requires it absent.
func junosBlockLine(exp devices.Section) func(devconf.DiffLine) bool {
	rows := junosRows(devconf.SectionSNMP, exp)
	byLabel, _ := devconf.CommunityLabels(devconf.FamilyJunos, exp.Lines)
	// the stems of the rendering's block lines
	marked := map[string]bool{}
	for i, line := range exp.Lines {
		if i >= len(exp.Block) || !exp.Block[i] {
			continue
		}
		secret := i < len(exp.Secret) && exp.Secret[i]
		stems, err := devconf.ElideIn(devconf.FamilyJunos, []string{line}, []bool{secret}, exp.Lines)
		if err != nil {
			continue
		}
		for _, s := range stems {
			marked[s] = true
		}
	}
	return func(l devconf.DiffLine) bool {
		if l.Required {
			return true
		}
		stem := stemOf(l)
		switch l.Op {
		case devconf.OpMissing, devconf.OpSame, devconf.OpNotVisible:
			return marked[stem]
		case devconf.OpExtra:
			rest := stem
			switch {
			case strings.HasPrefix(stem, "set "):
				rest = strings.TrimPrefix(stem, "set ")
			case strings.HasPrefix(stem, "deactivate "):
				rest = strings.TrimPrefix(stem, "deactivate ")
			}
			row, _ := rowFor(rows, splitTokens(rest), byLabel)
			return row != nil && row.Block
		}
		return false
	}
}

// iosBlockLine is the same for an IOS device: a statement is a block's when
// it is an object of the block (a community, an access list and its entries, a
// trap host, an 'enable traps' line, the trap source).
func iosBlockLine(b *blockObjects) func(devconf.DiffLine) bool {
	return func(l devconf.DiffLine) bool {
		if b == nil {
			return false
		}
		if l.Op == devconf.OpOrder {
			// "<list>: order differs ...": the access lists of the block
			for acl := range b.acl {
				if strings.Contains(l.Text, "ip access-list standard "+acl+":") {
					return true
				}
			}
			return false
		}
		kind, _ := b.iosKind(stemOf(l))
		return kind != ""
	}
}

// permitSNMPWarning is the warning of a --blocks plan whose management filter
// would change in the term that carries the SNMP clients: the term holds the
// clients of a block too, and is tacctl's own statement of the mgmt-acl
// section, which --blocks leaves.
const permitSNMPWarning = "the management filter's permit-snmp term would change (it carries the clients of the SNMP block too) and is not a block " +
	"statement, so --blocks leaves it as it is: a poller the block adds may be refused by it; plan it with --section mgmt-acl, without --blocks"

// snmpPermitTerm is the term of tacctl's own management filter that accepts
// udp port 161 from the SNMP clients (devices/juniper.go).
const snmpPermitTerm = " term permit-snmp "

// mgmtPermitSNMPChanges reports whether the device has tacctl's management
// filter (a term of it is on the device) and its comparison has a difference
// in the permit-snmp term. A device without the filter (its own filters on
// lo0, or none) has no such term to leave.
func mgmtPermitSNMPChanges(results []devconf.SectionResult) bool {
	onDevice := func(l devconf.DiffLine) bool {
		return (l.Op == devconf.OpSame || l.Op == devconf.OpExtra) && strings.HasPrefix(l.Text, "set firewall ") && strings.Contains(l.Text, " term ")
	}
	for _, r := range results {
		if r.Name != devconf.SectionMgmtACL || r.State == devconf.StateMissing || !slices.ContainsFunc(r.Lines, onDevice) {
			continue
		}
		for _, l := range r.Lines {
			if isDifference(l) && strings.Contains(l.Text, snmpPermitTerm) {
				return true
			}
		}
	}
	return false
}
