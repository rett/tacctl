package cli

// --blocks of 'device config diff', 'plan' and 'apply' (D342, 0.2.31): the
// statements of the scope's and the device's configuration blocks, and nothing
// else of what tacctl renders. The selection itself is the planner's
// (plan.SelectBlocks); this file holds the words and the checks the three
// verbs share.

import (
	"slices"
	"strings"

	"github.com/rett/tacctl/internal/devconf"
	"github.com/rett/tacctl/internal/devconf/plan"
	"github.com/rett/tacctl/internal/devreg"
)

// blockSections are the sections some vendor's block states, in plan order.
var blockSections = []string{devconf.SectionSNMP, devconf.SectionSystem, devconf.SectionPolicyOptions, devconf.SectionFirewall}

// blocksSectionsWhy is the usage error of --section with --blocks when no
// section named has a block.
func blocksSectionsWhy() string {
	return "--blocks selects the statements of the blocks, and none of the sections named by --section has one (the sections with a block are " +
		strings.Join(blockSections, ", ") + "). Name one of them, or leave --section out."
}

// refuseBlocksForUnits is the argument-time refusal of --blocks for a
// selection that holds a WTI unit: a unit has no configuration block.
func (inv *invocation) refuseBlocksForUnits(entries []devreg.Entry, usage string) error {
	var units []string
	for _, e := range entries {
		if e.Vendor == "wti" {
			units = append(units, e.Name)
		}
	}
	if len(units) == 0 {
		return nil
	}
	return inv.argErr("--blocks: a WTI unit ("+strings.Join(units, ", ")+") has no configuration block. Name the other devices, or leave --blocks out.", usage)
}

// blocksOnlyWords is how a line says what a --blocks run left: "blocks only:
// N other differences left", "" when there is none.
func blocksOnlyWords(blocksOnly bool, other int) string {
	if !blocksOnly || other == 0 {
		return ""
	}
	return plan.OtherLeftWords(other)
}

// stalenessBlocks is the staleness of a device for --differs with --blocks: it
// differs when the statements of its blocks differ from what tacctl renders,
// and a block the pull did not read whole is not one known to be right: a
// section, a list or a filter the block names and the pull did not read (or
// could not see) keeps the device selected, as differs, until a pull reads
// it. The states that say nothing of a comparison are the same as
// staleness's.
func (inv *invocation) stalenessBlocks(st devconf.Staleness, rec *devconf.Record, store devconf.Store, render *managedRender, e devreg.Entry) devconf.Staleness {
	if st != devconf.StaleDiffers && st != devconf.StaleOK {
		return st
	}
	stored := render.stored(store, e)
	expected, err := render.Expected(e)
	if stored == nil || err != nil || rec == nil {
		return st
	}
	results, err := devconf.CompareAll(expected, rec.Extracted(stored))
	if err != nil {
		return st
	}
	kept, _, err := plan.SelectBlocks(e.Vendor, expected, results, e.Scope)
	if err != nil {
		return st
	}
	for _, r := range kept {
		if r.State == devconf.StateDiffers || r.State == devconf.StateMissing || blockUnread(r) {
			return devconf.StaleDiffers
		}
	}
	return devconf.StaleOK
}

// blockUnread reports whether a section of a block holds what the pull did not
// read: the section itself (the record has none of it), a list or a filter
// the block names now, or a policy-options hierarchy its login could not see.
func blockUnread(r devconf.SectionResult) bool {
	if len(r.UnreadLists) > 0 || len(r.UnreadFilters) > 0 || r.Hidden {
		return true
	}
	return r.State == devconf.StateNA && slices.Contains(r.Notes, devconf.NoteUnread(r.Name))
}

// sectionsHaveBlock reports whether any of the named sections has a block.
func sectionsHaveBlock(sections []string) bool {
	return slices.ContainsFunc(sections, func(s string) bool { return slices.Contains(blockSections, s) })
}

// blocksOnlyAfter is ", blocks only" after a list of sections that a kept
// back-out covers for a plan of the blocks only.
func blocksOnlyAfter(blocks bool) string {
	if blocks {
		return ", blocks only"
	}
	return ""
}
