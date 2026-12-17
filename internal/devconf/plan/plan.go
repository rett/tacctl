package plan

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/rett/tacctl/internal/devconf"
	"github.com/rett/tacctl/internal/devconf/filtereval"
	"github.com/rett/tacctl/internal/devices"
)

// Options are the inputs of Plan that are not the comparison.
type Options struct {
	// Sections limits the plan to the named sections (empty: every
	// plannable one). 'breakglass' is never plannable, and 'netconf' is
	// plannable only where the scope enables or disables the service
	// (D145); naming one that is not is ErrNeverEmitted.
	Sections []string
	// Secrets emits every secret statement of the planned sections by value
	// (D98); NoSecrets emits them with '<SECRET>' in place of the value.
	// Neither: a missing secret by value, a present or not-visible one not
	// at all.
	Secrets, NoSecrets bool
	// Writable, when not nil, names the sections the caller can commit; a
	// section it maps to false is skipped with the reason 'not writable'.
	Writable map[string]bool
	// Class is the caller's login class on a Junos device (nil: not known,
	// everything is planned). See ClassRule.
	Class *Class
	// From is the address the person is logged in from (--from), for the
	// management-filter check of D97; empty: not given.
	From string
	// Apply is set for the plan of an apply: its From is the address the
	// transport connects from, which it always knows, and the removals the
	// lock-out guard cannot check without it are not typed.
	Apply bool
	// SSHPort is the port the device is reached on (the registry's), for the
	// lock-out guard of the removals; 0 is 22.
	SSHPort int
	// Scope names the scope in the sensitivity line of the header.
	Scope string
	// MgmtMode is the scope's management filter mode for a Junos device
	// (devices.MgmtModeSSHOnly or devices.MgmtModeStrict), which the
	// rendering of the mgmt-acl section follows: the planner lists the
	// traffic a move to strict stops and what a move back accepts again, and
	// the lock-out check reads the strict filter's terms. Empty is ssh-only.
	MgmtMode string
	// Syntax is the Cisco device's configuration syntax, one of SyntaxIOS12
	// and SyntaxModern: the caller passes the device's one resolved
	// configuration syntax (D113: the setting, else the pull's version
	// line; never the ssh flag). It is ignored for Junos. For a Cisco plan
	// the empty string is refused (every section is skipped with
	// KindNotPlannable): a caller that forgets it must not get the
	// lock-out direction silently.
	Syntax string
	// Login are the vty and console login leaves of the pulled record, for
	// the IOS back-out (D106 (ii)). When empty they are read from the
	// extraction with LoginLeaves; when that does not know either, the aaa
	// section is refused with the pull command.
	Login []LoginLeaf
	// EnableSecret is the record's enable-secret presence note ("present",
	// "absent", or "" when not known), for the D106 (i) warning. When empty
	// the extraction's notes are read.
	EnableSecret string
	// Device is the device's name, used in the pull command of the refusal
	// texts ('tacctl device config pull <name>').
	Device string
	// PolicyGaps are the policy values the standard needs and the scope has
	// not set, each as the sentence the report carries as a warning
	// (devices.PolicyGaps, D119): the statement is left out of the rendering,
	// and nothing here is an irregularity of the device.
	PolicyGaps []string
	// RenderWarnings are sentences of the rendering the report carries as
	// warnings, whatever the device holds: the filters of a firewall block
	// left out because they are the management filter (devices.FirewallClash).
	RenderWarnings []string
	// Converge asks for the cleanup region (--converge, D111): the removals
	// of the extras the plan leaves, in a second region of their own
	// (Delta.Cleanup). The plan's own region is the same with or without it.
	Converge bool
	// BreakglassHeld, when not nil, says the server has been told not to
	// answer this device ('tacctl breakglass hold', D124): the report names
	// it before its items, since the check below cannot pass while it
	// stands, and the cover page marks the device. A pure input: the planner
	// never reads the record itself.
	BreakglassHeld *BreakglassHold
	// WTI are the facts of a WTI unit's plan that neither the rendering nor
	// the comparison say (ignored for any other vendor).
	WTI WTIFacts
	// RestorePoint asks for the restore point block of an IOS plan
	// (--restore-point, 0.2.7): see restore.go. nil: none. Any other vendor
	// refuses it (ErrUsage).
	RestorePoint *RestorePoint
	// Blocks plans the statements of the scope's and the device's
	// configuration blocks only (--blocks, D342): see blocksonly.go. What the
	// rendering states beside them is neither compared, planned, guarded nor
	// proved, and is counted as Delta.OtherDifferences. Not with Converge, not
	// for a WTI unit, and Sections must name a section with a block.
	Blocks bool
}

// BreakglassHold is what a plan says of a hold: when it was made, as the
// caller shows times, and by whom.
type BreakglassHold struct {
	Since, By string
}

// The configuration syntaxes of a Cisco plan (Options.Syntax).
const (
	// SyntaxIOS12 is the IOS 12.x rendering.
	SyntaxIOS12 = "ios12"
	// SyntaxModern is the IOS 15 and IOS-XE rendering.
	SyntaxModern = "modern"
)

// syntaxUnknownWhy is the reason a Cisco plan with no Options.Syntax gives.
func syntaxUnknownWhy(device string) string {
	name := device
	if name == "" {
		name = "<name>"
	}
	return "the configuration syntax of this device is not known: run `tacctl device config pull " + name +
		"` or `tacctl device ios-syntax " + name + " ios12|modern`"
}

// systemUnreadWhy is the reason a plan with a system block has no system
// section from a pull that predates the block.
func systemUnreadWhy(device string) string {
	name := device
	if name == "" {
		name = "<name>"
	}
	return "the system block of this scope is newer than the pull of this device, so its system settings were not read: run `tacctl device config pull " +
		name + "` to plan them"
}

// policyOptionsUnreadWhy is the same for the policy-options block.
func policyOptionsUnreadWhy(device string) string {
	name := device
	if name == "" {
		name = "<name>"
	}
	return "the policy-options block of this scope is newer than the pull of this device, so its prefix lists were not read: run `tacctl device config pull " +
		name + "` to plan them"
}

// firewallUnreadWhy is the same for the firewall block.
func firewallUnreadWhy(device string) string {
	name := device
	if name == "" {
		name = "<name>"
	}
	return "the firewall block of this scope is newer than the pull of this device, so its filters were not read: run `tacctl device config pull " +
		name + "` to plan them"
}

// noteListAdds records the prefix list entries a section's lines type: the
// firewall section reads the lists as they are after the plan.
func (p *planner) noteListAdds(lines []Line) {
	for _, l := range lines {
		if t := splitTokens(l.Text); l.Op == OpSet && len(t) == 5 && t[1] == "policy-options" && t[2] == "prefix-list" {
			if p.listAdds == nil {
				p.listAdds = map[string][]string{}
			}
			p.listAdds[t[3]] = append(p.listAdds[t[3]], t[4])
		}
	}
}

// UnreadListsWhy is the warning of a plan whose pull did not read some of the
// prefix lists the policy-options block names now.
func UnreadListsWhy(device string, lists []string) string {
	name := device
	if name == "" {
		name = "<name>"
	}
	pull := "run `tacctl device config pull " + name + "` to plan "
	if len(lists) == 1 {
		return "the prefix list " + lists[0] + " of the policy-options block was added after the pull of this device, so it was not read: " +
			"nothing of it is compared, planned or backed out; " + pull + "it"
	}
	return "the prefix lists " + strings.Join(lists, ", ") + " of the policy-options block were added after the pull of this device, so they were not read: " +
		"nothing of them is compared, planned or backed out; " + pull + "them"
}

// UnreadFiltersWhy is the warning of a plan whose pull did not look at some of
// the filters the firewall block names now.
func UnreadFiltersWhy(device string, filters []string) string {
	name := device
	if name == "" {
		name = "<name>"
	}
	var names []string
	for _, k := range filters {
		fam, f, _ := strings.Cut(k, " ")
		names = append(names, f+" ("+fam+")")
	}
	word, were := "filter", "was"
	if len(names) > 1 {
		word, were = "filters", "were"
	}
	pull := "run `tacctl device config pull " + name + "` to plan "
	return "the firewall " + word + " " + strings.Join(names, ", ") + " of the firewall block " + were + " added after the pull of this device, so " +
		"it was not read (a filter that was not read is not one the device lacks): nothing of it is compared, planned or backed out; " + pull + "it"
}

// HiddenWhy is the reason of a policy-options section whose pull was made by a
// login that could not see the hierarchy: the empty section it read says
// nothing of the device's lists, and a plan of it would type entries the
// device may hold and, backed out, delete them.
func HiddenWhy(device string) string {
	name := device
	if name == "" {
		name = "<name>"
	}
	return "the login of the pull of this device could not see the policy-options hierarchy (its class lacks routing-control), " +
		"so the section was read empty and the device may hold lists it was not shown: nothing of it is compared, planned or backed out; " +
		"run `tacctl device config pull " + name + "` as a login with routing-control to plan it"
}

// HierarchyDoubtWhy is the warning of a plan of a policy-options section that
// was read empty by a pull that cannot say whether its login could see the
// hierarchy.
func HierarchyDoubtWhy(device string) string {
	name := device
	if name == "" {
		name = "<name>"
	}
	return "the policy-options section of this device was read empty, and the pull cannot say whether its login could see the hierarchy " +
		"(a local account, or a class tacctl does not know): the device may hold lists of the block that were not shown, " +
		"so entries typed here may already be there and the back-out would delete them; " +
		"run `tacctl device config pull " + name + "` as a login with routing-control to be sure"
}

// unreadWhy is the reason of an optional section (system, policy-options) a
// pull predates.
func unreadWhy(section, device string) string {
	if section == devconf.SectionPolicyOptions {
		return policyOptionsUnreadWhy(device)
	}
	if section == devconf.SectionFirewall {
		return firewallUnreadWhy(device)
	}
	return systemUnreadWhy(device)
}

// PlanOrder is the order the sections go in a block (D95 for Junos, §4b for
// IOS).
//
// The system section (0.2.7, a scope with a system block) follows snmp and
// comes before mgmt-acl, which stays last; Plan leaves it out of a plan whose
// rendering has none. So does the Junos policy-options section (a scope with
// that block), which follows system.
func PlanOrder(family string) []string {
	if family == devconf.FamilyIOS {
		return []string{"aaa", "roles", "snmp", devconf.SectionSystem, "mgmt-acl"}
	}
	if family == devconf.FamilyWTI {
		// the unit's checklist goes page 25 first (it cannot lock anybody
		// out), then the AAA pages, and the IP tables paste last
		return []string{devconf.SectionSNMP, devconf.SectionAAA, devconf.SectionMgmtACL}
	}
	return []string{"roles", "aaa", "snmp", devconf.SectionSystem, devconf.SectionPolicyOptions, devconf.SectionFirewall, devconf.SectionNetconf, "mgmt-acl"}
}

// secOut is what one section's planner returns.
type secOut struct {
	lines        []Line
	kept         []Kept
	skipped      []Skip
	inherited    []string
	why          []string
	warnings     []string
	unattributed []string
	withheld     []string
	held         []Held
	// replaced counts statements the plan supersedes (set in place).
	presentSecrets, hiddenSecrets int
	// presentKinds are the kinds (secretWhat) of the secrets counted in
	// presentSecrets, in order of appearance.
	presentKinds []string
	// refused is set when the whole section is left out; refusedKind says
	// which kind of skip it is (default KindRefused).
	refused     string
	refusedKind string
	// partial describes a section planned in part (class limits).
	partial string
	// byHand are the steps to type by hand, outside any region, for a unit
	// that is refused (D117).
	byHand []string
}

// DECISION: Plan runs devconf.CompareAll itself from the extraction and the
// rendering (the signature of plan §5), so a caller cannot hand it a
// comparison that is not of these two inputs.
//
// DECISION: --secrets re-pushes every secret statement of every selected
// section that the caller's class sees, also when nothing else of the
// section differs (the way to rotate a key; presence is all the comparison
// can tell).
//
// Plan computes the delta of one device: expected is devices.Managed's
// result for it, current the extraction of the last pull (read with the
// expected sections, as devconf.Extract takes them), plain the extraction of
// the plain 'display set' view of the same pull (nil Sections: the record has
// none and the inheritance check is skipped, Delta.InheritanceChecked says
// so).
//
// The delta is computed from devconf.CompareAll's lines (the '-', '+' and
// '!' ones), not from any raw text. Only IOS planners read the extraction's
// ordered statements, for an access list's entry order.
func Plan(vendor string, expected []devices.Section, current, plain devconf.Extracted, opt Options) (Delta, error) {
	fam, err := devconf.Family(vendor)
	if err != nil {
		return Delta{}, fmt.Errorf("%w: %q", ErrUnsupported, vendor)
	}
	if fam == devconf.FamilyIOS && opt.Syntax != "" && opt.Syntax != SyntaxIOS12 && opt.Syntax != SyntaxModern {
		return Delta{}, fmt.Errorf("%w: unknown configuration syntax %q (ios12 or modern)", ErrUsage, opt.Syntax)
	}
	if opt.Secrets && opt.NoSecrets {
		return Delta{}, fmt.Errorf("%w: --secrets and --no-secrets exclude each other", ErrUsage)
	}
	for _, s := range opt.Sections {
		if slices.Contains(neverFor(expected), s) {
			if s == devconf.SectionNetconf {
				return Delta{}, fmt.Errorf("%w: netconf (it is planned only where the NETCONF setting enables or disables the service: tacctl scope netconf, tacctl device netconf)", ErrNeverEmitted)
			}
			return Delta{}, fmt.Errorf("%w: %s", ErrNeverEmitted, s)
		}
		if !slices.Contains(devconf.SectionNames, s) {
			return Delta{}, fmt.Errorf("%w: unknown section %q", ErrUsage, s)
		}
	}
	if opt.RestorePoint != nil {
		switch {
		case fam != devconf.FamilyIOS:
			return Delta{}, fmt.Errorf("%w: the restore point is for IOS and IOS-XE devices only", ErrUsage)
		case opt.RestorePoint.Validate() != "":
			return Delta{}, fmt.Errorf("%w: %s", ErrUsage, opt.RestorePoint.Validate())
		}
	}
	if opt.Blocks {
		switch {
		case len(BlockSections(fam)) == 0:
			return Delta{}, fmt.Errorf("%w: --blocks is for Junos and Cisco devices: a WTI unit has no configuration block", ErrUsage)
		case opt.Converge:
			return Delta{}, fmt.Errorf("%w: --blocks with --converge: the cleanup removes what the rendering does not state, and --blocks leaves the rendering's other statements alone", ErrUsage)
		case len(opt.Sections) > 0 && len(narrowBlockSections(fam, opt.Sections)) == 0:
			return Delta{}, fmt.Errorf("%w: %s", ErrUsage, BlocksSectionsWhy(fam))
		}
	}
	current.Vendor = fam
	if fam == devconf.FamilyWTI {
		// A unit has no statements to paste: its plan is a checklist of menu
		// steps and one IP tables block (wti.go).
		return planWTI(expected, current, opt)
	}
	results, err := devconf.CompareAll(expected, current)
	if err != nil {
		return Delta{}, err
	}
	// --blocks (D342): the statements of the blocks, chosen on the comparison
	// before anything is planned, so that no guard counts a statement the
	// selection leaves out
	selected, other := opt.Sections, 0
	var permitSNMPTerm bool
	if opt.Blocks {
		permitSNMPTerm = mgmtPermitSNMPChanges(results)
		if results, other, err = SelectBlocks(fam, expected, results, opt.Scope); err != nil {
			return Delta{}, err
		}
		selected = narrowBlockSections(fam, opt.Sections)
	}
	byName := map[string]devconf.SectionResult{}
	for _, r := range results {
		byName[r.Name] = r
	}

	d := Delta{Vendor: fam, Scope: opt.Scope, InheritanceChecked: len(plain.Sections) > 0, BreakglassHeld: opt.BreakglassHeld,
		origins: originsBySection(expected), BlocksOnly: opt.Blocks, OtherDifferences: other}
	if fam == devconf.FamilyIOS {
		d.Syntax = opt.Syntax
		if opt.RestorePoint != nil {
			rp := *opt.RestorePoint
			d.Restore = &rp
		}
	}
	// Only Junos has groups: an IOS plan has no inheritance to check.
	d.InheritanceChecked = d.InheritanceChecked && fam == devconf.FamilyJunos
	p := &planner{fam: fam, opt: opt, cur: current, plain: plain, checked: d.InheritanceChecked}
	p.exp = expected
	p.badSource = map[string]bool{}
	for _, r := range results {
		for _, l := range r.Lines {
			if l.Why != "" {
				p.badSource[r.Name+"|"+stemOf(l)] = true
			}
		}
	}
	if fam == devconf.FamilyJunos || fam == devconf.FamilyIOS {
		p.blk = blockObjectsOf(fam, expected, opt.Scope)
	}
	if fam == devconf.FamilyIOS {
		p.prepareIOS(byName)
	}

	for _, name := range PlanOrder(fam) {
		// the system section exists only where the rendering has one
		if name == devconf.SectionSystem && len(p.expected(name).Lines) == 0 && len(p.expected(name).Forbid) == 0 {
			continue
		}
		if name == devconf.SectionPolicyOptions && len(p.expected(name).Lines) == 0 && len(p.expected(name).Removals) == 0 {
			continue
		}
		// and the firewall section where the rendering has a firewall block
		if name == devconf.SectionFirewall && len(p.expected(name).Lines) == 0 {
			continue
		}
		// and the netconf section where the scope leaves the service alone
		if name == devconf.SectionNetconf && !netconfRendered(expected) {
			continue
		}
		r := byName[name]
		sp := SectionPlan{Name: name}
		// a system section the record has not read has its own words, below
		unread := (name == devconf.SectionSystem || name == devconf.SectionPolicyOptions || name == devconf.SectionFirewall) && r.State == devconf.StateNA
		for _, n := range r.Notes {
			if !slices.Contains(d.Notes, n) && !unread && n != devconf.NoteHiddenDoubt && (len(r.UnreadLists) == 0 || n != devconf.NoteUnreadLists(r.UnreadLists)) &&
				(len(r.UnreadFilters) == 0 || n != devconf.NoteUnreadFilters(r.UnreadFilters)) {
				d.Notes = append(d.Notes, n)
			}
		}
		if r.Doubt {
			d.HierarchyDoubt = true
			d.Warnings = appendNew(d.Warnings, HierarchyDoubtWhy(opt.Device))
		}
		if len(r.UnreadLists) > 0 {
			// the block names lists the pull did not read: the others are
			// planned as usual, these are named and left alone
			d.UnreadLists = slices.Clone(r.UnreadLists)
			d.Warnings = appendNew(d.Warnings, UnreadListsWhy(opt.Device, r.UnreadLists))
		}
		if len(r.UnreadFilters) > 0 {
			// the block names filters the pull did not look at: the others are
			// planned as usual, these are named and left alone
			d.UnreadFilters = slices.Clone(r.UnreadFilters)
			d.Warnings = appendNew(d.Warnings, UnreadFiltersWhy(opt.Device, r.UnreadFilters))
		}
		switch {
		case (len(opt.Sections) > 0 || opt.Blocks) && !slices.Contains(selected, name):
			sp.State = StateNotSelected
		case fam == devconf.FamilyIOS && opt.Syntax == "":
			// M9: the dialect is a fact the caller must give; without it
			// nothing is typed (the modern default would lock out an IOS
			// 12.x device).
			sp.State, sp.Why, sp.Kind = StateSkipped, syntaxUnknownWhy(opt.Device), KindNotPlannable
			d.Skipped = append(d.Skipped, Skip{name, KindNotPlannable, sp.Why})
			d.Warnings = appendNew(d.Warnings, sp.Why)
		case opt.Writable != nil && !opt.Writable[name]:
			sp.State, sp.Why, sp.Kind = StateSkipped, "not writable by the caller", KindNotWritable
			d.Skipped = append(d.Skipped, Skip{name, KindNotWritable, sp.Why})
		case unread:
			// the block is newer than the pull: nothing of the section was
			// read, and nothing is guessed
			sp.State, sp.Why, sp.Kind = StateSkipped, unreadWhy(name, opt.Device), KindNotPlannable
			if r.Hidden {
				sp.Why = HiddenWhy(opt.Device)
			}
			d.Skipped = append(d.Skipped, Skip{name, KindNotPlannable, sp.Why})
			d.Warnings = appendNew(d.Warnings, sp.Why)
		case r.State == devconf.StateNA:
			sp.State = StateNA
		// DECISION: a section whose every compared statement is a secret the
		// login could not read is "not visible" and left alone, unless
		// --secrets asks for the values to be pushed.
		case r.State == devconf.StateNotVisible && !opt.Secrets:
			sp.State = StateNotVisible
			sp.Why = "everything it compares is a secret the pull's login could not read"
			d.Counts.SecretsNotVisible += r.NotVisible
		default:
			var o secOut
			switch {
			case fam == devconf.FamilyIOS:
				o = p.iosSection(name, r)
			case name == devconf.SectionFirewall:
				o = p.firewallSection(r)
			default:
				o = p.junosSection(name, r)
			}
			if name == devconf.SectionPolicyOptions {
				p.noteListAdds(o.lines)
			}
			d.merge(&sp, o)
		}
		d.Sections = append(d.Sections, sp)
	}
	// the changes of the policy-options and firewall sections together: what a
	// section's own guard cannot see of the others
	p.jointGuard(&d)
	// what can be said only of the lines the guards left
	p.settleReplaced(&d)
	p.settleLastClients(&d)
	// an SNMP client and a filter on lo0 or a management port that may turn
	// the poller away after the plan (D342, pollers.go): a warning, nothing
	// held, with or without --blocks
	d.Warnings = appendNew(d.Warnings, p.pollerWarnings(&d)...)
	// the management filter's permit-snmp term that --blocks leaves (D342):
	// said only when the plan types something of SNMP
	if permitSNMPTerm && slices.ContainsFunc(d.Lines, func(l Line) bool {
		return l.Section == devconf.SectionSNMP && (l.Op == OpSet || l.Op == OpDelete)
	}) {
		d.Warnings = appendNew(d.Warnings, permitSNMPWarning)
	}
	// The system block's NTP key lines have not been run on a device (its
	// other lines and the SNMP block's were pasted and read back on IOS 12.4,
	// 15.6 and IOS-XE 16.7): the report says so where the block has them.
	if fam == devconf.FamilyIOS && iosHasNTPKeyLines(p.expected(devconf.SectionSystem).Lines) {
		d.Notes = appendNew(d.Notes, iosSystemNote(opt.Scope))
	}
	for _, n := range neverFor(expected) {
		d.Sections = append(d.Sections, SectionPlan{Name: n, State: StateNever})
	}
	// D118: the lines that use the lists (the console's and the vty lines'
	// login method) come after roles, snmp and mgmt-acl, and (HIGH 5) command
	// authorization goes last in the whole block.
	var early, leaves, late []Line
	for _, l := range d.Lines {
		switch {
		case lateAAA(l):
			l.Late = true
			late = append(late, l)
		case isLoginLeafLine(l):
			l.Leaf = true
			leaves = append(leaves, l)
		default:
			early = append(early, l)
		}
	}
	// The console first, then the vty ranges by their first line.
	slices.SortStableFunc(leaves, func(a, b Line) int { return leafOrder(a) - leafOrder(b) })
	d.Lines = slices.Concat(early, leaves, late)
	if len(late) > 0 {
		d.Warnings = append(d.Warnings, "the block switches command authorization on ('aaa authorization commands', 'config-commands') with its last lines: from then on every command is authorized by the server, so paste it as a user the server knows (or with local first), and keep the second terminal for the back-out")
	}
	// The comparison's note about a missing enable secret and the plan's own
	// warning say the same: the warning (which says what to do) stands.
	if slices.ContainsFunc(d.Warnings, func(w string) bool { return strings.HasPrefix(w, "the device has no enable secret") }) {
		d.Notes = slices.DeleteFunc(d.Notes, func(n string) bool { return strings.HasPrefix(n, "no enable secret on the device") })
	}
	for _, g := range opt.PolicyGaps {
		d.Warnings = appendNew(d.Warnings, g)
	}
	for _, g := range opt.RenderWarnings {
		d.Warnings = appendNew(d.Warnings, g)
	}
	p.finish(&d)

	// The report: the extras with their removal lines, the items in plain
	// words with the region lines that fix them (D110, D111).
	p.buildExtras(&d)
	p.buildItems(&d, byName)
	if fam == devconf.FamilyJunos && !d.Empty() {
		d.Backout = p.junosBackout(d)
	}
	if !d.Empty() {
		lineNo := map[int]int{}
		for n, rl := range RegionLines(d, Header{}, Wrapper{}) {
			if rl.Line >= 0 {
				lineNo[rl.Line] = n + 1
			}
		}
		for i := range d.Items {
			if !d.Items[i].Fixed {
				continue
			}
			var ns []int
			for _, li := range d.Items[i].Lines {
				if n, ok := lineNo[li]; ok {
					ns = append(ns, n)
				}
			}
			d.Items[i].Action = "Fixed by region " + lineNumbers(ns) + "."
		}
	}

	// --converge: the cleanup region (D111), from the extras above.
	if opt.Converge {
		p.buildCleanup(&d)
	}

	// the 'archive config' form of the restore point has not been run on a
	// device: the report says so, once, when the output has the block
	if d.restoreShown() {
		if n := restoreNoteFor(d.Restore); n != "" {
			d.Notes = appendNew(d.Notes, n)
		}
	}

	// Defensive: nothing on the never list may be in the block.
	for _, l := range slices.Concat(d.Lines, d.Cleanup.Lines) {
		if id, bad := neverMatch(fam, l); bad {
			return Delta{}, fmt.Errorf("plan: internal error: %q is on the never-emitted list (%s)", l.Shown(), id)
		}
	}
	return d, nil
}

// merge folds one section's output into the delta.
func (d *Delta) merge(sp *SectionPlan, o secOut) {
	sp.Why = strings.Join(o.why, "; ")
	d.Warnings = appendNew(d.Warnings, o.warnings...)
	d.Unattributed = appendNew(d.Unattributed, o.unattributed...)
	d.Withheld = appendNew(d.Withheld, o.withheld...)
	for _, h := range o.held {
		for _, st := range h.Statements {
			d.Held = addHeld(d.Held, h.Subject, h.Why, st)
		}
	}
	d.Inherited = appendNew(d.Inherited, o.inherited...)
	// the steps repeat lines on purpose ('exit' ends each submode): kept as given
	d.ByHand = append(d.ByHand, o.byHand...)
	d.Skipped = append(d.Skipped, o.skipped...)
	switch {
	case o.refused != "":
		kind := o.refusedKind
		if kind == "" {
			kind = KindRefused
		}
		sp.State, sp.Why, sp.Kind = StateSkipped, o.refused, kind
		d.Skipped = append(d.Skipped, Skip{sp.Name, kind, o.refused})
		d.Kept = append(d.Kept, o.kept...)
		return
	case len(o.lines) > 0:
		sp.State = StatePlanned
	default:
		sp.State = StateNoChange
		sp.Why = ""
	}
	sp.Statements = len(o.lines)
	if d.Vendor == devconf.FamilyIOS {
		sp.Statements = pastedLines(o.lines)
	}
	for i := range o.lines {
		o.lines[i].Section = sp.Name
	}
	d.Lines = append(d.Lines, o.lines...)
	d.Kept = append(d.Kept, o.kept...)
	d.Counts.SecretsPresent += o.presentSecrets
	d.Counts.addKinds(o.presentKinds...)
	d.Counts.SecretsNotVisible += o.hiddenSecrets
	if o.partial != "" {
		sp.Why = strings.TrimPrefix(sp.Why+"; "+o.partial, "; ")
	}
}

func appendNew(dst []string, add ...string) []string {
	for _, a := range add {
		if !slices.Contains(dst, a) {
			dst = append(dst, a)
		}
	}
	return dst
}

// planner holds what one Plan call shares between its section planners.
type planner struct {
	fam     string
	opt     Options
	exp     []devices.Section
	cur     devconf.Extracted
	plain   devconf.Extracted
	checked bool
	// noLocal is set when the IOS guards found no local user at privilege
	// 15 (the report gets an ACCESS item of its own).
	noLocal bool
	// ios holds the IOS-only state.
	ios *iosState
	// blk are the objects of the rendering that a configuration block put
	// there (nil: none), for the report's words.
	blk *blockObjects
	// badSource are the statements (section|text) that are the source of the
	// AAA client and name nothing the device holds (D314).
	badSource map[string]bool
	// removalWhy says, per required-absent statement (section|stem), why the
	// plan does not take it away on this device.
	removalWhy map[string]string
	// listAdds are the entries the plan types into prefix lists, by list (the
	// policy-options section is planned before the firewall section, which
	// reads them).
	listAdds map[string][]string
	// fwOld are the counters and policers of the device's terms that a line
	// of the firewall section replaces.
	fwOld []string
}

func (p *planner) expected(name string) devices.Section {
	for _, s := range p.exp {
		if s.Name == name {
			return s
		}
	}
	return devices.Section{Name: name}
}

// inPlain reports whether a statement (compared form) of a section is in the
// plain view too, that is not inherited from a group.
func (p *planner) inPlain(section, stem string) bool {
	if !p.checked {
		return true
	}
	return slices.Contains(p.plain.Sections[section].Lines, stem)
}

// finish computes the counts and the header facts that need every section.
func (p *planner) finish(d *Delta) {
	for _, l := range d.Lines {
		switch l.Op {
		case OpSet:
			d.Counts.Set++
		case OpDelete:
			d.Counts.Delete++
		case OpInsert:
			d.Counts.Insert++
		case OpLine:
			d.Counts.Line++
		case OpNo:
			d.Counts.No++
		}
		if l.Secret {
			if l.HasValue {
				d.Counts.SecretsByValue++
			} else if strings.Contains(l.Text, "<SECRET>") {
				// a secret statement deleted by name holds no value and is
				// no placeholder
				d.Counts.Placeholders++
			}
		}
	}
	d.Counts.Kept = len(d.Kept)
	if p.opt.Class != nil {
		d.Class = p.opt.Class.Name
	}
	for _, l := range d.Lines {
		if l.Section == "aaa" && l.Op == OpLine && l.Text == "aaa new-model" && len(l.Context) == 0 {
			d.AddsAAA = true
		}
	}
	if d.AddsAAA && p.ios != nil {
		d.Login = p.ios.login
	}
	kinds := []string{}
	for _, l := range d.Lines {
		if l.Secret && l.HasValue {
			if k := secretKind(d.Vendor, l); k != "" && !slices.Contains(kinds, k) {
				kinds = append(kinds, k)
			}
		}
	}
	d.SecretKinds = kinds
}

// secretKind names what a secret line holds, for the sensitivity line.
func secretKind(family string, l Line) string {
	t := l.Elided
	if t == "" {
		t = l.Text
	}
	switch {
	case strings.Contains(t, "tacplus-server"), strings.HasPrefix(t, "tacacs-server host"), containsCtx(l, "tacacs server"):
		if family == devconf.FamilyIOS {
			return "TACACS+ KEY"
		}
		return "TACACS+ SECRET"
	case strings.Contains(t, "radius-server"), containsCtx(l, "radius server"):
		if family == devconf.FamilyIOS {
			return "RADIUS KEY"
		}
		return "RADIUS SECRET"
	case strings.Contains(t, "snmp community"), strings.Contains(t, "snmp-server community"), strings.Contains(t, "snmp trap-group"), strings.Contains(t, "snmp-server host"):
		return "SNMP COMMUNITY"
	case strings.Contains(t, "snmp v3"), strings.Contains(t, "snmp-server user"):
		return "SNMPv3 USER PASSWORDS"
	case strings.Contains(t, "ntp authentication-key"):
		return "NTP KEY"
	}
	return "SECRET"
}

func containsCtx(l Line, prefix string) bool {
	for _, c := range l.Context {
		if strings.HasPrefix(c, prefix) {
			return true
		}
	}
	return false
}

// --- shared statement helpers --------------------------------------------------------

// the notes Compare appends to a secret statement's stem.
const (
	noteSuffixPresent    = " (present, not compared)"
	noteSuffixAbsent     = " (not present)"
	noteSuffixNotVisible = " (not visible to this login)"
	noteSuffixRequired   = " (required absent)"
)

// stemOf returns a comparison line's statement without its note.
func stemOf(l devconf.DiffLine) string {
	t := l.Text
	if l.Required {
		// a statement the rendering requires to be absent: the stem is the
		// statement itself
		t = strings.TrimSuffix(t, noteSuffixRequired)
	}
	if !l.Secret {
		return t
	}
	for _, s := range []string{noteSuffixPresent, noteSuffixAbsent, noteSuffixNotVisible} {
		if r, ok := strings.CutSuffix(t, s); ok {
			return r
		}
	}
	return t
}

// secretMark is the elided value in a stem.
const secretMark = "<secret>"

// isMark reports a word that stands for a secret in a stem: the mark, or a
// community's label ('<secret:1>', '<other:2>').
func isMark(w string) bool { return w == secretMark || devconf.IsLabel(w) }

// reMarks finds the marks of a stem's text.
var reMarks = regexp.MustCompile(`<secret>|<(?:secret|other):[1-9][0-9]*>`)

// shownSecret is a secret statement's stem with the value's place marked.
func shownSecret(stem string) string {
	if reMarks.MatchString(stem) {
		return stem
	}
	return stem + " " + secretMark
}

// placeholderOf is shownSecret with the --no-secrets placeholder.
func placeholderOf(stem string) string {
	return reMarks.ReplaceAllString(shownSecret(stem), "<SECRET>")
}

// splitTokens splits a statement into words; double and single quotes group
// and are dropped. A word is as the device prints it: inside double quotes a
// backslash and the character after it stay together (so '\"' does not end
// the quote and a login message's '\n' stays a '\n'), and quoteTok writes
// the word back the same way.
func splitTokens(s string) []string { return filtereval.Words(s) }

// quoteTok writes a path token back the way a Junos statement has it: bare
// unless it holds a blank, a quote or a character Junos reads as structure.
// A token is in the form splitTokens gives (escapes as printed), so an escape
// in it stays, and a quote that is not escaped is.
func quoteTok(t string) string {
	if t == "" || strings.ContainsAny(t, " \t\"'\\;[]{}") {
		var b strings.Builder
		b.WriteByte('"')
		for i := 0; i < len(t); i++ {
			switch c := t[i]; {
			case c == '\\' && i+1 < len(t):
				b.WriteByte(c)
				i++
				b.WriteByte(t[i])
			case c == '\\':
				b.WriteString(`\\`)
			case c == '"':
				b.WriteString(`\"`)
			default:
				b.WriteByte(c)
			}
		}
		b.WriteByte('"')
		return b.String()
	}
	return t
}

func joinTokens(ts []string) string {
	parts := make([]string, len(ts))
	for i, t := range ts {
		parts[i] = quoteTok(t)
	}
	return strings.Join(parts, " ")
}
