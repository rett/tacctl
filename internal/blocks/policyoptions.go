package blocks

// The Junos policy-options block: the prefix lists of a scope's devices, one
// 'set' statement per line, '#' comment lines and blank lines:
//
//	set policy-options prefix-list <name> <prefix>
//	absent policy-options prefix-list <name> <prefix>
//	delete policy-options prefix-list <name> [<prefix>]
//
// The prefix is an IPv4 or IPv6 network with its prefix length written out
// (192.0.2.50/32 for one host), in the canonical text the device prints, with
// no host bits set.
//
// The block is additive only, as the system block's lists are: every entry is
// set when the device lacks it, and what the device holds besides (the other
// entries of a list, every other list, every other statement of
// policy-options) is its own and is never touched. A 'delete policy-options
// prefix-list <name> [<prefix>]' line says "not managed on this device": it
// is kept (PolicyNotManaged), never rendered, and in a more specific layer it
// takes the less specific layers' list, or entry, out of the resolved block.
// A block that states an entry and deletes the same entry contradicts itself
// (an error), and so does a scope's or a default's that states a list and
// deletes the whole list; a device's whole-list delete beside its own entries
// of the list is the way to leave the scope's entries of it out.
//
// An 'absent policy-options prefix-list <name> <prefix>' line asks for one
// entry to be removed from every device that has it (D337): exactly that
// entry, never a list (other configuration may refer to it) and never a
// shorter or longer prefix than the one named. Nothing is removed that no
// line names. A block that states an entry and requires the same entry
// absent contradicts itself (an error); across layers the device's own wins
// both ways (a device's 'set' keeps what the scope retires, a device's
// 'absent' takes the scope's entry out for that device), and a 'delete' of a
// less specific layer's entry takes its 'absent' line out too.
//
// Nothing in the block is secret: Shown and the findings print it as it is.
//
// Everything here is a pure function of text.

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// MaxPrefixListName is the longest name of a prefix list the block takes
// (conservative: a name Junos accepts that is longer is refused here).
const MaxPrefixListName = 64

// rePrefixListName is a prefix list's name: letters, digits, '-', '_' and
// '.', one to MaxPrefixListName of them.
var rePrefixListName = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// PrefixEntry is one prefix of a list. Line is where the block states it (0
// when it was not read from text).
type PrefixEntry struct {
	Prefix netip.Prefix
	Line   int
}

// PrefixList is one list of the block: its name and its entries in the order
// of their statements.
type PrefixList struct {
	Name    string
	Entries []PrefixEntry
	// Line is the line of the list's first statement.
	Line int
}

// PolicyAbsent is one 'absent policy-options prefix-list <list> <prefix>'
// line: the entry the block requires to be absent.
type PolicyAbsent struct {
	Line   int
	List   string
	Prefix netip.Prefix
}

// PolicyNotManaged is one 'delete policy-options prefix-list ...' line: the
// list, or one entry of it (Prefix not empty), is not managed on this
// device.
type PolicyNotManaged struct {
	Line   int
	List   string
	Prefix string
}

// PolicyOptionsBlock is a parsed policy-options block. The lists are in the
// order of their first statement.
type PolicyOptionsBlock struct {
	Lists      []PrefixList
	Absent     []PolicyAbsent
	NotManaged []PolicyNotManaged
}

// Empty reports a block with no statement, no absent line and no delete line.
func (b *PolicyOptionsBlock) Empty() bool {
	return b == nil || len(b.Lists)+len(b.Absent)+len(b.NotManaged) == 0
}

// List is the list of the name, nil when the block has none.
func (b *PolicyOptionsBlock) List(name string) *PrefixList {
	if b == nil {
		return nil
	}
	for i := range b.Lists {
		if b.Lists[i].Name == name {
			return &b.Lists[i]
		}
	}
	return nil
}

// ListNames are the names of the block's lists, in order.
func (b *PolicyOptionsBlock) ListNames() []string {
	if b == nil {
		return nil
	}
	out := make([]string, len(b.Lists))
	for i, l := range b.Lists {
		out[i] = l.Name
	}
	return out
}

// takes is what the block takes, for the text of a refusal.
const policyOptionsTakes = "a policy-options block takes 'set policy-options prefix-list <name> <prefix>', 'absent policy-options prefix-list <name> <prefix>' and 'delete policy-options prefix-list <name> [<prefix>]' only (any other policy-options statement, a policy-statement, a community, an as-path, is the device's own)"

// --- parsing ----------------------------------------------------------------

type poParser struct {
	b        *PolicyOptionsBlock
	findings []Finding
	line     int
}

func (p *poParser) errf(format string, a ...any) {
	p.findings = append(p.findings, Finding{p.line, SevError, fmt.Sprintf(format, a...)})
}

func (p *poParser) note(format string, a ...any) {
	p.findings = append(p.findings, Finding{p.line, SevNote, fmt.Sprintf(format, a...)})
}

// ParsePolicyOptions reads a block's text: its statements, and a finding
// (line number, severity, text) for everything that is off the grammar. A
// block with an error finding is partial and must not be used. Findings are
// in line order.
func ParsePolicyOptions(text string) (*PolicyOptionsBlock, []Finding) {
	p := &poParser{b: &PolicyOptionsBlock{}}
	lines := strings.Split(text, "\n")
	if n := len(lines); n > 0 && lines[n-1] == "" {
		lines = lines[:n-1]
	}
	for i, raw := range lines {
		p.line = i + 1
		p.parseLine(raw)
	}
	return p.b, p.findings
}

func (p *poParser) parseLine(raw string) {
	problem, comment := sysLineProblem(raw)
	if problem != "" {
		p.errf("%s", problem)
		return
	}
	if comment || strings.TrimSpace(raw) == "" {
		return
	}
	if strings.ContainsAny(raw, `"'`) {
		p.errf("a quote is not accepted in a policy-options statement (a prefix list name and a prefix are plain words)")
		return
	}
	f := strings.Fields(raw)
	switch f[0] {
	case "set":
		p.set(f[1:])
	case "absent":
		p.absent(f[1:])
	case "delete":
		p.del(f[1:])
	default:
		p.errf("a block holds 'set', 'absent' and 'delete' statements only (word 1)")
	}
}

// prefixListHead checks the words 'policy-options prefix-list <name>' that
// 'set' and 'delete' share and returns the name and the words after it.
func (p *poParser) prefixListHead(verb string, t []string) (string, []string, bool) {
	if len(t) == 0 || t[0] != "policy-options" {
		p.errf("only '%s policy-options ...' statements are accepted in a policy-options block (word 2)", verb)
		return "", nil, false
	}
	if len(t) < 2 || t[1] != "prefix-list" {
		p.errf("%s (word 3)", policyOptionsTakes)
		return "", nil, false
	}
	if len(t) < 3 {
		p.errf("'%s policy-options prefix-list' needs the name of a list (word 4)", verb)
		return "", nil, false
	}
	if why := prefixListNameProblem(t[2]); why != "" {
		p.errf("the list name %s (word 4)", why)
		return "", nil, false
	}
	return t[2], t[3:], true
}

// prefixListNameProblem is why s is not the name of a prefix list ("" when
// it is).
func prefixListNameProblem(s string) string {
	switch {
	case placeholder(s):
		return placeholderWhy
	case !rePrefixListName.MatchString(s):
		return fmt.Sprintf("is not a name this block takes (letters, digits, '-', '_' and '.', 1 to %d characters)", MaxPrefixListName)
	}
	return ""
}

// prefixEntryProblem parses the prefix of an entry: parsePrefix's rules, and
// not a prefix that matches every address.
func prefixEntryProblem(s string) (netip.Prefix, string) {
	if placeholder(s) {
		return netip.Prefix{}, placeholderWhy
	}
	pfx, why := parsePrefix(s)
	switch {
	case why != "":
		return netip.Prefix{}, why
	case pfx.Bits() == 0:
		return netip.Prefix{}, "matches every address (a /0 is refused: a list that holds it permits, or denies, everything)"
	}
	return pfx, ""
}

func (p *poParser) set(t []string) {
	name, rest, ok := p.prefixListHead("set", t)
	if !ok {
		return
	}
	switch len(rest) {
	case 0:
		p.errf("'set policy-options prefix-list %s' needs a prefix (word 5): 192.0.2.50/32 for one host", name)
		return
	case 1:
	default:
		p.errf("a prefix-list statement takes one prefix: one line for each entry (word 6)")
		return
	}
	pfx, why := prefixEntryProblem(rest[0])
	if why != "" {
		p.errf("the prefix %s (word 5)", why)
		return
	}
	l := p.b.List(name)
	if l == nil {
		p.b.Lists = append(p.b.Lists, PrefixList{Name: name, Line: p.line})
		l = &p.b.Lists[len(p.b.Lists)-1]
	}
	if i := slices.IndexFunc(l.Entries, func(e PrefixEntry) bool { return e.Prefix == pfx }); i >= 0 {
		p.note("the prefix is stated twice in list %s (line %d): once is enough", name, l.Entries[i].Line)
		return
	}
	l.Entries = append(l.Entries, PrefixEntry{Prefix: pfx, Line: p.line})
}

// absent reads 'absent policy-options prefix-list <name> <prefix>' (the words
// after 'absent'): exactly one entry. A whole list is never removed by a line
// of a block.
func (p *poParser) absent(t []string) {
	name, rest, ok := p.prefixListHead("absent", t)
	if !ok {
		return
	}
	switch len(rest) {
	case 0:
		p.errf("'absent policy-options prefix-list %s' needs the prefix of the entry (word 5): an absent line removes one entry, never a whole list "+
			"(other configuration may refer to the list: delete it by hand)", name)
		return
	case 1:
	default:
		p.errf("an absent line takes one prefix: one line for each entry (word 6)")
		return
	}
	pfx, why := prefixEntryProblem(rest[0])
	if why != "" {
		p.errf("the prefix %s (word 5)", why)
		return
	}
	if i := slices.IndexFunc(p.b.Absent, func(a PolicyAbsent) bool { return a.List == name && a.Prefix == pfx }); i >= 0 {
		p.errf("'absent policy-options prefix-list %s %s' is stated twice (line %d)", name, pfx, p.b.Absent[i].Line)
		return
	}
	p.b.Absent = append(p.b.Absent, PolicyAbsent{Line: p.line, List: name, Prefix: pfx})
}

func (p *poParser) del(t []string) {
	name, rest, ok := p.prefixListHead("delete", t)
	if !ok {
		return
	}
	d := PolicyNotManaged{Line: p.line, List: name}
	switch len(rest) {
	case 0:
	case 1:
		pfx, why := prefixEntryProblem(rest[0])
		if why != "" {
			p.errf("the prefix %s (word 5)", why)
			return
		}
		d.Prefix = pfx.String()
	default:
		p.errf("'delete policy-options prefix-list <name>' takes a prefix or nothing (word 6)")
		return
	}
	p.b.NotManaged = append(p.b.NotManaged, d)
}

// --- checking ---------------------------------------------------------------

// CheckPolicyOptions is what a parsed block has to answer for. The errors,
// beyond the grammar's, are a block that states an entry and also un-manages
// that entry, and, but in a device's own block, one that states a list and
// also un-manages the whole list (at a device the delete line leaves the
// scope's entries of the list out and the block's own are used: a note); the
// other notes are the delete lines.
// Nothing in the block is a secret, so a finding names a list and a prefix as
// they are.
func CheckPolicyOptions(b *PolicyOptionsBlock, layer Layer) []Finding {
	var out []Finding
	add := func(line int, format string, a ...any) {
		out = append(out, Finding{line, SevNote, fmt.Sprintf(format, a...)})
	}
	for _, d := range b.NotManaged {
		what := "list " + d.List
		if d.Prefix != "" {
			what = d.Prefix + " of list " + d.List
		}
		l := b.List(d.List)
		switch {
		case l == nil:
			add(d.Line, "a delete line: %s is not managed on this device; it is kept and never rendered", what)
		case d.Prefix != "" && slices.ContainsFunc(l.Entries, func(e PrefixEntry) bool { return e.Prefix.String() == d.Prefix }):
			// one statement stating what another un-manages: the plan types
			// the entry all the same
			out = append(out, Finding{d.Line, SevError, "the block states " + what + " and un-manages it: " +
				"drop the set line to leave the entry out, or the delete line to keep it"})
		case d.Prefix == "" && layer != LayerDevice:
			out = append(out, Finding{d.Line, SevError, "the block states the list " + d.List + " and un-manages it: " +
				"drop the set lines to leave the list out, or the delete line to keep them"})
		case d.Prefix == "":
			// a device's own block: the delete takes the scope's list out for
			// this device and its own entries are used
			add(d.Line, "a delete line: the scope's entries of list %s are left out on this device, and the entries this block states for it are used", d.List)
		default:
			add(d.Line, "a delete line: %s is not managed on this device; it is kept and never rendered", what)
		}
	}
	for _, a := range b.Absent {
		what := a.Prefix.String() + " of list " + a.List
		l := b.List(a.List)
		switch {
		case l != nil && slices.ContainsFunc(l.Entries, func(e PrefixEntry) bool { return e.Prefix == a.Prefix }):
			out = append(out, Finding{a.Line, SevError, "the block states " + what + " and requires it absent: " +
				"drop the set line to remove the entry, or the absent line to keep it"})
		case slices.ContainsFunc(b.NotManaged, func(d PolicyNotManaged) bool {
			return d.List == a.List && (d.Prefix == "" || d.Prefix == a.Prefix.String())
		}):
			out = append(out, Finding{a.Line, SevError, "the block requires " + what + " absent and also un-manages it with a delete line: " +
				"drop one of them (a delete line says the plan leaves the device's own entry alone)"})
		default:
			add(a.Line, "an absent line: the plan deletes %s from each device that has it, with guards (it is not removed from a list that would be left empty while the device refers to it, "+
				"nor where an attached filter would stop accepting the address tacctl reaches the device from); "+
				"drop the line once no device has the entry (tacctl scope block <name> <vendor> check --against <device>, tacctl device config diff --scope <scope>)", what)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Line < out[j].Line })
	return out
}

// LintPolicyOptions is ParsePolicyOptions then CheckPolicyOptions: the block
// and every finding, in line order. CheckPolicyOptions runs only on a block
// that parsed without error.
func LintPolicyOptions(text string, layer Layer) (*PolicyOptionsBlock, []Finding) {
	b, fs := ParsePolicyOptions(text)
	if HasErrors(fs) {
		return b, fs
	}
	fs = append(fs, CheckPolicyOptions(b, layer)...)
	sort.SliceStable(fs, func(i, j int) bool { return fs[i].Line < fs[j].Line })
	return b, fs
}

// PolicyOptionsOverlap are the notes of a device's block against its scope's:
// an entry the two both state is stated once in the result (the device's
// entries are added to the scope's), and the note says so, with the line of
// the device's own statement.
func PolicyOptionsOverlap(scope, dev *PolicyOptionsBlock) []Finding {
	var out []Finding
	if scope == nil || dev == nil {
		return nil
	}
	for _, dl := range dev.Lists {
		sl := scope.List(dl.Name)
		if sl == nil {
			continue
		}
		for _, e := range dl.Entries {
			if slices.ContainsFunc(sl.Entries, func(x PrefixEntry) bool { return x.Prefix == e.Prefix }) {
				out = append(out, Finding{e.Line, SevNote, fmt.Sprintf("%s of list %s is also in the scope's block: it is typed once", e.Prefix, dl.Name)})
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Line < out[j].Line })
	return out
}

// --- resolution -------------------------------------------------------------

// ResolvePolicyOptions is the block a device is rendered from: the default's
// lists, then the scope's, then the device's, each entry once (the device's
// entries are added to the scope's; an exact duplicate is one entry). A
// delete line of a layer takes the less specific layers' list, or entry, it
// names out; a layer's own statements are applied after its delete lines.
// Any of the three may be nil. The result is a new block, and its NotManaged
// holds every layer's delete lines, the least specific first.
func ResolvePolicyOptions(def, scope, dev *PolicyOptionsBlock) *PolicyOptionsBlock {
	out := &PolicyOptionsBlock{}
	for _, l := range []*PolicyOptionsBlock{def, scope, dev} {
		if l == nil {
			continue
		}
		for _, d := range l.NotManaged {
			out.apply(d)
		}
		// the more specific layer wins both ways: an entry it states is not
		// one a less specific layer requires absent, and an entry it requires
		// absent is not one a less specific layer states
		for _, a := range l.Absent {
			out.dropEntry(a.List, a.Prefix)
			if !slices.ContainsFunc(out.Absent, func(x PolicyAbsent) bool { return x.List == a.List && x.Prefix == a.Prefix }) {
				out.Absent = append(out.Absent, a)
			}
		}
		for _, pl := range l.Lists {
			dst := out.List(pl.Name)
			if dst == nil {
				out.Lists = append(out.Lists, PrefixList{Name: pl.Name, Line: pl.Line})
				dst = &out.Lists[len(out.Lists)-1]
			}
			for _, e := range pl.Entries {
				out.Absent = slices.DeleteFunc(out.Absent, func(x PolicyAbsent) bool { return x.List == pl.Name && x.Prefix == e.Prefix })
				if !slices.ContainsFunc(dst.Entries, func(x PrefixEntry) bool { return x.Prefix == e.Prefix }) {
					dst.Entries = append(dst.Entries, e)
				}
			}
		}
		out.NotManaged = append(out.NotManaged, l.NotManaged...)
	}
	return out
}

// apply takes what a delete line names out of b.
func (b *PolicyOptionsBlock) apply(d PolicyNotManaged) {
	if d.Prefix == "" {
		b.Lists = slices.DeleteFunc(b.Lists, func(l PrefixList) bool { return l.Name == d.List })
		b.Absent = slices.DeleteFunc(b.Absent, func(a PolicyAbsent) bool { return a.List == d.List })
		return
	}
	b.Absent = slices.DeleteFunc(b.Absent, func(a PolicyAbsent) bool { return a.List == d.List && a.Prefix.String() == d.Prefix })
	l := b.List(d.List)
	if l == nil {
		return
	}
	l.Entries = slices.DeleteFunc(l.Entries, func(e PrefixEntry) bool { return e.Prefix.String() == d.Prefix })
	if len(l.Entries) == 0 {
		b.Lists = slices.DeleteFunc(b.Lists, func(x PrefixList) bool { return x.Name == d.List })
	}
}

// dropEntry takes an entry out of the block's lists (a list left with no entry
// goes).
func (b *PolicyOptionsBlock) dropEntry(list string, pfx netip.Prefix) {
	l := b.List(list)
	if l == nil {
		return
	}
	l.Entries = slices.DeleteFunc(l.Entries, func(e PrefixEntry) bool { return e.Prefix == pfx })
	if len(l.Entries) == 0 {
		b.Lists = slices.DeleteFunc(b.Lists, func(x PrefixList) bool { return x.Name == list })
	}
}

// --- statements, text -------------------------------------------------------

// PolicyOptionsStatements are the 'set' lines of the block in a stable order:
// each list in the order of its first statement, its entries in the order
// stated. This is what the managed policy-options section is made of.
func PolicyOptionsStatements(b *PolicyOptionsBlock) []string {
	if b == nil {
		return nil
	}
	var out []string
	for _, l := range b.Lists {
		for _, e := range l.Entries {
			out = append(out, "set policy-options prefix-list "+l.Name+" "+e.Prefix.String())
		}
	}
	return out
}

// PolicyOptionsAbsent are the statements the block requires to be absent, as
// the words after the verb ('policy-options prefix-list mgmt-hosts
// 192.0.2.50/32'), in the order of the block's lines.
func PolicyOptionsAbsent(b *PolicyOptionsBlock) []string {
	if b == nil {
		return nil
	}
	out := make([]string, len(b.Absent))
	for i, a := range b.Absent {
		out[i] = "policy-options prefix-list " + a.List + " " + a.Prefix.String()
	}
	return out
}

func (d PolicyNotManaged) text() string {
	s := "delete policy-options prefix-list " + d.List
	if d.Prefix != "" {
		s += " " + d.Prefix
	}
	return s
}

// Shown is the block as a read prints it: it holds no secret, so it is the
// text as it is.
func (b *PolicyOptionsBlock) Shown() string { return b.String(false) }

// String is the block as canonical text: the 'set' statements in the order
// of PolicyOptionsStatements, then the absent lines, then the delete lines in
// the order given;
// comments and blank lines are not kept. A block read back from it is the
// same block. elided changes nothing: there is no secret to elide.
func (b *PolicyOptionsBlock) String(elided bool) string {
	if b == nil {
		return ""
	}
	lines := PolicyOptionsStatements(b)
	for _, a := range PolicyOptionsAbsent(b) {
		lines = append(lines, "absent "+a)
	}
	for _, d := range b.NotManaged {
		lines = append(lines, d.text())
	}
	if len(lines) == 0 {
		return ""
	}
	return strings.Join(lines, "\n") + "\n"
}

// policyOptionsTemplate is the text 'edit' opens for a new policy-options
// block: the grammar and an example, as comments.
func policyOptionsTemplate(level string) string {
	l := []string{
		"# The policy-options block of this " + level + " (Junos). One 'set' statement per line; blank",
		"# lines and lines that start with '#' are comments. Save to install it (the check",
		"# runs first); quit without saving to leave things as they are.",
		"#",
		"# What a policy-options block states (additive: an entry is set when the device",
		"# lacks it; the device's other entries and its other lists are kept, never removed",
		"# but for an entry an absent line names):",
		"#",
		"#   set policy-options prefix-list <name> <prefix>   (one line for each entry)",
		"#   absent policy-options prefix-list <name> <prefix>   (the plan deletes that entry from each",
		"#                                                device that has it, with guards; never a whole list)",
		"#   delete policy-options prefix-list <name> [<prefix>]   (not managed on this device;",
		"#                                                kept, never removed)",
		"#   A block that states an entry and deletes it is an error, and so is a scope's that",
		"#   states a list and deletes it; a device's 'delete' of a whole list beside its own",
		"#   entries of it leaves the scope's entries of the list out and uses these.",
		"#",
		"# The prefix is an IPv4 or IPv6 network with its length written out (192.0.2.50/32",
		"# for one host), no host bits set, and never a /0. A name is letters, digits, '-', '_'",
		"# and '.', up to 64. The block only adds entries: a filter that reads the list is the",
		"# device's own (set firewall family inet filter <F> term <T> from source-prefix-list",
		"# <name>), and an entry added to a list that a discard term reads is a source that",
		"# term refuses: look at the term's action first.",
		"#",
		"# To replace an address: add the new one, roll out, check that the device answers from",
		"# it, then add an absent line for the old one and roll out again; drop the line once no",
		"# device has the entry. An absent line removes exactly that entry, never a list, and the",
		"# plan refuses a device where the removal would leave a list the device refers to empty",
		"# or would stop an attached filter accepting the address tacctl reaches it from.",
		"#",
		"# A block holds any number of lists, and the names are yours: tacctl gives none a",
		"# meaning.",
		"#",
		"# Good practice (docs/devices/junos-management-access.md): one list for each purpose",
		"# (the managers, the SNMP pollers, the AAA servers, NTP, the routing peers), read by",
		"# the terms of the filter; a change of who may reach a device is a change of a list,",
		"# not of a term. The tacctl server is in the managers list.",
		"#",
		"# Example (remove the '# ' to use it):",
		"#",
		"# set policy-options prefix-list mgmt-hosts 192.0.2.10/32",
		"# set policy-options prefix-list mgmt-hosts6 2001:db8:10::/48",
		"# set policy-options prefix-list snmp-pollers 192.0.2.10/32",
		"# set policy-options prefix-list snmp-pollers 198.51.100.0/24",
		"# set policy-options prefix-list aaa-servers 192.0.2.10/32",
		"# absent policy-options prefix-list mgmt-hosts 192.0.2.51/32",
	}
	return strings.Join(l, "\n") + "\n"
}
