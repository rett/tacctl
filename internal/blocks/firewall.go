package blocks

// The Junos firewall block (D339): the terms of the filters a scope's devices
// carry that are the owner's own and not tacctl's, one statement per line, '#'
// comment lines and blank lines:
//
//	set firewall family <inet|inet6> filter <F> term <T> from <match>
//	set firewall family <inet|inet6> filter <F> term <T> then <action>
//	insert firewall family <inet|inet6> filter <F> term <T> before|after term <U>
//	delete firewall family <inet|inet6> filter <F> [term <T>]
//
// A match is one of a closed table, the conditions the filter evaluation of
// devconf/filtereval models: an address or a prefix list, source, destination
// or either, with 'except'; a protocol (a next-header in inet6); a port,
// source port or destination port with the '-except' of each; tcp-established
// and tcp-initial. An action is one terminating word (accept, discard, reject,
// next term), one count <name>, one policer <name>, log and syslog. A counter
// and a policer are one each because Juniper documents them as leaves of a
// term's 'then' ('count counter-name;', 'policer policer-name;'): setting a
// second name replaces the first (checked on a vMX with Junos 14.1R1.10 in a
// lab, in the candidate configuration). The matches are lists (several values, an or), log,
// syslog and the tcp flags have no value.
// One statement states one value, and several values are several statements
// (Junos reads them as an or). A number a name exists for is refused, and so is
// a value of which Junos prints one name for several, so that a statement
// compares equal to what the device prints.
//
// The block is add-only: a match the device's term lacks is added, a changed
// terminating action replaces the old one, a term the device lacks is typed at
// the place its insert line says, and everything else of the device's filters
// is its own. A 'delete' line says the filter, or the term, is not managed on
// this device: it takes the less specific layers' filter or term out of the
// resolved block, as in the other blocks. An attachment of a filter to an
// interface is never a statement of the block (D340): it is manual and device
// specific. Names of filters, terms and lists are free and any number of each
// is taken.
//
// Everything here is a pure function of text.

import (
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/rett/tacctl/internal/devconf/filtereval"
)

// FWStmt is one 'from' or 'then' statement of a term: the words after the
// keyword, in the form the device prints them. Line is where the block states
// it (0 when it was not read from text).
type FWStmt struct {
	Words string
	Line  int
}

// FWPosition is the place a term is typed at: before or after another term of
// the filter.
type FWPosition struct {
	Before bool
	Ref    string
	Line   int
}

// FWTerm is one term of a filter, with the statements the block states.
type FWTerm struct {
	Name string
	From []FWStmt
	Then []FWStmt
	// Pos is the insert line of the term (nil: the block states no position).
	Pos  *FWPosition
	Line int
}

// FWFilter is one filter of the block and its terms, in the order of their
// first statement.
type FWFilter struct {
	Family, Name string
	Terms        []FWTerm
	Line         int
}

// FWNotManaged is one 'delete firewall ...' line: the filter, or one of its
// terms (Term not empty), is not managed on this device.
type FWNotManaged struct {
	Line                 int
	Family, Filter, Term string
}

// FirewallBlock is a parsed firewall block.
type FirewallBlock struct {
	Filters    []FWFilter
	NotManaged []FWNotManaged
}

// Empty reports a block with no statement and no delete line.
func (b *FirewallBlock) Empty() bool { return b == nil || len(b.Filters)+len(b.NotManaged) == 0 }

// Filter is the filter of the family and name, nil when the block has none.
func (b *FirewallBlock) Filter(family, name string) *FWFilter {
	if b == nil {
		return nil
	}
	for i := range b.Filters {
		if b.Filters[i].Family == family && b.Filters[i].Name == name {
			return &b.Filters[i]
		}
	}
	return nil
}

// Term is the term of the filter, nil when it has none.
func (f *FWFilter) Term(name string) *FWTerm {
	for i := range f.Terms {
		if f.Terms[i].Name == name {
			return &f.Terms[i]
		}
	}
	return nil
}

// Without is the block with the filters of the names left out (and their
// 'delete' lines); nil when nothing is left, and the block itself when none of
// the names is one of its filters.
func (b *FirewallBlock) Without(names []string) *FirewallBlock {
	if b == nil || len(names) == 0 {
		return b
	}
	out := &FirewallBlock{}
	for _, f := range b.Filters {
		if !slices.Contains(names, f.Name) {
			out.Filters = append(out.Filters, f)
		}
	}
	for _, n := range b.NotManaged {
		if !slices.Contains(names, n.Filter) {
			out.NotManaged = append(out.NotManaged, n)
		}
	}
	if len(out.Filters) == len(b.Filters) && len(out.NotManaged) == len(b.NotManaged) {
		return b
	}
	if out.Empty() {
		return nil
	}
	return out
}

// FilterNames are the names of the block's filters, in order.
func (b *FirewallBlock) FilterNames() []string {
	var out []string
	if b == nil {
		return nil
	}
	for _, f := range b.Filters {
		if !slices.Contains(out, f.Name) {
			out = append(out, f.Name)
		}
	}
	return out
}

// FirewallTerminating are the terminating actions of a term: one of them, at
// most, in a block.
var FirewallTerminating = []string{"accept", "discard", "reject", "next term"}

// IsTerminating reports whether the words of a 'then' statement are a
// terminating action.
func IsTerminating(words string) bool { return slices.Contains(FirewallTerminating, words) }

// endsTerm are the first words of the actions that say what becomes of a
// packet, the ones the block does not take included: a term of a device that
// has one and gets another is a term with two.
var endsTerm = []string{"accept", "discard", "reject", "routing-instance", "logical-system", "topology",
	"next-interface", "next-ip", "next-ip6", "encapsulate", "decapsulate"}

// EndsTerm reports whether the words of a 'then' statement of a device are a
// terminating action, in any form ('reject tcp-reset', 'discard accounting
// <name>', 'routing-instance <name>').
func EndsTerm(words string) bool {
	first, _, _ := strings.Cut(words, " ")
	return IsTerminating(words) || slices.Contains(endsTerm, first)
}

// FirewallSingle is the keyword of a 'then' statement that holds one value in a
// term ("count" or "policer"), so that setting another name replaces the one
// there; "" for any other action.
func FirewallSingle(words string) string {
	if k, v, ok := strings.Cut(words, " "); ok && v != "" && slices.Contains(fwSecondActs, k) {
		return k
	}
	return ""
}

const firewallTakes = "a firewall block takes 'set firewall family <inet|inet6> filter <name> term <name> from <match>', " +
	"'... term <name> then <action>', 'insert firewall family <inet|inet6> filter <name> term <name> before|after term <name>' " +
	"and 'delete firewall family <inet|inet6> filter <name> [term <name>]' only " +
	"(a match: source-address, destination-address, address, source-prefix-list, destination-prefix-list, prefix-list, protocol or next-header, " +
	"port, source-port, destination-port, their -except forms, tcp-established, tcp-initial; an action: accept, discard, reject, next term, " +
	"count <name>, log, syslog, policer <name>)"

// fwNameProblem reports why s is not a name the block takes ("" when it is): a
// filter, a term, a counter, a policer or a prefix list.
func fwNameProblem(s string) string {
	switch {
	case placeholder(s):
		return placeholderWhy
	case !rePrefixListName.MatchString(s):
		return fmt.Sprintf("is not a name this block takes (letters, digits, '-', '_' and '.', 1 to %d characters)", MaxPrefixListName)
	}
	return ""
}

var (
	fwAddrKeys     = []string{"source-address", "destination-address", "address"}
	fwListKeys     = []string{"source-prefix-list", "destination-prefix-list", "prefix-list"}
	fwPortKeys     = []string{"port", "source-port", "destination-port"}
	fwFlagKeys     = []string{"tcp-established", "tcp-initial"}
	fwFamilyWords  = []string{"inet", "inet6"}
	fwSecondActs   = []string{"count", "policer"}
	fwPlainActs    = []string{"log", "syslog"}
	fwProtocolName = filtereval.ProtocolNames()
	fwPortName     = filtereval.PortNames()
)

// fwNumNames is the names the table has for each number.
func fwNumNames(t map[string]int) map[int][]string {
	out := map[int][]string{}
	for n, v := range t {
		out[v] = append(out[v], n)
	}
	for _, v := range out {
		sort.Strings(v)
	}
	return out
}

// fwPreferred are the numbers that have two names the table knows and the name
// Junos prints for them (the other is an alias). The numbers a table has
// several names for and that are not here are refused: which one the device
// prints is not known, so a statement could never compare equal.
var fwPreferred = map[int]string{58: "icmp6"}

var (
	fwProtocolByNum = fwNumNames(fwProtocolName)
	fwPortByNum     = fwNumNames(fwPortName)
)

// fwNumber is the value of a protocol or port statement: the name Junos
// prints, a number it has no name for, or a range of numbers. The reason holds
// no input but the value.
func fwNumber(v string, names map[string]int, byNum map[int][]string, max int) (string, string) {
	if placeholder(v) {
		return "", placeholderWhy
	}
	if n, ok := names[v]; ok {
		if pref, has := fwPreferred[n]; has && len(byNum[n]) > 1 {
			if v != pref {
				return "", fmt.Sprintf("is an alias of %s: write %s, which is what the device prints", pref, pref)
			}
			return v, ""
		}
		if len(byNum[n]) > 1 {
			return "", fmt.Sprintf("%s is a name Junos prints for the number %d together with %s: write the condition with a name this block can tell from the "+
				"device's text, or leave it to the device's own terms", v, n, strings.Join(slices.DeleteFunc(slices.Clone(byNum[n]), func(x string) bool { return x == v }), ", "))
		}
		return v, ""
	}
	num := func(s string) (int, bool) {
		n, err := strconv.Atoi(s)
		return n, err == nil && n >= 1 && n <= max && strconv.Itoa(n) == s
	}
	if lo, hi, ok := strings.Cut(v, "-"); ok {
		a, ok1 := num(lo)
		b, ok2 := num(hi)
		if !ok1 || !ok2 || a >= b {
			return "", fmt.Sprintf("is not a range of two numbers from 1 to %d, the first the smaller", max)
		}
		return v, ""
	}
	n, ok := num(v)
	if !ok {
		return "", fmt.Sprintf("is not a name Junos prints, a number from 1 to %d or a range of them", max)
	}
	if len(byNum[n]) > 0 {
		if pref, has := fwPreferred[n]; has {
			return "", "is the number of " + pref + ": write the name, which is what the device prints"
		}
		return "", fmt.Sprintf("is the number of %s: write the name, which is what the device prints", strings.Join(byNum[n], " or "))
	}
	return v, ""
}

// --- parsing ----------------------------------------------------------------

type fwParser struct {
	b        *FirewallBlock
	findings []Finding
	line     int
}

func (p *fwParser) errf(format string, a ...any) {
	p.findings = append(p.findings, Finding{p.line, SevError, fmt.Sprintf(format, a...)})
}

func (p *fwParser) note(format string, a ...any) {
	p.findings = append(p.findings, Finding{p.line, SevNote, fmt.Sprintf(format, a...)})
}

// ParseFirewall reads a block's text: its statements, and a finding (line
// number, severity, text) for everything that is off the grammar. A block with
// an error finding is partial and must not be used. Findings are in line
// order.
func ParseFirewall(text string) (*FirewallBlock, []Finding) {
	p := &fwParser{b: &FirewallBlock{}}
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

func (p *fwParser) parseLine(raw string) {
	problem, comment := sysLineProblem(raw)
	if problem != "" {
		p.errf("%s", problem)
		return
	}
	if comment || strings.TrimSpace(raw) == "" {
		return
	}
	if strings.ContainsAny(raw, `"'[]{};`) {
		p.errf("a quote, a bracket, a brace or a semicolon is not accepted in a firewall statement (one statement states one value, and a name is a plain word)")
		return
	}
	f := strings.Fields(raw)
	switch f[0] {
	case "set":
		p.set(f[1:])
	case "insert":
		p.insert(f[1:])
	case "delete":
		p.del(f[1:])
	case "absent":
		p.errf("an absent line of the firewall block is not taken yet: a match or a term is removed by hand, on the device (this block only adds and changes)")
	default:
		p.errf("a block holds 'set', 'insert' and 'delete' statements only (word 1)")
	}
}

// head checks 'firewall family <fam> filter <F>' and returns the family, the
// filter and the words after them.
func (p *fwParser) head(verb string, t []string) (fam, filter string, rest []string, ok bool) {
	if len(t) == 0 {
		p.errf("'%s' needs a statement (word 2)", verb)
		return
	}
	switch t[0] {
	case "firewall":
	case "interfaces":
		p.errf("an interfaces statement attaches a filter, and tacctl never attaches or detaches one (D340): that is manual and device specific, " +
			"apply it by hand on each device that is to use the filter (word 2)")
		return
	default:
		p.errf("only '%s firewall ...' statements are accepted in a firewall block (word 2)", verb)
		return
	}
	if len(t) < 5 || t[1] != "family" || t[3] != "filter" {
		p.errf("%s (word 3)", firewallTakes)
		return
	}
	if !slices.Contains(fwFamilyWords, t[2]) {
		p.errf("the family %s is not taken: a firewall block takes inet and inet6 (word 4)", firstWord(t[2]))
		return
	}
	if why := fwNameProblem(t[4]); why != "" {
		p.errf("the filter name %s (word 6)", why)
		return
	}
	return t[2], t[4], t[5:], true
}

func firstWord(s string) string {
	if len(s) > 32 {
		return s[:32] + "..."
	}
	return s
}

// term checks 'term <T>' at the start of the words and returns the name and
// the rest.
func (p *fwParser) term(verb string, t []string) (string, []string, bool) {
	if len(t) < 2 || t[0] != "term" {
		p.errf("'%s ... filter <name>' takes 'term <name> ...': a statement of the filter that is not a term's (an interface-specific flag, a policer of the filter) is the device's own (word 7)", verb)
		return "", nil, false
	}
	if why := fwNameProblem(t[1]); why != "" {
		p.errf("the term name %s (word 8)", why)
		return "", nil, false
	}
	return t[1], t[2:], true
}

func (f *FirewallBlock) filter(fam, name string, line int) *FWFilter {
	if x := f.Filter(fam, name); x != nil {
		return x
	}
	f.Filters = append(f.Filters, FWFilter{Family: fam, Name: name, Line: line})
	return &f.Filters[len(f.Filters)-1]
}

func (f *FWFilter) term(name string, line int) *FWTerm {
	if t := f.Term(name); t != nil {
		return t
	}
	f.Terms = append(f.Terms, FWTerm{Name: name, Line: line})
	return &f.Terms[len(f.Terms)-1]
}

func (p *fwParser) set(t []string) {
	fam, filter, rest, ok := p.head("set", t)
	if !ok {
		return
	}
	term, rest, ok := p.term("set", rest)
	if !ok {
		return
	}
	if len(rest) < 2 || rest[0] != "from" && rest[0] != "then" {
		p.errf("a term's statement is 'from <match>' or 'then <action>' (word 9)")
		return
	}
	var words string
	var why string
	if rest[0] == "from" {
		words, why = fwMatch(fam, rest[1:])
	} else {
		words, why = fwAction(rest[1:])
	}
	if why != "" {
		p.errf("%s (word 10)", why)
		return
	}
	f := p.b.filter(fam, filter, p.line)
	tm := f.term(term, p.line)
	list := &tm.From
	if rest[0] == "then" {
		list = &tm.Then
	}
	if i := slices.IndexFunc(*list, func(s FWStmt) bool { return s.Words == words }); i >= 0 {
		p.note("'%s %s' is stated twice in term %s (line %d): once is enough", rest[0], words, term, (*list)[i].Line)
		return
	}
	if rest[0] == "then" && IsTerminating(words) {
		if i := slices.IndexFunc(tm.Then, func(s FWStmt) bool { return IsTerminating(s.Words) }); i >= 0 {
			p.errf("term %s has two terminating actions, '%s' (line %d) and '%s': a term ends in one of accept, discard, reject and next term", term, tm.Then[i].Words, tm.Then[i].Line, words)
			return
		}
	}
	if k := FirewallSingle(words); rest[0] == "then" && k != "" {
		if i := slices.IndexFunc(tm.Then, func(s FWStmt) bool { return FirewallSingle(s.Words) == k }); i >= 0 {
			p.errf("term %s has two %s actions, '%s' (line %d) and '%s': a term holds one, and the second would replace the first", term, k, tm.Then[i].Words, tm.Then[i].Line, words)
			return
		}
	}
	*list = append(*list, FWStmt{Words: words, Line: p.line})
}

// fwMatch reads the words after 'from': the match as the device prints it.
func fwMatch(fam string, w []string) (string, string) {
	if len(w) == 0 {
		return "", "'from' needs a match"
	}
	key := w[0]
	args := w[1:]
	except := false
	if n := len(args); n > 0 && args[n-1] == "except" {
		except, args = true, args[:n-1]
	}
	switch {
	case slices.Contains(fwFlagKeys, key):
		if len(w) != 1 {
			return "", key + " takes no value"
		}
		return key, ""
	case slices.Contains(fwAddrKeys, key):
		if len(args) != 1 {
			return "", key + " takes one prefix: one statement for each (and 'except' after it)"
		}
		// 0.0.0.0/0 and ::/0 are taken here ('every address but this list' is
		// written with one and an except) and not in a prefix list, which
		// other terms read too, with whatever action they have
		if placeholder(args[0]) {
			return "", "the prefix " + placeholderWhy
		}
		pfx, why := parsePrefix(args[0])
		if why != "" {
			return "", "the prefix " + why
		}
		if (fam == "inet") != pfx.Addr().Is4() {
			return "", "the prefix " + pfx.String() + " is not of the family " + fam + " of the filter"
		}
		return fwExcept(key+" "+pfx.String(), except), ""
	case slices.Contains(fwListKeys, key):
		if len(args) != 1 {
			return "", key + " takes the name of one prefix list (and 'except' after it)"
		}
		if why := fwNameProblem(args[0]); why != "" {
			return "", "the prefix list name " + why
		}
		return fwExcept(key+" "+args[0], except), ""
	}
	if except {
		return "", "'except' ends an address or a prefix list condition only: the forms of a port and a protocol are -except (port-except, protocol-except)"
	}
	base, _ := strings.CutSuffix(key, "-except")
	proto := "protocol"
	if fam == "inet6" {
		proto = "next-header"
	}
	switch {
	case base == proto:
		if len(args) != 1 {
			return "", key + " takes one value: one statement for each"
		}
		v, why := fwNumber(args[0], fwProtocolName, fwProtocolByNum, 255)
		if why != "" {
			return "", "the " + proto + " " + why
		}
		return key + " " + v, ""
	case base == "protocol" || base == "next-header":
		return "", "a filter of the family " + fam + " states a protocol with " + proto
	case slices.Contains(fwPortKeys, base):
		if len(args) != 1 {
			return "", key + " takes one value: one statement for each"
		}
		v, why := fwNumber(args[0], fwPortName, fwPortByNum, 65535)
		if why != "" {
			return "", "the port " + why
		}
		return key + " " + v, ""
	}
	return "", "the match " + firstWord(key) + " is not one this block takes (" + firewallTakes + ")"
}

func fwExcept(s string, except bool) string {
	if except {
		return s + " except"
	}
	return s
}

// fwAction reads the words after 'then'.
func fwAction(w []string) (string, string) {
	if len(w) == 0 {
		return "", "'then' needs an action"
	}
	s := strings.Join(w, " ")
	switch {
	case IsTerminating(s), slices.Contains(fwPlainActs, s) && len(w) == 1:
		return s, ""
	case slices.Contains(fwSecondActs, w[0]):
		if len(w) != 2 {
			return "", w[0] + " takes the name of one " + map[string]string{"count": "counter", "policer": "policer (one the device has)"}[w[0]]
		}
		if why := fwNameProblem(w[1]); why != "" {
			return "", "the " + w[0] + " name " + why
		}
		return s, ""
	}
	return "", "the action " + firstWord(w[0]) + " is not one this block takes (accept, discard, reject, next term, count <name>, log, syslog, policer <name>)"
}

func (p *fwParser) insert(t []string) {
	fam, filter, rest, ok := p.head("insert", t)
	if !ok {
		return
	}
	term, rest, ok := p.term("insert", rest)
	if !ok {
		return
	}
	if len(rest) != 3 || rest[0] != "before" && rest[0] != "after" || rest[1] != "term" {
		p.errf("an insert line is 'insert firewall family <fam> filter <name> term <name> before|after term <name>' (word 9)")
		return
	}
	if why := fwNameProblem(rest[2]); why != "" {
		p.errf("the term name %s (word 12)", why)
		return
	}
	if rest[2] == term {
		p.errf("term %s cannot be placed before or after itself", term)
		return
	}
	f := p.b.filter(fam, filter, p.line)
	tm := f.term(term, p.line)
	if tm.Pos != nil {
		p.errf("term %s has a position already (line %d): a term has one", term, tm.Pos.Line)
		return
	}
	tm.Pos = &FWPosition{Before: rest[0] == "before", Ref: rest[2], Line: p.line}
}

func (p *fwParser) del(t []string) {
	fam, filter, rest, ok := p.head("delete", t)
	if !ok {
		return
	}
	d := FWNotManaged{Line: p.line, Family: fam, Filter: filter}
	if len(rest) > 0 {
		term, more, ok := p.term("delete", rest)
		if !ok {
			return
		}
		if len(more) > 0 {
			p.errf("'delete' takes a filter or a term: a statement of a term is the device's own, and the block never removes it (word 9)")
			return
		}
		d.Term = term
	}
	p.b.NotManaged = append(p.b.NotManaged, d)
}

// --- checking ---------------------------------------------------------------

// CheckFirewall is what a parsed block has to answer for: a term moved
// relative to one that cannot be placed, a position that goes round, a term
// that is placed and states nothing, a filter the block states and
// un-manages, and the notes (a term with no position or with no action, a
// delete line).
func CheckFirewall(b *FirewallBlock, layer Layer) []Finding {
	var out []Finding
	add := func(line int, sev Severity, format string, a ...any) {
		out = append(out, Finding{line, sev, fmt.Sprintf(format, a...)})
	}
	for _, f := range b.Filters {
		for _, t := range f.Terms {
			switch {
			case len(t.From)+len(t.Then) == 0:
				add(t.Pos.Line, SevError, "term %s of filter %s is placed and states no match or action: a block moves no term in this release (state at least one 'from' or 'then' statement)", t.Name, f.Name)
			case t.Pos == nil:
				add(t.Line, SevNote, "term %s of filter %s has no insert line: it is typed where a device has the term already, and withheld, with the reason, where a device lacks it "+
					"(a new term needs the place it goes to: insert firewall family %s filter %s term %s before|after term <name>)", t.Name, f.Name, f.Family, f.Name, t.Name)
			}
			if len(t.Then) == 0 && len(t.From) > 0 {
				add(t.Line, SevNote, "term %s of filter %s states no action: a term with none accepts what it matches", t.Name, f.Name)
			}
			if t.Pos != nil && f.Term(t.Pos.Ref) == nil {
				add(t.Pos.Line, SevNote, "term %s is placed relative to term %s, which this block does not state: a device that lacks term %s withholds it", t.Name, t.Pos.Ref, t.Pos.Ref)
			}
		}
		if _, cyc := FirewallOrder(&f); cyc != "" {
			add(f.Line, SevError, "the insert lines of filter %s go round (%s): the terms cannot be placed", f.Name, cyc)
		}
	}
	for _, d := range b.NotManaged {
		what := "filter " + d.Filter
		if d.Term != "" {
			what = "term " + d.Term + " of filter " + d.Filter
		}
		f := b.Filter(d.Family, d.Filter)
		switch {
		case f != nil && d.Term == "" && layer != LayerDevice:
			add(d.Line, SevError, "the block states filter %s and un-manages it: drop the statements to leave the filter out, or the delete line to keep them", d.Filter)
		case f != nil && d.Term != "" && f.Term(d.Term) != nil:
			add(d.Line, SevError, "the block states %s and un-manages it: drop the statements to leave the term out, or the delete line to keep them", what)
		case f != nil && d.Term == "":
			add(d.Line, SevNote, "a delete line: the scope's terms of filter %s are left out on this device, and the terms this block states for it are used", d.Filter)
		default:
			add(d.Line, SevNote, "a delete line: %s is not managed on this device; it is kept and never rendered", what)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Line < out[j].Line })
	return out
}

// FirewallOrder is the order of the filter's terms as the block states them:
// the terms without an insert line in the order of their first statement, then
// each term with one beside the term it names, once that one has its place.
// The order of the insert lines does not matter. Terms that name each other in
// a ring are put in the first order that all their places allow. When no order
// does (the lines contradict each other) the reason is returned with an order
// that breaks one of them.
func FirewallOrder(f *FWFilter) ([]string, string) {
	// ring is the terms that a term's insert lines lead back to it through
	ring := func(t *FWTerm) []*FWTerm {
		out := []*FWTerm{t}
		for x := t; len(out) <= len(f.Terms); out = append(out, x) {
			if x.Pos == nil {
				return nil
			}
			if x = f.Term(x.Pos.Ref); x == nil {
				return nil
			}
			if x == t {
				return out
			}
		}
		return nil
	}
	var order, broken []string
	var waiting []*FWTerm
	for i := range f.Terms {
		t := &f.Terms[i]
		switch r := ring(t); {
		case slices.Contains(order, t.Name):
		case r != nil:
			names, bad := ringOrder(f, r)
			order = append(order, names...)
			broken = append(broken, bad...)
		case t.Pos == nil || f.Term(t.Pos.Ref) == nil:
			order = append(order, t.Name)
		default:
			waiting = append(waiting, t)
		}
	}
	sort.SliceStable(waiting, func(i, j int) bool { return waiting[i].Pos.Line < waiting[j].Pos.Line })
	for len(waiting) > 0 {
		waiting = slices.DeleteFunc(waiting, func(t *FWTerm) bool {
			where := slices.Index(order, t.Pos.Ref)
			if where < 0 {
				return false
			}
			if !t.Pos.Before {
				where++
			}
			order = slices.Insert(order, where, t.Name)
			return true
		})
	}
	return order, strings.Join(broken, ", ")
}

// ringOrder is the first order of the terms of a ring, by their place in the
// block, in which every insert line holds; broken says the lines that
// contradict each other when there is none.
func ringOrder(f *FWFilter, ring []*FWTerm) (order, broken []string) {
	left := slices.Clone(ring)
	slices.SortFunc(left, func(a, b *FWTerm) int { return f.index(a.Name) - f.index(b.Name) })
	// later says whether a has to stand after b
	later := func(a, b *FWTerm) bool {
		return !a.Pos.Before && a.Pos.Ref == b.Name || b.Pos.Before && b.Pos.Ref == a.Name
	}
	for len(left) > 0 {
		i := slices.IndexFunc(left, func(a *FWTerm) bool {
			return !slices.ContainsFunc(left, func(b *FWTerm) bool { return a != b && later(a, b) })
		})
		if i < 0 {
			for _, t := range left {
				order = append(order, t.Name)
				broken = append(broken, t.Name+" "+map[bool]string{true: "before", false: "after"}[t.Pos.Before]+" "+t.Pos.Ref)
			}
			return order, broken
		}
		order = append(order, left[i].Name)
		left = slices.Delete(left, i, i+1)
	}
	return order, nil
}

func (f *FWFilter) index(name string) int {
	return slices.IndexFunc(f.Terms, func(t FWTerm) bool { return t.Name == name })
}

// LintFirewall is ParseFirewall then CheckFirewall: the block and every
// finding, in line order. CheckFirewall runs only on a block that parsed
// without error.
func LintFirewall(text string, layer Layer) (*FirewallBlock, []Finding) {
	b, fs := ParseFirewall(text)
	if HasErrors(fs) {
		return b, fs
	}
	fs = append(fs, CheckFirewall(b, layer)...)
	sort.SliceStable(fs, func(i, j int) bool { return fs[i].Line < fs[j].Line })
	return b, fs
}

// --- resolution -------------------------------------------------------------

// ResolveFirewall is the block a device is rendered from: the default's
// filters, then the scope's, then the device's. A term two layers state is one
// term: the matches are the union, log and syslog the union, the terminating
// action, the counter, the policer and the insert line the more specific
// layer's. A delete line of a layer takes the less specific layers'
// filter or term it names out; a layer's own statements are applied after its
// delete lines. Any of the three may be nil. The result is a new block, and its
// NotManaged holds every layer's delete lines, the least specific first.
func ResolveFirewall(def, scope, dev *FirewallBlock) *FirewallBlock {
	out := &FirewallBlock{}
	for _, l := range []*FirewallBlock{def, scope, dev} {
		if l == nil {
			continue
		}
		for _, d := range l.NotManaged {
			out.apply(d)
		}
		for _, f := range l.Filters {
			dst := out.Filter(f.Family, f.Name)
			if dst == nil {
				out.Filters = append(out.Filters, FWFilter{Family: f.Family, Name: f.Name, Line: f.Line})
				dst = &out.Filters[len(out.Filters)-1]
			}
			for _, t := range f.Terms {
				dt := dst.Term(t.Name)
				if dt == nil {
					dst.Terms = append(dst.Terms, FWTerm{Name: t.Name, Line: t.Line})
					dt = &dst.Terms[len(dst.Terms)-1]
				}
				for _, s := range t.From {
					if !slices.ContainsFunc(dt.From, func(x FWStmt) bool { return x.Words == s.Words }) {
						dt.From = append(dt.From, s)
					}
				}
				for _, s := range t.Then {
					if IsTerminating(s.Words) {
						dt.Then = slices.DeleteFunc(dt.Then, func(x FWStmt) bool { return IsTerminating(x.Words) })
					}
					if k := FirewallSingle(s.Words); k != "" {
						dt.Then = slices.DeleteFunc(dt.Then, func(x FWStmt) bool { return FirewallSingle(x.Words) == k })
					}
					if !slices.ContainsFunc(dt.Then, func(x FWStmt) bool { return x.Words == s.Words }) {
						dt.Then = append(dt.Then, s)
					}
				}
				if t.Pos != nil {
					p := *t.Pos
					dt.Pos = &p
				}
			}
		}
		out.NotManaged = append(out.NotManaged, l.NotManaged...)
	}
	return out
}

// apply takes what a delete line names out of b.
func (b *FirewallBlock) apply(d FWNotManaged) {
	if d.Term == "" {
		b.Filters = slices.DeleteFunc(b.Filters, func(f FWFilter) bool { return f.Family == d.Family && f.Name == d.Filter })
		return
	}
	f := b.Filter(d.Family, d.Filter)
	if f == nil {
		return
	}
	f.Terms = slices.DeleteFunc(f.Terms, func(t FWTerm) bool { return t.Name == d.Term })
	// a position that names the term out is the reference of nothing now
	for i := range f.Terms {
		if f.Terms[i].Pos != nil && f.Terms[i].Pos.Ref == d.Term {
			f.Terms[i].Pos = nil
		}
	}
	if len(f.Terms) == 0 {
		b.Filters = slices.DeleteFunc(b.Filters, func(x FWFilter) bool { return x.Family == d.Family && x.Name == d.Filter })
	}
}

// --- statements, text -------------------------------------------------------

// FirewallStatements are the 'set' lines of the block in a stable order: each
// filter in the order of its first statement, its terms in the order the block
// gives them (FirewallOrder: a filter created from them has it), the matches
// before the actions. This is what the managed firewall section is made of.
func FirewallStatements(b *FirewallBlock) []string {
	if b == nil {
		return nil
	}
	var out []string
	for _, f := range b.Filters {
		pre := "set firewall family " + f.Family + " filter " + f.Name + " term "
		order, _ := FirewallOrder(&f)
		for _, name := range order {
			t := f.Term(name)
			for _, s := range t.From {
				out = append(out, pre+t.Name+" from "+s.Words)
			}
			for _, s := range t.Then {
				out = append(out, pre+t.Name+" then "+s.Words)
			}
		}
	}
	return out
}

// FWInsert is the place a term goes to, as the rendering carries it.
type FWInsert struct {
	Family, Filter, Term string
	Before               bool
	Ref                  string
}

// FirewallInserts are the insert lines of the block, in the order of the
// filters and terms.
func FirewallInserts(b *FirewallBlock) []FWInsert {
	if b == nil {
		return nil
	}
	var out []FWInsert
	for _, f := range b.Filters {
		for _, t := range f.Terms {
			if t.Pos != nil {
				out = append(out, FWInsert{f.Family, f.Name, t.Name, t.Pos.Before, t.Pos.Ref})
			}
		}
	}
	return out
}

// Text is the insert line as a statement.
func (i FWInsert) Text() string {
	w := "after"
	if i.Before {
		w = "before"
	}
	return "insert firewall family " + i.Family + " filter " + i.Filter + " term " + i.Term + " " + w + " term " + i.Ref
}

func (d FWNotManaged) text() string {
	s := "delete firewall family " + d.Family + " filter " + d.Filter
	if d.Term != "" {
		s += " term " + d.Term
	}
	return s
}

// Shown is the block as a read prints it: it holds no secret, so it is the
// text as it is.
func (b *FirewallBlock) Shown() string { return b.String(false) }

// String is the block as canonical text: the 'set' statements of
// FirewallStatements, each term's insert line after its statements, then the
// delete lines in the order given; comments and blank lines are not kept. A
// block read back from it is the same block. elided changes nothing: there is
// no secret to elide.
func (b *FirewallBlock) String(elided bool) string {
	if b == nil {
		return ""
	}
	var lines []string
	for _, f := range b.Filters {
		pre := "set firewall family " + f.Family + " filter " + f.Name + " term "
		for _, t := range f.Terms {
			for _, s := range t.From {
				lines = append(lines, pre+t.Name+" from "+s.Words)
			}
			for _, s := range t.Then {
				lines = append(lines, pre+t.Name+" then "+s.Words)
			}
			if t.Pos != nil {
				lines = append(lines, FWInsert{f.Family, f.Name, t.Name, t.Pos.Before, t.Pos.Ref}.Text())
			}
		}
	}
	for _, d := range b.NotManaged {
		lines = append(lines, d.text())
	}
	if len(lines) == 0 {
		return ""
	}
	return strings.Join(lines, "\n") + "\n"
}

// firewallTemplate is the text 'edit' opens for a new firewall block: the
// grammar and an example, as comments.
func firewallTemplate(level string) string {
	l := []string{
		"# The firewall block of this " + level + " (Junos). One statement per line; blank lines",
		"# and lines that start with '#' are comments. Save to install it (the check runs",
		"# first); quit without saving to leave things as they are.",
		"#",
		"# What a firewall block states (add-only: a match the device's term lacks is added, a",
		"# changed terminating action replaces the old one, a term the device lacks is typed",
		"# where its insert line says; everything else of the device's filters is its own):",
		"#",
		"#   set firewall family inet|inet6 filter <F> term <T> from <match>",
		"#   set firewall family inet|inet6 filter <F> term <T> then <action>",
		"#   insert firewall family inet|inet6 filter <F> term <T> before|after term <U>",
		"#   delete firewall family inet|inet6 filter <F> [term <T>]   (not managed on this device)",
		"#",
		"# A match: source-address, destination-address or address with a prefix;",
		"# source-prefix-list, destination-prefix-list or prefix-list with the name of a list",
		"# (each of these six may end in 'except'); protocol (next-header in inet6); port,",
		"# source-port, destination-port (a name, a number or a range), and the -except of",
		"# each; tcp-established; tcp-initial. An action: accept, discard, reject, next term,",
		"# count <name>, log, syslog, policer <name> (a policer the device has). One value in",
		"# a statement; several values are several statements, and the device reads them as an",
		"# or. Write the name Junos prints (ssh, not 22; tcp, not 6).",
		"#",
		"# A new term needs its place (an insert line). The device's other terms, and the",
		"# matches of a term that the block does not state, stay as they are: a term the device",
		"# has with a match the block lacks is narrower than the block reads, and the plan says",
		"# so. tacctl never attaches a filter to an interface or detaches one: that is manual",
		"# and device specific (D340). Do not name the filter tacctl renders itself (the",
		"# management filter, MGMT-ACL unless 'scope mgmt-acl <scope> juniper-name' says otherwise):",
		"# check, set and edit refuse it. Other names of filters, terms and prefix lists are",
		"# yours: tacctl gives none a meaning.",
		"#",
		"# Good practice (docs/devices/junos-management-access.md): one prefix list for each",
		"# purpose, read by the terms; every accept names a protocol and a port beside its",
		"# source, not the source alone; the filter ends in a term that counts, logs and",
		"# discards, since a filter discards what no term accepts, so one accept term drops",
		"# everything else (routing, AAA and NTP answers included: give each its own term).",
		"#",
		"# Example (remove the '# ' to use it):",
		"#",
		"# set firewall family inet filter protect-re term allow-ssh from source-prefix-list mgmt-hosts",
		"# set firewall family inet filter protect-re term allow-ssh from protocol tcp",
		"# set firewall family inet filter protect-re term allow-ssh from destination-port ssh",
		"# set firewall family inet filter protect-re term allow-ssh then accept",
		"# set firewall family inet filter protect-re term allow-snmp from source-prefix-list snmp-pollers",
		"# set firewall family inet filter protect-re term allow-snmp from protocol udp",
		"# set firewall family inet filter protect-re term allow-snmp from destination-port snmp",
		"# set firewall family inet filter protect-re term allow-snmp then accept",
		"# insert firewall family inet filter protect-re term allow-snmp after term allow-ssh",
		"# set firewall family inet filter protect-re term discard-rest then count re-discarded",
		"# set firewall family inet filter protect-re term discard-rest then log",
		"# set firewall family inet filter protect-re term discard-rest then discard",
	}
	return strings.Join(l, "\n") + "\n"
}
