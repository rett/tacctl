package lifecycle

// The three forms of a Junos configuration block 0.2.31 added (D338), in a
// rollback. Every older release refuses all three:
//
//   - the policy-options block and the firewall block: 'config validate'
//     reports an error for the name in blocks.<scope>.juniper and
//     blocks_device.<device>.juniper, and the block is no block there;
//   - the 'add snmp community <string> clients <prefix> [restrict]' line of an
//     snmp block, which the older grammar refuses ("a block holds 'set' and
//     'delete' statements only"), and its 'absent snmp community <string>
//     clients <prefix>' line (D337), which it refuses the same way.
//
// What the older release does with a block it reads is the owner's text, so
// the rollback converts it without widening or removing anything a device
// has, and without ever turning an add line into a set line (a set owns the
// community whole and its plan deletes the clients it does not state):
//
//   - the policy-options and firewall files of every scope and device move to
//     <state>/blocks-rolled-back[-N] (the same tree, 0600, directories
//     0700), where the older release neither reads nor reports them, and the
//     names leave every list in tacctl.yaml (a list left empty is removed);
//   - an snmp block with add or absent lines is written again with those
//     lines turned into '# ' comments, the original, whole, going to the same
//     directory. A block that states nothing else is moved whole and leaves
//     its list. An absent line is kept back like an add line and never turned
//     into anything else.
//
// The rollback deletes nothing from a device, and the older release neither
// types the moved entries and clients again nor deletes them (an add line
// owned nothing), but for a community that a set line of a block states, which
// the older release owns whole. Both cases have a warning of their own that
// names the lines: a client an add line typed into such a community, which the
// older plan lists as an extra and deletes, and a client the scope's set states
// and a device's absent line kept off that device, which the older release
// renders again and its next plan types.
//
// --apply takes the snapshot first (the files are converted), and the plan
// is idempotent: once the files are converted the next dry run has nothing.
// To get the blocks back after installing 0.2.31 again, 'set <block> --file'
// of the moved copy (the plan and the apply print each command).

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/rett/tacctl/internal/blocks"
	"github.com/rett/tacctl/internal/conf"
)

// blocksRelease is the release that added the three forms (its entry in
// rollbackAdditions).
const blocksRelease = "0.2.31"

// blocksKeptName is the directory, beside the blocks, the converted
// originals go to.
const blocksKeptName = "blocks-rolled-back"

// blockFileConv is one block file the rollback converts.
type blockFileConv struct {
	level blocks.Level
	label string // "scope lab" or "device jsw1.lab.example.net"
	block string
	orig  []byte
	// conv is the text written back in place; nil: the file leaves the store.
	conv []byte
	// lines say what stops being managed, elided; adds is how many add lines
	// and absents how many absent lines (snmp only).
	lines   []string
	adds    int
	absents int
}

// blockListEdit is one list of tacctl.yaml that changes: keep is the list
// afterwards, empty for a list that goes.
type blockListEdit struct {
	key  string
	keep []string
	gone []string
}

// planBlocksSince0231 reads the blocks of the store and the lists of
// tacctl.yaml. It writes nothing. A file that cannot be read is a refusal: a
// form the older release refuses must not stay unseen.
func (p *RollbackPlan) planBlocksSince0231() error {
	if p.target() == RollbackTarget {
		// 0.2.3 has no blocks: every blocks key goes with the key list and
		// the files stay, unused.
		return nil
	}
	st := blocks.NewStore(p.in.Paths.BlocksDir)
	type lv struct {
		level blocks.Level
		label string
	}
	var levels []lv
	if scopes, err := st.Scopes(); err == nil {
		for _, s := range scopes {
			levels = append(levels, lv{blocks.ScopeLevel(s), "scope " + s})
		}
	}
	if devs, err := st.Devices(); err == nil {
		for _, d := range devs {
			levels = append(levels, lv{blocks.DeviceLevel(d), "device " + d})
		}
	}
	var snmpText = map[string]string{}
	for _, l := range levels {
		for _, b := range []string{blocks.BlockPolicyOptions, blocks.BlockFirewall, blocks.BlockSNMP} {
			data, err := st.Read(l.level, blocks.VendorJuniper, b)
			if err != nil {
				if err == blocks.ErrNotFound {
					continue
				}
				return &RollbackRefusal{Lines: []string{
					"A configuration block cannot be read, so a statement " + p.target() + " refuses cannot be ruled out (" + strings.TrimSuffix(strings.Join(strings.Fields(err.Error()), " "), ".") + "); fix it first (tacctl config validate)."}}
			}
			text := string(data)
			if b == blocks.BlockSNMP {
				snmpText[l.label] = text
			}
			c := blockFileConv{level: l.level, label: l.label, block: b, orig: data}
			switch b {
			case blocks.BlockPolicyOptions:
				c.lines = describePolicyOptions(text)
				c.absents = countAbsent(text, "policy-options")
			case blocks.BlockFirewall:
				c.lines = describeFirewall(text)
			case blocks.BlockSNMP:
				conv, adds, lines, whole := commentOutAdds(text)
				if adds == 0 {
					continue
				}
				c.absents = countAbsent(text, "snmp")
				c.adds, c.lines = adds-c.absents, lines
				if !whole {
					c.conv = []byte(conv)
				}
			}
			p.blockFiles = append(p.blockFiles, c)
		}
	}
	// A client an add line states, of a community another block owns with
	// set: named in a warning.
	p.blockOwned = ownedAddedCommunities(snmpText, p.blockFiles)
	// A client a device's absent line keeps off that device and a scope's set
	// states: the older release types it again.
	p.blockAbsent = absentClientsSetElsewhere(snmpText, p.blockFiles)

	// The lists of tacctl.yaml: policy-options everywhere, and snmp where the
	// file leaves the store.
	moved := map[string]bool{}
	for _, c := range p.blockFiles {
		if c.block == blocks.BlockSNMP && c.conv == nil {
			moved[c.label] = true
		}
	}
	cf := p.in.Conf
	edit := func(key, label string) {
		cur := cf.GetList(key)
		if len(cur) == 0 {
			return
		}
		var keep, gone []string
		for _, b := range cur {
			if b == blocks.BlockPolicyOptions || b == blocks.BlockFirewall || (b == blocks.BlockSNMP && moved[label]) {
				gone = append(gone, b)
				continue
			}
			keep = append(keep, b)
		}
		if len(gone) > 0 {
			p.blockLists = append(p.blockLists, blockListEdit{key: key, keep: keep, gone: gone})
		}
	}
	for _, s := range cf.GetKeys("blocks") {
		edit(conf.BlocksPath(s, blocks.VendorJuniper), "scope "+s)
	}
	for _, k := range cf.GetKeys(conf.BlocksDeviceTop) {
		edit(conf.BlocksDevicePrefix+k+"."+blocks.VendorJuniper, "device "+strings.ToLower(conf.HoldDevice(k)))
	}
	if len(p.blockFiles) > 0 {
		p.blockKept = p.blocksKeptRoot()
	}
	return nil
}

// blocksKeptRoot is the first directory beside the blocks, from
// blocks-rolled-back on, that does not exist yet.
func (p *RollbackPlan) blocksKeptRoot() string {
	base := filepath.Join(filepath.Dir(p.in.Paths.BlocksDir), blocksKeptName)
	dir := base
	for i := 2; ; i++ {
		if _, err := os.Lstat(dir); err != nil {
			return dir
		}
		dir = base + "-" + strconv.Itoa(i)
	}
}

// BlocksConverted is how many block files the rollback converts (moved or
// written again) and how many lists of tacctl.yaml it edits.
func (p *RollbackPlan) BlocksConverted() (files, lists int) {
	return len(p.blockFiles), len(p.blockLists)
}

// BlocksKeptDir is where the originals go ("" when there are none).
func (p *RollbackPlan) BlocksKeptDir() string { return p.blockKept }

// BlocksRestoreCommands are the commands that put each converted block back
// once 0.2.31 is installed again, one per file.
func (p *RollbackPlan) BlocksRestoreCommands() []string {
	var out []string
	kept := blocks.NewStore(p.blockKept)
	for _, c := range p.blockFiles {
		path, err := kept.Path(c.level, blocks.VendorJuniper, c.block)
		if err != nil {
			continue
		}
		out = append(out, restoreCommand(c, path))
	}
	return out
}

func restoreCommand(c blockFileConv, path string) string {
	if c.level.IsDevice() {
		return "tacctl device block " + c.level.Device + " set " + c.block + " --file " + path
	}
	return "tacctl scope block " + c.level.Scope + " " + blocks.VendorJuniper + " set " + c.block + " --file " + path
}

// addBlocksSince0231 adds the steps and the warnings to the plan of any
// target that reads blocks.
func (p *RollbackPlan) addBlocksSince0231() {
	if len(p.blockFiles) == 0 && len(p.blockLists) == 0 {
		return
	}
	target := p.target()
	if len(p.blockLists) > 0 {
		s := RollbackStep{Title: p.in.Paths.Overrides + ": take the blocks " + target + " does not know out of the lists in force", Todo: true}
		for _, l := range p.blockLists {
			s.Lines = append(s.Lines, "remove "+strings.Join(l.gone, ", ")+" from "+l.key+blockListTail(l))
		}
		s.Lines = append(s.Lines, "("+target+"'s 'config validate' reports a block it does not know in a list as an error)")
		p.insertBefore("leave every other file untouched", s)
	}
	if len(p.blockFiles) > 0 {
		s := RollbackStep{Title: p.in.Paths.BlocksDir + ": convert the blocks " + target + " does not read", Todo: true}
		for _, c := range p.blockFiles {
			s.Lines = append(s.Lines, c.stepLine(target))
		}
		s.Lines = append(s.Lines, "the originals, whole, go to "+p.blockKept+" (the same tree, 0600), which "+target+" neither reads nor reports")
		p.insertBefore("leave every other file untouched", s)
		for i := range p.Steps {
			if p.Steps[i].Title == "leave every other file untouched" && len(p.Steps[i].Lines) > 0 {
				p.Steps[i].Lines[0] = strings.Replace(p.Steps[i].Lines[0], "the blocks,", "the other blocks,", 1)
			}
		}
	}

	var lines []string
	lines = append(lines, target+" refuses what these blocks state (an add line of an snmp block, the policy-options and firewall blocks), so it is taken out of what tacctl manages:")
	absent, absentSNMP := false, false
	for _, c := range p.blockFiles {
		lines = append(lines, "  "+c.label+", "+c.block+": "+c.summary())
		for _, l := range c.lines {
			lines = append(lines, "      "+l)
		}
		absent = absent || c.absents > 0
		absentSNMP = absentSNMP || c.absents > 0 && c.block == blocks.BlockSNMP
	}
	if absent {
		l := "An absent line is kept back like an add line and is never turned into anything else: " + target + " does not read it, so nothing keeps the entry it names off a device."
		if absentSNMP {
			l += " In a community that a block states with set, the set lines alone decide there: " + target + " deletes a client they do not state and types one they do."
		}
		lines = append(lines, l)
	}
	types := target + " types none of these entries and clients again and removes none of them"
	if len(p.blockOwned) > 0 || len(p.blockAbsent) > 0 {
		types += ", but for the clients the warnings below name"
	} else if absentSNMP {
		types += ", but for a community a block states with set"
	}
	lines = append(lines,
		"Nothing is deleted from a device, and no add line becomes a set line: the rollback changes no device. "+types+", and the converted files are ones it reads.",
		"After 0.2.31 is installed again, put each block back with its original (the commands are printed after --apply and listed here), then check it with 'tacctl scope block <scope> juniper check <block>':")
	for _, cmd := range p.BlocksRestoreCommands() {
		lines = append(lines, "  "+cmd)
	}
	p.Warnings = append(p.Warnings, RollbackWarning{Title: "Blocks " + target + " does not read stop being managed", Lines: lines})

	if len(p.blockOwned) > 0 {
		w := []string{"These add lines state a client of a community that another block states with set; its owner is that block, so " + target + "'s plan lists the client the add line typed as an extra of the community and deletes it when the plan is applied:"}
		for _, o := range p.blockOwned {
			w = append(w, "  "+o)
		}
		w = append(w, "State the client with set in the block that owns the community (tacctl scope block <scope> juniper edit snmp, or tacctl device block <device> edit snmp) before the next plan on "+target+"; the rollback changes no device.")
		p.Warnings = append(p.Warnings, RollbackWarning{Title: "A community owned by one block has clients another adds", Lines: w})
	}

	if len(p.blockAbsent) > 0 {
		w := []string{"These absent lines keep a client off one device that the block of a scope states with set. Without the line " + target + " renders the client for the device again when the device is in that scope, and its next plan types it: the address can read the device over SNMP again."}
		for _, a := range p.blockAbsent {
			w = append(w, "  "+a)
		}
		w = append(w, "Before the next plan on "+target+", take the client out of the scope's block (tacctl scope block <scope> juniper edit snmp), or state the community whole, without it, in the device's (tacctl device block <device> edit snmp); the rollback changes no device.")
		p.Warnings = append(p.Warnings, RollbackWarning{Title: "A client a device's block requires absent is stated by its scope's", Lines: w})
	}
}

func blockListTail(l blockListEdit) string {
	if len(l.keep) == 0 {
		return " (nothing is left in the list, so the key goes)"
	}
	return " (" + strings.Join(l.keep, ", ") + " stays)"
}

func (c blockFileConv) summary() string {
	switch {
	case c.block == blocks.BlockPolicyOptions || c.block == blocks.BlockFirewall:
		return "moved out of the store"
	case c.conv == nil:
		return c.lineCounts() + ", the block states nothing else: moved out of the store"
	}
	return c.lineCounts() + " written as comments"
}

// lineCounts says how many add and how many absent lines a block holds.
func (c blockFileConv) lineCounts() string {
	var parts []string
	if c.adds > 0 {
		parts = append(parts, strconv.Itoa(c.adds)+" add "+plural(c.adds, "line", "lines"))
	}
	if c.absents > 0 {
		parts = append(parts, strconv.Itoa(c.absents)+" absent "+plural(c.absents, "line", "lines"))
	}
	return strings.Join(parts, " and ")
}

func (c blockFileConv) stepLine(target string) string {
	return c.label + ", " + c.block + ": " + c.summary()
}

// insertBefore puts a step before the one titled before, or last.
func (p *RollbackPlan) insertBefore(before string, s RollbackStep) {
	at := len(p.Steps)
	for i := range p.Steps {
		if p.Steps[i].Title == before {
			at = i
			break
		}
	}
	p.Steps = slices.Insert(p.Steps, at, s)
}

// applyBlocksSince0231 writes the conversion: the originals first, then the
// lists, then the files, so that a run that stops half way is finished by the
// next one (the dry run reads the files again).
func (p *RollbackPlan) applyBlocksSince0231() ([]string, error) {
	var done []string
	if len(p.blockFiles) == 0 && len(p.blockLists) == 0 {
		return nil, nil
	}
	pt := p.in.Paths
	if len(p.blockFiles) > 0 {
		kept := blocks.NewStore(p.blockKept)
		for _, c := range p.blockFiles {
			if err := kept.Write(c.level, blocks.VendorJuniper, c.block, c.orig); err != nil {
				return done, fmt.Errorf("%s: %s", p.blockKept, strings.Join(strings.Fields(err.Error()), " "))
			}
		}
		if err := os.Chmod(p.blockKept, 0o700); err != nil {
			return done, err
		}
		done = append(done, fmt.Sprintf("%s: kept the original of %d %s", p.blockKept, len(p.blockFiles), plural(len(p.blockFiles), "block", "blocks")))
	}
	for _, l := range p.blockLists {
		var err error
		if len(l.keep) == 0 {
			err = p.in.Conf.Unset(l.key)
		} else {
			err = p.in.Conf.SetList(l.key, l.keep)
		}
		if err != nil {
			return done, fmt.Errorf("%s: %w", pt.Overrides, err)
		}
	}
	if len(p.blockLists) > 0 {
		done = append(done, fmt.Sprintf("%s: took a block out of %d %s", pt.Overrides, len(p.blockLists), plural(len(p.blockLists), "list", "lists")))
	}
	st := blocks.NewStore(pt.BlocksDir)
	moved, written := 0, 0
	for _, c := range p.blockFiles {
		if c.conv == nil {
			if err := st.Remove(c.level, blocks.VendorJuniper, c.block); err != nil {
				return done, fmt.Errorf("%s: %s", pt.BlocksDir, strings.Join(strings.Fields(err.Error()), " "))
			}
			moved++
			continue
		}
		if err := st.Write(c.level, blocks.VendorJuniper, c.block, c.conv); err != nil {
			return done, fmt.Errorf("%s: %s", pt.BlocksDir, strings.Join(strings.Fields(err.Error()), " "))
		}
		written++
	}
	if moved > 0 {
		done = append(done, fmt.Sprintf("%s: moved %d %s out of the store", pt.BlocksDir, moved, plural(moved, "block", "blocks")))
	}
	if written > 0 {
		done = append(done, fmt.Sprintf("%s: wrote %d %s with the add lines as comments", pt.BlocksDir, written, plural(written, "block", "blocks")))
	}
	return done, nil
}

// communityLine reads one line of an snmp block with the grammar's own word
// splitter (a quoted community string with a blank is one word): the verb,
// the community string and the words after it, for a line that states
// 'snmp community <string>'. ok is false for any other line, and for one the
// grammar cannot split.
func communityLine(raw string) (verb, name string, rest []string, ok bool) {
	w, split := blocks.SplitLine(raw)
	if !split || len(w) < 4 || w[1] != "snmp" || w[2] != "community" {
		return "", "", nil, false
	}
	switch w[0] {
	case "set", "add", "absent", "delete":
		return w[0], w[3], w[4:], true
	}
	return "", "", nil, false
}

// isAddLine is whether a line starts with the word add, split or not, or is
// an absent line of the snmp block (0.2.31 added both, and the older grammar
// refuses both: they are kept back the same way).
func isAddLine(raw string) bool {
	f := strings.Fields(raw)
	return len(f) > 0 && (f[0] == "add" || f[0] == "absent" && len(f) > 1 && f[1] == "snmp")
}

// countAbsent is how many absent lines of the hierarchy a block holds.
func countAbsent(text, hierarchy string) int {
	n := 0
	for _, raw := range strings.Split(text, "\n") {
		if f := strings.Fields(raw); len(f) > 1 && f[0] == "absent" && f[1] == hierarchy {
			n++
		}
	}
	return n
}

// communityMarks numbers the communities of a block in the order it first
// states them, as 'show' does, and says them as marks: nothing of a string.
type communityMarks map[string]int

func (m communityMarks) of(name string) string {
	n, ok := m[name]
	if !ok {
		n = len(m) + 1
		m[name] = n
	}
	return "<secret:" + strconv.Itoa(n) + ">"
}

// addLineShown is an add line as the plan names it: the community as a mark
// and the rest of a well formed line; a line that does not parse as an add
// line of a community is named by its number alone, with nothing of its text.
func addLineShown(marks communityMarks, raw string, n int) string {
	verb, name, rest, ok := communityLine(raw)
	tail, shown := addTail(rest)
	if verb == "absent" && len(rest) != 2 {
		shown = false // an absent line has no restrict word
	}
	if !ok || (verb != "add" && verb != "absent") || !shown {
		what := "an add line"
		if f := strings.Fields(raw); len(f) > 0 && f[0] == "absent" {
			what = "an absent line"
		}
		return "line " + strconv.Itoa(n) + ": " + what + " that does not parse (not shown)"
	}
	return verb + " snmp community " + marks.of(name) + " " + tail
}

// addTail is the words after the string of an add line when they are what
// the grammar takes, 'clients <prefix> [restrict]': nothing else is ever
// shown, since a word of a line that does not parse could be a secret.
func addTail(rest []string) (string, bool) {
	if len(rest) < 2 || len(rest) > 3 || rest[0] != "clients" || (len(rest) == 3 && rest[2] != "restrict") {
		return "", false
	}
	if _, err := netip.ParsePrefix(rest[1]); err != nil {
		return "", false
	}
	return strings.Join(rest, " "), true
}

// commentOutAdds turns every add line of an snmp block into a comment. It
// returns the text, the number of lines, the lines as the plan names them
// (the community string elided as <secret:N>, numbered in the order the block
// first states a community) and whether the block states nothing else. The
// words of a line are the grammar's own: a string with a blank is one word.
func commentOutAdds(text string) (out string, adds int, lines []string, whole bool) {
	marks := communityMarks{}
	stated := 0
	var b strings.Builder
	for i, raw := range strings.SplitAfter(text, "\n") {
		line := strings.TrimSpace(raw)
		switch {
		case isAddLine(line):
			adds++
			lines = append(lines, addLineShown(marks, line, i+1))
			b.WriteString("# " + line + "\n")
			continue
		case line == "" || strings.HasPrefix(line, "#"):
		default:
			if _, name, _, ok := communityLine(line); ok {
				marks.of(name)
			}
			stated++
		}
		b.WriteString(raw)
	}
	return b.String(), adds, lines, stated == 0
}

// describeFirewall names the filters a firewall block holds and the terms,
// never more (a block can hold many).
func describeFirewall(text string) []string {
	var order []string
	terms := map[string]map[string]bool{}
	var dels int
	for _, raw := range strings.Split(text, "\n") {
		f := strings.Fields(raw)
		if len(f) >= 6 && f[1] == "firewall" && f[2] == "family" && f[4] == "filter" {
			k := f[3] + " " + f[5]
			switch f[0] {
			case "set":
				if terms[k] == nil {
					terms[k] = map[string]bool{}
					order = append(order, k)
				}
				if len(f) >= 8 && f[6] == "term" {
					terms[k][f[7]] = true
				}
			case "delete":
				dels++
			}
		}
	}
	var out []string
	for _, k := range order {
		n := len(terms[k])
		out = append(out, "filter "+strings.Split(k, " ")[1]+" ("+strings.Split(k, " ")[0]+"): "+strconv.Itoa(n)+" "+plural(n, "term", "terms"))
	}
	if dels > 0 {
		out = append(out, strconv.Itoa(dels)+" delete "+plural(dels, "line", "lines")+" (not managed on the device)")
	}
	return out
}

// describePolicyOptions names the lists a policy-options block holds and the
// entries, never more (no entry is a secret, but a block can hold many).
func describePolicyOptions(text string) []string {
	var order []string
	count := map[string]int{}
	var dels, absents int
	for _, raw := range strings.Split(text, "\n") {
		f := strings.Fields(raw)
		if len(f) >= 4 && f[1] == "policy-options" && f[2] == "prefix-list" {
			switch f[0] {
			case "set":
				if _, ok := count[f[3]]; !ok {
					order = append(order, f[3])
				}
				count[f[3]]++
			case "delete":
				dels++
			}
		}
		if len(f) >= 4 && f[0] == "absent" && f[1] == "policy-options" && f[2] == "prefix-list" {
			absents++
		}
	}
	var out []string
	for _, n := range order {
		out = append(out, "prefix list "+n+": "+strconv.Itoa(count[n])+" "+plural(count[n], "entry", "entries"))
	}
	if dels > 0 {
		out = append(out, strconv.Itoa(dels)+" delete "+plural(dels, "line", "lines")+" (not managed on the device)")
	}
	if absents > 0 {
		out = append(out, strconv.Itoa(absents)+" absent "+plural(absents, "line", "lines")+" (the entry stays on the device)")
	}
	return out
}

// ownedAddedCommunities names the add lines, elided, of a community that a
// set line of another block states. Communities are told apart by the whole
// string as the grammar reads it ("a b" quoted is one string, and x and "x"
// are the same one); a line that does not parse is named by nothing here.
func ownedAddedCommunities(snmp map[string]string, files []blockFileConv) []string {
	owner := map[string][]string{}
	for label, text := range snmp {
		for _, raw := range strings.Split(text, "\n") {
			if verb, name, _, ok := communityLine(raw); ok && verb == "set" && !slices.Contains(owner[name], label) {
				owner[name] = append(owner[name], label)
			}
		}
	}
	var out []string
	for _, c := range files {
		if c.block != blocks.BlockSNMP {
			continue
		}
		marks := communityMarks{}
		for _, raw := range strings.Split(snmp[c.label], "\n") {
			verb, name, rest, ok := communityLine(raw)
			if !ok {
				continue
			}
			mark := marks.of(name)
			tail, shown := addTail(rest)
			if verb != "add" {
				continue
			}
			if !shown {
				tail = "(not shown)"
			}
			var others []string
			for _, l := range owner[name] {
				if l != c.label {
					others = append(others, l)
				}
			}
			if len(others) > 0 {
				out = append(out, c.label+": add snmp community "+mark+" "+tail+" (set in the block of "+strings.Join(others, ", ")+")")
			}
		}
	}
	return out
}

// absentClientsSetElsewhere names the absent lines, elided, of the devices'
// blocks whose client the set line of a scope's block states: the line alone
// keeps the client off the device. A scope's own absent line is none (a
// device's set wins over it in this release too), and neither is the line of a
// device whose block states the community with set or takes it out with
// delete: the scope's object is not used there, in either release. Which scope
// a device is in is not looked up, as for the add lines.
func absentClientsSetElsewhere(snmp map[string]string, files []blockFileConv) []string {
	type client struct{ name, prefix string }
	owner := map[client][]string{}
	for label, text := range snmp {
		if !strings.HasPrefix(label, "scope ") {
			continue
		}
		for _, raw := range strings.Split(text, "\n") {
			verb, name, rest, ok := communityLine(raw)
			if !ok || verb != "set" || len(rest) < 2 || rest[0] != "clients" {
				continue
			}
			k := client{name, clientPrefix(rest[1])}
			if !slices.Contains(owner[k], label) {
				owner[k] = append(owner[k], label)
			}
		}
	}
	var out []string
	for _, c := range files {
		if c.block != blocks.BlockSNMP || !c.level.IsDevice() {
			continue
		}
		lines := strings.Split(snmp[c.label], "\n")
		own := map[string]bool{}
		for _, raw := range lines {
			if verb, name, rest, ok := communityLine(raw); ok && (verb == "set" || verb == "delete" && len(rest) == 0) {
				own[name] = true
			}
		}
		marks := communityMarks{}
		for _, raw := range lines {
			verb, name, rest, ok := communityLine(raw)
			if !ok {
				continue
			}
			mark := marks.of(name)
			tail, shown := addTail(rest)
			if verb != "absent" || !shown || len(rest) != 2 || own[name] {
				continue
			}
			if by := owner[client{name, clientPrefix(rest[1])}]; len(by) > 0 {
				slices.Sort(by)
				out = append(out, c.label+": absent snmp community "+mark+" "+tail+" (set in the block of "+strings.Join(by, ", ")+")")
			}
		}
	}
	return out
}

// clientPrefix is the canonical text of a client's prefix; text that is none
// is returned as it is.
func clientPrefix(s string) string {
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked().String()
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return netip.PrefixFrom(a, a.BitLen()).String()
	}
	return s
}
