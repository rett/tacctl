package devapply

// The answers of a device with more than one member (a virtual chassis, two
// routing engines, a chassis cluster): a command that runs on every member
// prints one block per member, the member's label and its text on the next
// line, 'fpc0: ' and then 'configuration check succeeds'. The readers of a
// commit's answer take these blocks; an answer without a label reads as it
// always did. A device of exactly one member (a virtual chassis of one
// prints 'fpc0:' in 'show version') answers like a single device, without a
// label, and takes a block labelled with that member too (plainOK).
//
// The local (master) member of a virtual chassis of two or more members
// answers without a label [C]: its first lines come before the first label,
// every other member's label opens a group of lines up to the next label,
// and the master's last line ends the last group. The member that no label
// names owns the lines no label opens (unlabelledOwner, chassisReply).

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// reMemberLabel is the line that opens a member's answer: the kind of
// member and its number, the forms the captures show ('fpc0:' of a virtual
// chassis, 're1:' of two routing engines, 'node0:' of a cluster). Group 1 is
// the label, group 2 its kind.
var reMemberLabel = regexp.MustCompile(`^((fpc|re|node)[0-9]+):$`)

// memberText is what one member printed, in order.
type memberText struct {
	label string
	texts []string
}

// splitMembers separates an answer into the lines no label opens and the
// members' lines, in the order the members first appear. A member's answer
// is the line after its label; a label with no line (the end of the answer,
// or another label) is a fault, named in why, and so are labels of two kinds
// in one answer.
func splitMembers(body []string) (plain []string, members []*memberText, why string) {
	nb := nonBlank(body)
	byLabel := map[string]*memberText{}
	kind := ""
	for i := 0; i < len(nb); i++ {
		l := strings.TrimSpace(nb[i])
		m := reMemberLabel.FindStringSubmatch(l)
		if m == nil {
			plain = append(plain, l)
			continue
		}
		if kind != "" && m[2] != kind {
			return plain, members, fmt.Sprintf("labels of two kinds, %s and %s", members[0].label, m[1])
		}
		kind = m[2]
		if i+1 >= len(nb) || reMemberLabel.MatchString(strings.TrimSpace(nb[i+1])) {
			return plain, members, fmt.Sprintf("member %s has no answer", m[1])
		}
		i++
		mt := byLabel[m[1]]
		if mt == nil {
			mt = &memberText{label: m[1]}
			byLabel[m[1]] = mt
			members = append(members, mt)
		}
		mt.texts = append(mt.texts, cut(strings.TrimSpace(nb[i])))
	}
	return plain, members, ""
}

// memberLabels reads the labels of a 'show version' answer: the lines that
// open a member's block, in order, none for a single device. Two kinds, or a
// label twice, is an error.
func memberLabels(ls []string) ([]string, error) {
	var labels []string
	kind := ""
	for _, l := range ls {
		m := reMemberLabel.FindStringSubmatch(strings.TrimSpace(l))
		if m == nil {
			continue
		}
		if kind != "" && m[2] != kind {
			return nil, fmt.Errorf("show version: labels of two kinds, %s and %s: %w", labels[0], m[1], ErrUnrecognised)
		}
		if slices.Contains(labels, m[1]) {
			return nil, fmt.Errorf("show version: member %s twice: %w", m[1], ErrUnrecognised)
		}
		kind = m[2]
		labels = append(labels, m[1])
	}
	return labels, nil
}

// setFault compares the labels an answer names with the members the
// pre-flight's 'show version' listed: the missing and the unexpected ones
// are named. It is empty when they are the same set, and when the pre-flight
// listed none (a single device, which prints no label; an answer that names
// members there is judged by its blocks alone).
func setFault(set, got []string) string {
	if len(set) == 0 {
		return ""
	}
	var missing, unexpected []string
	for _, l := range set {
		if !slices.Contains(got, l) {
			missing = append(missing, l)
		}
	}
	for _, l := range got {
		if !slices.Contains(set, l) {
			unexpected = append(unexpected, l)
		}
	}
	var parts []string
	if len(missing) > 0 {
		parts = append(parts, "no answer from "+strings.Join(missing, ", "))
	}
	if len(unexpected) > 0 {
		parts = append(parts, "an answer from "+strings.Join(unexpected, ", ")+", which 'show version' did not list")
	}
	if len(parts) == 0 {
		return ""
	}
	return "the members that answered are not the chassis' (" + strings.Join(set, ", ") + "): " + strings.Join(parts, "; ")
}

// setKind is the kind of the members the pre-flight listed ('fpc', 're',
// 'node'), "" for none. Two routing engines answer a plain commit, without
// 'commit synchronize', with the single device's lines, so a set of kind re
// takes either that or its blocks; a virtual chassis (fpc) and a cluster
// (node) of two or more members answer with blocks (plainOK).
func setKind(set []string) string {
	if len(set) == 0 {
		return ""
	}
	if m := reMemberLabel.FindStringSubmatch(set[0] + ":"); m != nil {
		return m[2]
	}
	return ""
}

// plainOK reports whether an answer without a member label is read for the
// set the pre-flight listed: the plain lines of a single device. It is for
// no members, for exactly one member of any kind (a virtual chassis of one
// member prints the header 'fpc0:' in 'show version' and answers a commit
// like a single device; a block labelled with that member is read too, and
// a label of another member is not), and for two routing engines. A chassis
// or a cluster of two or more members must name every member, except that
// the master of a chassis answers without a label (unlabelledOwner).
func plainOK(set []string) bool {
	return len(set) < 2 || setKind(set) == "re"
}

// labelsOf are the labels of the members of an answer.
func labelsOf(members []*memberText) []string {
	var ls []string
	for _, m := range members {
		ls = append(ls, m.label)
	}
	return ls
}

// checkAnswer reads the answer of 'commit check': 'configuration check
// succeeds' alone, or one block of it for every member and nothing else. set
// is the members 'show version' listed (none for a single device): the
// answer then names exactly those, each once; for one member and for two
// routing engines the plain answer is read too (plainOK), and so are the
// lines of a chassis' master (chassisReply). why names the member and the
// text that is no success, or the missing and unexpected members (empty
// when the answer has no member or is whole).
func checkAnswer(body []string, set []string) (ok bool, why string) {
	plain, members, why := splitMembers(body)
	switch {
	case why != "":
		return false, why
	case len(members) == 0 && !plainOK(set):
		return false, setFault(set, nil)
	case len(members) == 0:
		return exactly(body, textCheckOK), ""
	}
	if owner, why := unlabelledOwner(set, labelsOf(members), plain); owner != "" || why != "" {
		if why != "" {
			return false, why
		}
		return chassisReply(set, owner, body, nil)
	}
	for _, m := range members {
		for i, t := range m.texts {
			if t != textCheckOK {
				return false, fmt.Sprintf("member %s answered %q", m.label, t)
			}
			if i > 0 {
				return false, fmt.Sprintf("member %s answered %q twice", m.label, t)
			}
		}
	}
	if len(plain) > 0 {
		return false, fmt.Sprintf("a line %q outside the members' answers", cut(plain[0]))
	}
	if why := setFault(set, labelsOf(members)); why != "" {
		return false, why
	}
	return true, ""
}

// readCommitted reports whether a commit's answer is want, after the
// check's 'configuration check succeeds' that a commit prints first [C] (or
// without it). A chassis whose master answers without a label is read by
// chassisReply [C]. A device in which every member has a label is read
// by readBlocks for two members, a chassis or two routing engines (a label
// opens a block of lines, a member's blocks may be apart, the master's too,
// and every member prints the note [C]) and by readLines for the others (a
// line for each label: by analogy with the check's blocks); two routing
// engines are read by readLines too where the blocks refuse the answer. why names the member and the text that
// cannot be read. set is the members 'show version' listed (none for a
// single device): the answer names exactly those, and every one of them
// ends in 'commit complete', so the commit's members are the check's; for
// one member, and for two routing engines, the plain answer is read too
// (plainOK), and so are the lines of a chassis' master (chassisReply).
func readCommitted(body []string, set []string, want ...string) (ok bool, why string) {
	plain, members, why := splitMembers(body)
	switch {
	case why != "":
		return false, why
	case len(members) == 0 && !plainOK(set):
		return false, setFault(set, nil)
	case len(members) == 0:
		return exactly(body, append([]string{textCheckOK}, want...)...) || exactly(body, want...), ""
	}
	if owner, why := unlabelledOwner(set, labelsOf(members), plain); owner != "" || why != "" {
		if why != "" && !exactly(plain, notesOf(want)...) {
			return false, why
		}
		if owner != "" {
			return chassisReply(set, owner, body, want)
		}
	}
	if blocksOK(set) {
		ok, why = readBlocks(body, set, want)
		if ok || setKind(set) != "re" {
			return ok, why
		}
		// the one layout of two routing engines read before blocks were: the
		// note once, standing alone, and one line for each label. It is not
		// refused where nothing contradicts it; the reason given is the
		// blocks', the layout the device prints.
		if okLines, _ := readLines(plain, members, set, notesOf(want)); okLines {
			return true, ""
		}
		return false, why
	}
	ok, why = readLines(plain, members, set, notesOf(want))
	return ok, hintLarger(set, body, why)
}

// readLines reads the commit's answer of a device in which every member has
// a label, a line for each label: the layout the analogy of the check
// gives and two routing engines print. Every member's text is the check's
// success, optionally, then the commit's note, optionally, and last 'commit
// complete'; the note may also stand alone between the members' blocks,
// where the single device prints it.
func readLines(plain []string, members []*memberText, set, notes []string) (ok bool, why string) {
	// the stand-alone lines are the note, or none when the members print it
	inMembers := false
	var unfinished []string
	for _, m := range members {
		// every member's lines in order: check?, note?, complete
		stage := 0
		for _, t := range m.texts {
			rank := -1
			switch {
			case t == textCheckOK:
				rank = 1
			case len(notes) > 0 && t == notes[0]:
				rank, inMembers = 2, true
			case t == textCommitComplete:
				rank = 3
			}
			if rank < 0 {
				return false, fmt.Sprintf("member %s answered %q", m.label, t)
			}
			if rank <= stage {
				return false, fmt.Sprintf("member %s answered %q again or out of order", m.label, t)
			}
			stage = rank
		}
		if stage != 3 {
			unfinished = append(unfinished, m.label)
		}
	}
	if len(plain) > 0 && (len(notes) == 0 || inMembers || !exactly(plain, notes...)) {
		return false, fmt.Sprintf("a line %q outside the members' answers", cut(plain[0]))
	}
	if why := setFault(set, labelsOf(members)); why != "" {
		return false, why
	}
	if len(unfinished) > 0 {
		return false, fmt.Sprintf("member %s did not answer %q", unfinished[0], textCommitComplete)
	}
	if len(notes) > 0 && !inMembers && len(plain) == 0 {
		return false, fmt.Sprintf("no member and no line says %q", cut(notes[0]))
	}
	return true, ""
}

// blocksOK reports whether readBlocks reads the answer for this set: the
// members of a virtual chassis of exactly two and the two routing engines
// that commit with synchronize, the layouts with every member labelled that
// the captures show, and a stricter one than readLines reads (every member
// prints the note). Larger chassis are not read in blocks (hintLarger).
func blocksOK(set []string) bool {
	return len(set) == 2 && (setKind(set) == "fpc" || setKind(set) == "re")
}

// hintLarger adds to the reason of an answer that is refused what is known
// of the layouts not read: a label that appears twice in the answer of a
// chassis of three or more members, every member labelled, is the layout
// of two members' blocks [C], for which there is no capture of a larger
// chassis.
func hintLarger(set, body []string, why string) string {
	if why == "" || len(set) < 3 || setKind(set) != "fpc" {
		return why
	}
	seen := map[string]bool{}
	_, groups := splitGroups(body)
	for _, g := range groups {
		if seen[g.label] {
			return fmt.Sprintf("%s (a label appears twice: a chassis of %d members whose members all print a label is read in blocks for two members only; no capture of a larger one)", why, len(set))
		}
		seen[g.label] = true
	}
	return why
}

// readBlocks reads the commit's answer of two members in which every member,
// the master too, prints its label [C]: a virtual chassis of two members
// and two routing engines that commit with synchronize. A label opens a
// block, all the lines up to the next label; a member's blocks are joined
// in the order they appear, and the master's come apart: its check and the
// note first, the backup's block, and its 'commit complete' last:
//
//	fpc0:                               re0:
//	configuration check succeeds        configuration check succeeds
//	commit confirmed will be ...        commit confirmed will be ...
//	fpc1:                               re1:
//	commit complete                     commit complete
//	commit confirmed will be ...        commit confirmed will be ...
//	fpc0:                               re0:
//	commit complete                     commit complete
//
// The confirming commit holds the same without the note. Each member's
// joined lines are the check (optional, first), then the lines of want,
// 'commit complete' and the note (exactly when the commit has one), once
// each in either order (the master prints the note before its 'commit
// complete', the backup after: the two orders the captures show, so the
// rule is the set of lines and not their order), and nothing else; a second
// 'commit complete' or a second note in a member is a line twice. A member
// the set does not list and a member of the set that is not in the answer
// are refused with the member named.
//
// The two routing engines print one more note than the chassis does: Junos
// prints it once on its own, before the first label, for the commit, and
// then once in each member's block. That single line before the first label
// is read for a set of routing engines when the commit has a note (and is
// that note, once); any other line before the first label, a second note
// there, or a note where the commit has none, is refused as a line outside
// the members' answers (a chassis' head is the master's, unlabelled, read
// by chassisReply, and a labelled chassis has none).
func readBlocks(body []string, set []string, want []string) (ok bool, why string) {
	head, groups := splitGroups(body)
	if len(head) > 0 && (setKind(set) != "re" || !exactly(head, notesOf(want)...)) {
		return false, fmt.Sprintf("a line %q outside the members' answers", head[0])
	}
	var labels []string
	lines := map[string][]string{}
	for _, g := range groups {
		if _, ok := lines[g.label]; !ok {
			labels = append(labels, g.label)
		}
		lines[g.label] = append(lines[g.label], g.lines...)
	}
	// a line that is wrong is named before a member that is not done
	var unfinished string
	for _, l := range labels {
		bad, missing := blocksFault(l, lines[l], want)
		if bad != "" {
			return false, bad
		}
		if unfinished == "" {
			unfinished = missing
		}
	}
	if why := setFault(set, labels); why != "" {
		return false, why
	}
	return unfinished == "", unfinished
}

// blocksFault compares all the lines a member printed with the check
// (optional, first) and the lines it must hold once each in any order. bad
// names the first line that is none of them, comes twice or is out of order;
// missing, when no line is bad, the line the member did not print ('commit
// complete' first).
func blocksFault(member string, got, want []string) (bad, missing string) {
	left := slices.Clone(want)
	for i, t := range got {
		if t == textCheckOK {
			if i > 0 {
				return fmt.Sprintf("member %s answered %q again or out of order", member, t), ""
			}
			continue
		}
		if k := slices.Index(left, t); k >= 0 {
			left = slices.Delete(left, k, k+1)
			continue
		}
		if slices.Contains(want, t) {
			return fmt.Sprintf("member %s answered %q twice", member, t), ""
		}
		return fmt.Sprintf("member %s answered %q besides its own lines", member, t), ""
	}
	switch {
	case slices.Contains(left, textCommitComplete):
		return "", fmt.Sprintf("member %s did not answer %q", member, textCommitComplete)
	case len(left) > 0:
		return "", fmt.Sprintf("member %s did not answer %q", member, left[0])
	}
	return "", ""
}

// notesOf are the commit's notes among the lines a commit's answer is
// wanted to hold: all but 'commit complete'.
func notesOf(want []string) []string {
	var notes []string
	for _, w := range want {
		if w != textCommitComplete {
			notes = append(notes, w)
		}
	}
	return notes
}

// unlabelledOwner finds the member of a virtual chassis that answers
// without a label [C]. For a set of two or more members of kind fpc, when
// the answer has lines no label opens (plain) and exactly one member of the
// set has no block, those lines are that member's: the master, whose
// answer is not headed. It returns the member, or why the plain lines
// cannot be one's: every member has a block (they are a stray line), or
// more than one lacks one (which of them owns the lines cannot be told).
// Nothing else reads plain lines as a member's: a cluster, two routing
// engines and a single member keep their rules (plainOK), and so does an
// answer in which every member has a block.
func unlabelledOwner(set, labels, plain []string) (owner, why string) {
	if len(plain) == 0 || len(set) < 2 || setKind(set) != "fpc" {
		return "", ""
	}
	var missing []string
	for _, l := range set {
		if !slices.Contains(labels, l) {
			missing = append(missing, l)
		}
	}
	if len(missing) == 1 {
		return missing[0], ""
	}
	if len(missing) == 0 {
		return "", ""
	}
	return "", fmt.Sprintf("a line %q outside the members' answers: members %s all lack a block, so it cannot be the answer of one",
		cut(plain[0]), strings.Join(missing, ", "))
}

// lineGroup is the lines a label opens: all of them up to the next label
// or the end of the answer.
type lineGroup struct {
	label string
	lines []string
}

// splitGroups separates an answer into the lines before the first label
// and the groups the labels open.
func splitGroups(body []string) (head []string, groups []*lineGroup) {
	var cur *lineGroup
	for _, l := range nonBlank(body) {
		l = strings.TrimSpace(l)
		if m := reMemberLabel.FindStringSubmatch(l); m != nil {
			cur = &lineGroup{label: m[1]}
			groups = append(groups, cur)
			continue
		}
		if cur == nil {
			head = append(head, cut(l))
		} else {
			cur.lines = append(cur.lines, cut(l))
		}
	}
	return head, groups
}

// chassisReply reads the answer of a virtual chassis whose one member,
// owner, answers without a label [C]. The check of a chassis of three:
//
//	configuration check succeeds        the owner (the master)
//	fpc1:
//	configuration check succeeds
//	fpc2:
//	configuration check succeeds
//
// and a confirmed commit (the reply of 'commit' leaves out the note's
// lines):
//
//	configuration check succeeds        the owner: its check, then the note
//	commit confirmed will be ...
//	fpc1:
//	commit complete                     a member: complete, then the note
//	commit confirmed will be ...
//	fpc2:
//	commit complete
//	commit confirmed will be ...
//	commit complete                     the owner's last line, in the last group
//
// A label owns the lines up to the next label, so the owner's 'commit
// complete' reads as the last group's last line. want is nil for the check,
// else the commit's note (if it has one) and 'commit complete'. Every rule
// is strict, and the first line that breaks one is named with its member:
// the owner's head is the check (optional for a commit) and the note
// (exactly when the commit has one) and nothing else; each labelled
// member's group is the check (optional, for a commit), 'commit complete'
// and the note, in that order (the check alone, for the check); the note is
// required of a confirmed commit and refused otherwise, as the real chassis
// prints it for every member, so a confirmed commit without it is refused;
// a label appears once; the owner's 'commit complete' ends the last group,
// and without one the owner did not finish. The owner is inferred as the
// one member of the set that has no block.
func chassisReply(set []string, owner string, body []string, want []string) (ok bool, why string) {
	head, groups := splitGroups(body)
	who := owner + " (unlabelled)"
	var notes []string
	var base []string // what each labelled member's group holds, in order
	if want == nil {
		base = []string{textCheckOK}
	} else {
		notes = notesOf(want)
		base = append([]string{textCommitComplete}, notes...)
	}

	// the owner's head: the check (optional for a commit), then the note
	headWant := notes
	if want == nil || (len(head) > 0 && head[0] == textCheckOK) {
		headWant = append([]string{textCheckOK}, notes...)
	}
	if why := lineFault(who, head, headWant); why != "" {
		return false, why
	}

	seen := map[string]bool{}
	labels := []string{owner}
	for i, g := range groups {
		if seen[g.label] {
			return false, fmt.Sprintf("member %s has two blocks: its label appears twice", g.label)
		}
		seen[g.label] = true
		labels = append(labels, g.label)
		lines := g.lines
		core := base
		if want != nil && len(lines) > 0 && lines[0] == textCheckOK {
			// a commit's member may print the check first, as the owner's head
			core = append([]string{textCheckOK}, base...)
		}
		if i == len(groups)-1 && want != nil {
			// the owner's last line ends the last group
			switch {
			case len(lines) == len(core) && slices.Equal(lines, core):
				return false, fmt.Sprintf("member %s did not answer %q after the members' blocks", who, textCommitComplete)
			case len(lines) > len(core) && lines[len(lines)-1] == textCommitComplete:
				lines = lines[:len(lines)-1]
			case len(lines) == len(core)+1 && slices.Equal(lines[:len(core)], core):
				// the member's own lines, and one more where the owner's last stands
				return false, fmt.Sprintf("member %s answered %q after the members' blocks, not %q", who, lines[len(core)], textCommitComplete)
			}
		}
		if why := lineFault(g.label, lines, core); why != "" {
			return false, why
		}
	}
	if why := setFault(set, labels); why != "" {
		return false, why
	}
	return true, ""
}

// lineFault compares a member's lines with the lines it must hold, and
// names the first that is not the one wanted, or the one that is missing.
func lineFault(member string, got, want []string) string {
	for i := 0; i < len(got) && i < len(want); i++ {
		if got[i] != want[i] {
			return fmt.Sprintf("member %s answered %q, not %q", member, got[i], want[i])
		}
	}
	switch {
	case len(got) > len(want):
		return fmt.Sprintf("member %s answered %q besides its own lines", member, got[len(want)])
	case len(got) < len(want):
		return fmt.Sprintf("member %s did not answer %q", member, want[len(got)])
	}
	return ""
}
