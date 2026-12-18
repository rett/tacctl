package devapply

import (
	"strings"
	"testing"

	"github.com/rett/tacctl/internal/devconf/plan"
)

// The answer of two routing engines (re0 the master, re1 the backup) to
// 'commit confirmed 10 comment "..."' that commits with synchronize, as the
// device printed it: Junos prints the note once before the members and once
// in each member's block; re0's lines come in two blocks (its check and the
// note first, its 'commit complete' last, after re1's block), and re1's
// block holds 'commit complete' and then the note.
const (
	dualNote10 = "commit confirmed will be automatically rolled back in 10 minutes unless confirmed"
	dualReal   = dualNote10 + "\n" +
		"re0:\nconfiguration check succeeds\n" + dualNote10 + "\n" +
		"re1:\ncommit complete\n" + dualNote10 + "\n" +
		"re0:\ncommit complete\n"
	// the confirming commit and the check print the same layout without the
	// note
	dualConfirming = "re0:\nconfiguration check succeeds\n" +
		"re1:\ncommit complete\n" +
		"re0:\ncommit complete\n"
	dualCheck = "re0:\nconfiguration check succeeds\nre1:\nconfiguration check succeeds\n"
)

var dualSet = []string{"re0", "re1"}

// The device's answer is a success on both routing engines, for the
// confirmed commit and, without the note, for the confirming commit; the
// layouts that were read before still are.
func TestCommittedAnswerTwoEnginesSynchronized(t *testing.T) {
	t.Parallel()
	if got := plan.ApplyConfirmedNote(10); got != dualNote10 {
		t.Fatalf("the note is %q", got)
	}
	n := dualNote10
	confirmed := []string{n, textCommitComplete}
	confirming := []string{textCommitComplete}
	for name, c := range map[string]struct {
		in   string
		want []string
	}{
		"the answer as printed":   {dualReal, confirmed},
		"label with a space":      {strings.ReplaceAll(dualReal, ":\n", ": \n"), confirmed},
		"blank lines":             {strings.ReplaceAll(dualReal, "\n", "\n\n"), confirmed},
		"no note before":          {strings.TrimPrefix(dualReal, n+"\n"), confirmed},
		"re0 note after complete": {n + "\nre0:\nconfiguration check succeeds\ncommit complete\n" + n + "\nre1:\ncommit complete\n" + n + "\n", confirmed},
		"re0 in one block":        {n + "\nre0:\nconfiguration check succeeds\n" + n + "\ncommit complete\nre1:\ncommit complete\n" + n + "\n", confirmed},
		"re1 note first":          {n + "\nre0:\nconfiguration check succeeds\n" + n + "\nre1:\n" + n + "\ncommit complete\nre0:\ncommit complete\n", confirmed},
		"re1 first":               {n + "\nre1:\ncommit complete\n" + n + "\nre0:\nconfiguration check succeeds\n" + n + "\nre0:\ncommit complete\n", confirmed},
		"note once, between":      {"re0:\nconfiguration check succeeds\n" + n + "\nre1:\ncommit complete\nre0:\ncommit complete\n", confirmed},
		"note once, before":       {n + "\nre0:\nconfiguration check succeeds\nre1:\ncommit complete\nre0:\ncommit complete\n", confirmed},
		"confirming commit":       {dualConfirming, confirming},
		"confirming, no check":    {"re0:\ncommit complete\nre1:\ncommit complete\n", confirming},
		"plain commit":            {"configuration check succeeds\ncommit complete\n", confirming},
		"plain confirmed commit":  {n + "\ncommit complete\n", confirmed},
	} {
		if ok, why := readCommitted(split(c.in), dualSet, c.want...); !ok {
			t.Errorf("%s: %s", name, why)
		}
	}
	for name, in := range map[string]string{
		"the check":        dualCheck,
		"the check, re1 1": "re1:\nconfiguration check succeeds\nre0:\nconfiguration check succeeds\n",
		"a plain check":    "configuration check succeeds\n",
	} {
		if ok, why := checkAnswer(split(in), dualSet); !ok {
			t.Errorf("%s: %s", name, why)
		}
	}
}

// What stays refused for two routing engines, with the member and the line
// named: a member that does not complete, a missing, doubled or wrong note,
// a line that is none of a member's, a member that is not listed or not in
// the answer, and any line that stands outside the members' blocks but the
// note once before them.
func TestCommittedAnswerTwoEnginesRefusals(t *testing.T) {
	t.Parallel()
	n := dualNote10
	confirmed := []string{n, textCommitComplete}
	confirming := []string{textCommitComplete}
	const sets = "the members that answered are not the chassis' (re0, re1): "
	for name, c := range map[string]struct {
		in   string
		want []string
		why  string
	}{
		"re0 never completes": {n + "\nre0:\nconfiguration check succeeds\n" + n + "\nre1:\ncommit complete\n" + n + "\n", confirmed,
			`member re0 did not answer "commit complete"`},
		"re1 never completes": {n + "\nre0:\nconfiguration check succeeds\n" + n + "\nre1:\n" + n + "\nre0:\ncommit complete\n", confirmed,
			`member re1 did not answer "commit complete"`},
		"re1 not in the answer": {n + "\nre0:\nconfiguration check succeeds\n" + n + "\nre0:\ncommit complete\n", confirmed,
			sets + "no answer from re1"},
		"a third engine": {dualReal + "re2:\ncommit complete\n" + n + "\n", confirmed,
			sets + "an answer from re2, which 'show version' did not list"},
		"re0 completes twice": {dualReal + "re0:\ncommit complete\n", confirmed,
			`member re0 answered "commit complete" twice`},
		"re1 completes twice": {n + "\nre0:\nconfiguration check succeeds\n" + n + "\nre1:\ncommit complete\ncommit complete\n" + n + "\nre0:\ncommit complete\n", confirmed,
			`member re1 answered "commit complete" twice`},
		"re0 prints the note twice": {dualReal + "re0:\n" + n + "\n", confirmed,
			`member re0 answered "` + n + `" twice`},
		"the note three times": {n + "\n" + dualReal, confirmed,
			`a line "` + n + `" outside the members' answers`},
		"the check after complete": {n + "\nre0:\ncommit complete\n" + n + "\nre1:\ncommit complete\n" + n + "\nre0:\nconfiguration check succeeds\n", confirmed,
			`member re0 answered "configuration check succeeds" again or out of order`},
		"another window": {strings.ReplaceAll(dualReal, "10 minutes", "5 minutes"), confirmed,
			`a line "commit confirmed will be automatically rolled back in 5 minutes unless confirmed" outside the members' answers`},
		"another window in the members": {n + "\n" + strings.ReplaceAll(strings.TrimPrefix(dualReal, n+"\n"), "10 minutes", "5 minutes"), confirmed,
			`member re0 answered "commit confirmed will be automatically rolled back in 5 minutes unless confirmed" besides its own lines`},
		"a note for a confirming commit": {dualReal, confirming,
			`a line "` + n + `" outside the members' answers`},
		"the note missing in re0": {n + "\nre0:\nconfiguration check succeeds\nre1:\ncommit complete\n" + n + "\nre0:\ncommit complete\n", confirmed,
			`member re0 did not answer "` + n + `"`},
		"the note missing in re1": {n + "\nre0:\nconfiguration check succeeds\n" + n + "\nre1:\ncommit complete\nre0:\ncommit complete\n", confirmed,
			`member re1 did not answer "` + n + `"`},
		"no note at all": {dualConfirming, confirmed, `member re0 did not answer "` + n + `"`},
		"a stray line before": {"warning: x\n" + dualReal, confirmed,
			`a line "warning: x" outside the members' answers`},
		"a stray line after": {dualReal + "warning: x\n", confirmed,
			`member re0 answered "warning: x" besides its own lines`},
		"a stray line in re1": {n + "\nre0:\nconfiguration check succeeds\n" + n + "\nre1:\ncommit complete\nwarning: x\n" + n + "\nre0:\ncommit complete\n", confirmed,
			`member re1 answered "warning: x" besides its own lines`},
		"an error in re1": {n + "\nre0:\nconfiguration check succeeds\n" + n + "\nre1:\nerror: commit failed\n", confirmed,
			`member re1 answered "error: commit failed" besides its own lines`},
		"a label with no line": {n + "\nre0:\nconfiguration check succeeds\nre1:\n", confirmed, "member re1 has no answer"},
		"labels of two kinds":  {n + "\nre0:\nconfiguration check succeeds\nfpc1:\ncommit complete\n", confirmed, "labels of two kinds, re0 and fpc1"},
	} {
		ok, why := readCommitted(split(c.in), dualSet, c.want...)
		if ok || why != c.why {
			t.Errorf("%s: ok %v, why %q, want %q", name, ok, why, c.why)
		}
	}
	if ok, _ := readCommitted(split("error: commit failed\n"), dualSet, confirmed...); ok {
		t.Errorf("an error with no member read as a success")
	}
	// the check: one block each, nothing before, nothing twice
	for name, c := range map[string]struct{ in, why string }{
		"re1 missing":       {"re0:\nconfiguration check succeeds\n", sets + "no answer from re1"},
		"re0 twice":         {dualCheck + "re0:\nconfiguration check succeeds\n", `member re0 answered "configuration check succeeds" twice`},
		"an error in re1":   {"re0:\nconfiguration check succeeds\nre1:\nerror: x\n", `member re1 answered "error: x"`},
		"a line before":     {"warning: x\n" + dualCheck, `a line "warning: x" outside the members' answers`},
		"the confirmed one": {dualReal, `member re0 answered "commit complete"`},
	} {
		ok, why := checkAnswer(split(c.in), dualSet)
		if ok || why != c.why {
			t.Errorf("check, %s: ok %v, why %q, want %q", name, ok, why, c.why)
		}
	}
}
