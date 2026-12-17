package lifecycle

// The Junos blocks 0.2.31 added the forms of (an add line of an snmp block, the
// policy-options block) in a rollback to a release that refuses both
// (rollback_blocks.go, D338).

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/rett/tacctl/internal/blocks"
)

const (
	rbSNMPAdds    = "# the pollers\nset snmp community nms-ro-secret authorization read-only\nset snmp community nms-ro-secret clients 192.0.2.50/32\nadd snmp community poller-ro-secret clients 192.0.2.60/32\nadd snmp community poller-ro-secret clients 198.51.100.0/24 restrict\n"
	rbSNMPOnlyAdd = "add snmp community poller-ro-secret clients 192.0.2.60/32\n"
	rbPolicy      = "set policy-options prefix-list list-a 192.0.2.50/32\nset policy-options prefix-list list-a 198.51.100.0/24\nset policy-options prefix-list list-b 2001:db8::/32\ndelete policy-options prefix-list list-c\n"
)

func (s *rbSandbox) blockFile(level, vendor, block string) string {
	return filepath.Join(s.p.BlocksDir, level, vendor, block)
}

func (s *rbSandbox) blocksState() {
	s.t.Helper()
	s.write(s.p.Overrides, rbConf+"blocks:\n  lab:\n    juniper:\n    - snmp\n    - policy-options\n    - system\n  dc1:\n    juniper:\n    - policy-options\n"+
		"blocks_device:\n  jsw1~lab~example~net:\n    juniper:\n    - snmp\n", 0o640)
	s.write(s.blockFile("lab", "juniper", "snmp"), rbSNMPAdds, 0o600)
	s.write(s.blockFile("lab", "juniper", "policy-options"), rbPolicy, 0o600)
	s.write(s.blockFile("lab", "juniper", "system"), "set system time-zone UTC\n", 0o600)
	s.write(s.blockFile("dc1", "juniper", "policy-options"), rbPolicy, 0o600)
	s.write(s.blockFile("_devices/jsw1.lab.example.net", "juniper", "snmp"), rbSNMPOnlyAdd, 0o600)
	s.reload()
	s.in.Target = RollbackTarget0230
}

func planText(p *RollbackPlan) string {
	var b strings.Builder
	for _, st := range p.Steps {
		b.WriteString(st.Title + "\n" + strings.Join(st.Lines, "\n") + "\n")
	}
	for _, w := range p.Warnings {
		b.WriteString(w.Title + "\n" + strings.Join(w.Lines, "\n") + "\n")
	}
	return b.String()
}

// The plan names what stops being managed, with no string; nothing is written
// by it.
func TestRollbackBlocksPlanNamesWhatStopsBeingManaged(t *testing.T) {
	s := newRBSandbox(t)
	s.blocksState()
	before := s.snapshotOf()
	p, err := PlanRollback(s.in)
	if err != nil {
		t.Fatal(err)
	}
	text := planText(p)
	for _, want := range []string{
		"take the blocks 0.2.30 does not know out of the lists in force",
		"remove policy-options from blocks.lab.juniper (snmp, system stays)",
		"remove policy-options from blocks.dc1.juniper (nothing is left in the list, so the key goes)",
		"remove snmp from blocks_device.jsw1~lab~example~net.juniper (nothing is left in the list, so the key goes)",
		"scope lab, snmp: 2 add lines written as comments",
		"device jsw1.lab.example.net, snmp: 1 add line, the block states nothing else: moved out of the store",
		"scope lab, policy-options: moved out of the store",
		"prefix list list-a: 2 entries", "1 delete line (not managed on the device)",
		"add snmp community <secret:2> clients 192.0.2.60/32", "add snmp community <secret:2> clients 198.51.100.0/24 restrict",
		"Nothing is deleted from a device, and no add line becomes a set line",
		"tacctl scope block lab juniper set policy-options --file " + filepath.Join(filepath.Dir(s.p.BlocksDir), "blocks-rolled-back", "lab", "juniper", "policy-options"),
		"tacctl device block jsw1.lab.example.net set snmp --file ",
		"Blocks 0.2.30 does not read stop being managed",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the plan lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "-secret") {
		t.Errorf("the plan holds a community string:\n%s", text)
	}
	if !p.NeedsYes() || !p.PendingFiles() {
		t.Errorf("needs yes %v, pending files %v", p.NeedsYes(), p.PendingFiles())
	}
	if files, lists := p.BlocksConverted(); files != 4 || lists != 3 {
		t.Errorf("converted files %d lists %d", files, lists)
	}
	if !maps.Equal(before, s.snapshotOf()) {
		t.Error("the dry run wrote")
	}
}

// --apply keeps the originals whole, writes the add lines as comments (never
// as set lines), moves a block that states nothing else, edits the lists and is
// idempotent. The file left reads as a block of the older grammar: no add
// line.
func TestRollbackBlocksApplyConvertsAndKeepsTheOriginals(t *testing.T) {
	s := newRBSandbox(t)
	s.blocksState()
	p, err := PlanRollback(s.in)
	if err != nil {
		t.Fatal(err)
	}
	done, err := ApplyRollback(p)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(done, func(d string) bool { return strings.Contains(d, "kept the original of 4 blocks") }) {
		t.Errorf("done: %q", done)
	}
	kept := filepath.Join(filepath.Dir(s.p.BlocksDir), "blocks-rolled-back")
	for rel, want := range map[string]string{
		"lab/juniper/snmp":                              rbSNMPAdds,
		"lab/juniper/policy-options":                    rbPolicy,
		"dc1/juniper/policy-options":                    rbPolicy,
		"_devices/jsw1.lab.example.net/juniper/snmp":    rbSNMPOnlyAdd,
		"_devices/jsw1.lab.example.net/juniper/missing": "",
	} {
		got, err := os.ReadFile(filepath.Join(kept, rel))
		if want == "" {
			if err == nil {
				t.Errorf("%s exists", rel)
			}
			continue
		}
		if err != nil || string(got) != want {
			t.Errorf("kept %s: %q %v", rel, got, err)
		}
		if st, _ := os.Stat(filepath.Join(kept, rel)); st == nil || st.Mode().Perm() != 0o600 {
			t.Errorf("kept %s: mode %v", rel, st)
		}
	}
	if st, err := os.Stat(kept); err != nil || st.Mode().Perm() != 0o700 {
		t.Errorf("kept directory: %v %v", st, err)
	}
	// in place: the add lines are comments, every other line as it was
	got, err := os.ReadFile(s.blockFile("lab", "juniper", "snmp"))
	want := "# the pollers\nset snmp community nms-ro-secret authorization read-only\nset snmp community nms-ro-secret clients 192.0.2.50/32\n# add snmp community poller-ro-secret clients 192.0.2.60/32\n# add snmp community poller-ro-secret clients 198.51.100.0/24 restrict\n"
	if err != nil || string(got) != want {
		t.Errorf("the snmp block:\n%q %v", got, err)
	}
	if strings.Contains(string(got), "\nset snmp community poller") {
		t.Error("an add line became a set line")
	}
	for _, f := range []string{
		s.blockFile("lab", "juniper", "policy-options"), s.blockFile("dc1", "juniper", "policy-options"),
		s.blockFile("_devices/jsw1.lab.example.net", "juniper", "snmp"),
	} {
		if _, err := os.Stat(f); err == nil {
			t.Errorf("%s stays in the store", f)
		}
	}
	if _, err := os.Stat(s.blockFile("lab", "juniper", "system")); err != nil {
		t.Errorf("the system block went: %v", err)
	}
	y, _ := os.ReadFile(s.p.Overrides)
	for _, bad := range []string{"policy-options", "blocks_device", "dc1"} {
		if strings.Contains(string(y), bad) {
			t.Errorf("tacctl.yaml still has %q:\n%s", bad, y)
		}
	}
	if !strings.Contains(string(y), "- snmp\n    - system") {
		t.Errorf("the list of lab lost a block it keeps:\n%s", y)
	}

	// the same again: nothing left to do, and the kept tree is not touched
	s.reload()
	s.in.Target = RollbackTarget0230
	p2, err := PlanRollback(s.in)
	if err != nil {
		t.Fatal(err)
	}
	if files, lists := p2.BlocksConverted(); files != 0 || lists != 0 || p2.NeedsYes() || p2.PendingFiles() {
		t.Errorf("a second plan: %d files, %d lists, yes %v, pending %v:\n%s", files, lists, p2.NeedsYes(), p2.PendingFiles(), planText(p2))
	}
}

// A block kept by an earlier rollback is never overwritten: the next one goes
// to the next directory.
func TestRollbackBlocksKeepsEarlierOriginals(t *testing.T) {
	s := newRBSandbox(t)
	s.blocksState()
	first := filepath.Join(filepath.Dir(s.p.BlocksDir), "blocks-rolled-back")
	s.write(filepath.Join(first, "lab", "juniper", "policy-options"), "older\n", 0o600)
	p, err := PlanRollback(s.in)
	if err != nil {
		t.Fatal(err)
	}
	if got := p.BlocksKeptDir(); got != first+"-2" {
		t.Errorf("kept dir %q", got)
	}
	if _, err := ApplyRollback(p); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(first, "lab", "juniper", "policy-options")); string(b) != "older\n" {
		t.Errorf("an earlier original was changed: %q", b)
	}
	if b, _ := os.ReadFile(filepath.Join(first+"-2", "lab", "juniper", "policy-options")); string(b) != rbPolicy {
		t.Errorf("the original: %q", b)
	}
}

// A policy-options block no list names, and a list that names it with no
// file, are both taken out; a state with neither form has nothing to convert,
// and the 0.2.3 target (no blocks at all) leaves the files.
func TestRollbackBlocksUnlistedAndUnfiledAndThe023Target(t *testing.T) {
	s := newRBSandbox(t)
	s.write(s.p.Overrides, rbConf+"blocks:\n  lab:\n    juniper:\n    - policy-options\n    - system\n", 0o640)
	s.write(s.blockFile("lab", "juniper", "system"), "set system time-zone UTC\n", 0o600)
	s.write(s.blockFile("dc1", "juniper", "policy-options"), rbPolicy, 0o600)
	s.reload()
	s.in.Target = RollbackTarget0230
	p, err := PlanRollback(s.in)
	if err != nil {
		t.Fatal(err)
	}
	if files, lists := p.BlocksConverted(); files != 1 || lists != 1 {
		t.Errorf("files %d lists %d:\n%s", files, lists, planText(p))
	}
	if _, err := ApplyRollback(p); err != nil {
		t.Fatal(err)
	}
	y, _ := os.ReadFile(s.p.Overrides)
	if strings.Contains(string(y), "policy-options") || !strings.Contains(string(y), "- system") {
		t.Errorf("tacctl.yaml:\n%s", y)
	}

	s = newRBSandbox(t)
	s.blocksState()
	s.in.Target = ""
	p, err = PlanRollback(s.in)
	if err != nil {
		t.Fatal(err)
	}
	if files, lists := p.BlocksConverted(); files != 0 || lists != 0 {
		t.Errorf("the 0.2.3 target converts %d files, %d lists", files, lists)
	}
}

// An add line over a community another block states with set: the plan names
// it, elided, in a warning of its own.
func TestRollbackBlocksNamesAnAddLineOverAnOwnedCommunity(t *testing.T) {
	s := newRBSandbox(t)
	s.write(s.p.Overrides, rbConf+"blocks:\n  lab:\n    juniper:\n    - snmp\nblocks_device:\n  jsw1~lab~example~net:\n    juniper:\n    - snmp\n", 0o640)
	s.write(s.blockFile("lab", "juniper", "snmp"), "set snmp community nms-ro-secret clients 192.0.2.50/32\n", 0o600)
	s.write(s.blockFile("_devices/jsw1.lab.example.net", "juniper", "snmp"), "add snmp community nms-ro-secret clients 192.0.2.61/32\nset snmp trap-group traps-secret version v2\n", 0o600)
	s.reload()
	s.in.Target = RollbackTarget0230
	p, err := PlanRollback(s.in)
	if err != nil {
		t.Fatal(err)
	}
	text := planText(p)
	for _, want := range []string{"A community owned by one block has clients another adds",
		"device jsw1.lab.example.net: add snmp community <secret:1> clients 192.0.2.61/32 (set in the block of scope lab)",
		"lists the client the add line typed as an extra"} {
		if !strings.Contains(text, want) {
			t.Errorf("the plan lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "nms-ro-secret") || strings.Contains(text, "traps-secret") {
		t.Errorf("the plan holds a string:\n%s", text)
	}
}

// A device's absent line over a client its scope's set states is all that keeps
// the client off the device: the older release types it again, so the plan
// names the line, says no sentence that denies it, and names no other line.
func TestRollbackBlocksNamesAnAbsentLineOverAScopesSet(t *testing.T) {
	const title = "A client a device's block requires absent is stated by its scope's"
	const scope = "set snmp community nms-ro-secret clients 192.0.2.50/32\nset snmp community nms-ro-secret clients 192.0.2.51/32\nset snmp community nms-ro-secret clients 2001:db8:0::/48 restrict\n"
	for _, c := range []struct {
		name, scope, device string
		want                []string
	}{
		{"the scope states it", scope, "absent snmp community nms-ro-secret clients 192.0.2.51/32\nabsent snmp community nms-ro-secret clients 192.0.2.99/32\nabsent snmp community nms-ro-secret clients 2001:db8::/48\n",
			[]string{"<secret:1> clients 192.0.2.51/32", "<secret:1> clients 2001:db8::/48"}},
		{"the scope states the community without it", scope, "absent snmp community nms-ro-secret clients 192.0.2.99/32\n", nil},
		{"the scope only adds it", "add snmp community nms-ro-secret clients 192.0.2.51/32\n", "absent snmp community nms-ro-secret clients 192.0.2.51/32\n", nil},
		{"the device states the community whole", scope, "set snmp community nms-ro-secret clients 192.0.2.50/32\nabsent snmp community nms-ro-secret clients 192.0.2.51/32\n", nil},
		{"the scope requires it absent and the device states it", "absent snmp community nms-ro-secret clients 192.0.2.51/32\n", "set snmp community nms-ro-secret clients 192.0.2.51/32\n", nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := newRBSandbox(t)
			s.write(s.p.Overrides, rbConf+"blocks:\n  lab:\n    juniper:\n    - snmp\nblocks_device:\n  jsw1~lab~example~net:\n    juniper:\n    - snmp\n", 0o640)
			s.write(s.blockFile("lab", "juniper", "snmp"), c.scope, 0o600)
			s.write(s.blockFile("_devices/jsw1.lab.example.net", "juniper", "snmp"), c.device, 0o600)
			s.reload()
			s.in.Target = RollbackTarget0230
			p, err := PlanRollback(s.in)
			if err != nil {
				t.Fatal(err)
			}
			text := planText(p)
			if strings.Contains(text, title) != (c.want != nil) {
				t.Errorf("the warning is there: %v, want %v:\n%s", !(c.want != nil), c.want != nil, text)
			}
			var got int
			for _, w := range p.Warnings {
				if w.Title == title {
					got = len(w.Lines) - 2
				}
			}
			if got != len(c.want) {
				t.Errorf("the warning names %d lines, want %d:\n%s", got, len(c.want), text)
			}
			for _, w := range c.want {
				if !strings.Contains(text, "  device jsw1.lab.example.net: absent snmp community "+w+" (set in the block of scope lab)") {
					t.Errorf("the plan does not name %s:\n%s", w, text)
				}
			}
			if c.want != nil && !strings.Contains(text, "removes none of them, but for the clients the warnings below name") {
				t.Errorf("the plan says that nothing is typed again:\n%s", text)
			}
			for _, bad := range []string{"nms-ro-secret", "stays where it is on every device", "neither removes it nor lists it"} {
				if strings.Contains(text, bad) {
					t.Errorf("the plan says %q:\n%s", bad, text)
				}
			}
		})
	}
}

// The converted text is one the grammar of the block accepts as it was in
// 0.2.30: the same parser without its add statements reads it, and the block
// types of a juniper scope are the ones the rollback treats.
func TestRollbackBlocksCommentOutAdds(t *testing.T) {
	out, n, lines, whole := commentOutAdds(rbSNMPAdds)
	if n != 2 || whole || strings.Contains(out, "\nadd ") || len(lines) != 2 {
		t.Errorf("%d %v %q\n%s", n, whole, lines, out)
	}
	if _, fs := blocks.Parse(out); len(fs) > 0 {
		for _, f := range fs {
			if f.Severity == blocks.SevError {
				t.Errorf("the converted text has an error: %+v", f)
			}
		}
	}
	if _, n, _, whole := commentOutAdds("# only a comment\nadd snmp community c clients 192.0.2.1/32\n"); n != 1 || !whole {
		t.Errorf("a block of comments and an add: %d %v", n, whole)
	}
	if _, n, _, _ := commentOutAdds("set snmp community c clients 192.0.2.1/32\n"); n != 0 {
		t.Errorf("a set line counted as an add: %d", n)
	}
}

// A community string with a blank is one word of the grammar: the preview, the
// warning and the converted text name nothing of it, two strings that start
// alike are two communities, and a quoted string and the same string unquoted
// are one. A line that does not parse is named by its number only.
func TestRollbackBlocksStringsWithBlanksAreNeverShown(t *testing.T) {
	scope := "set snmp community \"example one\" clients 192.0.2.50/32\nset snmp community \"plain\" clients 192.0.2.51/32\n" +
		"set snmp community example clients 192.0.2.52/32\n"
	device := "add snmp community \"example one-two\" clients 192.0.2.60/32\nadd snmp community example clients 192.0.2.61/32\n" +
		"add snmp community plain clients 192.0.2.62/32 restrict\n" +
		"add snmp community \"unclosed one clients 192.0.2.63/32\nadd snmp community \"example one\" authorization read-write\n" +
		"set snmp trap-group traps-secret version v2\n"
	s := newRBSandbox(t)
	s.write(s.p.Overrides, rbConf+"blocks:\n  lab:\n    juniper:\n    - snmp\nblocks_device:\n  jsw1~lab~example~net:\n    juniper:\n    - snmp\n", 0o640)
	s.write(s.blockFile("lab", "juniper", "snmp"), scope, 0o600)
	s.write(s.blockFile("_devices/jsw1.lab.example.net", "juniper", "snmp"), device, 0o600)
	s.reload()
	s.in.Target = RollbackTarget0230
	p, err := PlanRollback(s.in)
	if err != nil {
		t.Fatal(err)
	}
	text := planText(p)
	for _, bad := range []string{"one-two", "example one", "unclosed", "plain", "traps-secret", "read-write", `"`} {
		if strings.Contains(text, bad) {
			t.Errorf("the plan shows %q:\n%s", bad, text)
		}
	}
	for _, want := range []string{
		"add snmp community <secret:1> clients 192.0.2.60/32",
		"add snmp community <secret:2> clients 192.0.2.61/32",
		"add snmp community <secret:3> clients 192.0.2.62/32 restrict",
		"line 4: an add line that does not parse (not shown)",
		"line 5: an add line that does not parse (not shown)",
		// "example one-two" is owned by nothing; "example" and "plain" are, as the
		// scope's block states them, each as its own community
		"device jsw1.lab.example.net: add snmp community <secret:2> clients 192.0.2.61/32 (set in the block of scope lab)",
		"device jsw1.lab.example.net: add snmp community <secret:3> clients 192.0.2.62/32 restrict (set in the block of scope lab)",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the plan lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "192.0.2.60/32 (set in") {
		t.Errorf("a community of another string counts as owned:\n%s", text)
	}
	done, err := ApplyRollback(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range done {
		for _, bad := range []string{"one-two", "example one", "plain", "traps-secret"} {
			if strings.Contains(d, bad) {
				t.Errorf("--apply says %q: %q", bad, d)
			}
		}
	}
	got, err := os.ReadFile(s.blockFile("_devices/jsw1.lab.example.net", "juniper", "snmp"))
	if err != nil || strings.Contains(string(got), "\nadd ") || strings.HasPrefix(string(got), "add ") || !strings.Contains(string(got), "# add snmp community \"example one-two\" clients 192.0.2.60/32\n") ||
		!strings.Contains(string(got), "# add snmp community \"unclosed one clients 192.0.2.63/32\n") {
		t.Errorf("the device block: %q %v", got, err)
	}
}

// An absent line (D337) is kept back like an add line: written as a comment,
// the original whole beside the blocks, never a set line, never anything else;
// the plan names it with no string.
func TestRollbackBlocksKeepsAbsentLinesBack(t *testing.T) {
	snmp := "set snmp community nms-ro-secret clients 192.0.2.50/32\nabsent snmp community nms-ro-secret clients 192.0.2.51/32\n" +
		"absent snmp community other-ro-secret clients 198.51.100.0/24\nadd snmp community poller-ro-secret clients 192.0.2.60/32\n" +
		"absent snmp community \"bad one\n"
	onlyAbsent := "absent snmp community poller-ro-secret clients 192.0.2.62/32\n"
	policy := "set policy-options prefix-list list-a 192.0.2.50/32\nabsent policy-options prefix-list list-a 192.0.2.51/32\n"
	s := newRBSandbox(t)
	s.write(s.p.Overrides, rbConf+"blocks:\n  lab:\n    juniper:\n    - snmp\n    - policy-options\nblocks_device:\n  jsw1~lab~example~net:\n    juniper:\n    - snmp\n", 0o640)
	s.write(s.blockFile("lab", "juniper", "snmp"), snmp, 0o600)
	s.write(s.blockFile("lab", "juniper", "policy-options"), policy, 0o600)
	s.write(s.blockFile("_devices/jsw1.lab.example.net", "juniper", "snmp"), onlyAbsent, 0o600)
	s.reload()
	s.in.Target = RollbackTarget0230
	p, err := PlanRollback(s.in)
	if err != nil {
		t.Fatal(err)
	}
	text := planText(p)
	for _, want := range []string{
		"scope lab, snmp: 1 add line and 3 absent lines written as comments",
		"device jsw1.lab.example.net, snmp: 1 absent line, the block states nothing else: moved out of the store",
		"scope lab, policy-options: moved out of the store",
		"1 absent line (the entry stays on the device)",
		"absent snmp community <secret:1> clients 192.0.2.51/32",
		"absent snmp community <secret:2> clients 198.51.100.0/24",
		"line 5: an absent line that does not parse (not shown)",
		"An absent line is kept back like an add line and is never turned into anything else",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the plan lacks %q:\n%s", want, text)
		}
	}
	for _, bad := range []string{"nms-ro-secret", "other-ro-secret", "poller-ro-secret", "bad one"} {
		if strings.Contains(text, bad) {
			t.Errorf("the plan shows %q:\n%s", bad, text)
		}
	}
	if _, err := ApplyRollback(p); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(s.blockFile("lab", "juniper", "snmp"))
	want := "set snmp community nms-ro-secret clients 192.0.2.50/32\n# absent snmp community nms-ro-secret clients 192.0.2.51/32\n" +
		"# absent snmp community other-ro-secret clients 198.51.100.0/24\n# add snmp community poller-ro-secret clients 192.0.2.60/32\n# absent snmp community \"bad one\n"
	if err != nil || string(got) != want {
		t.Errorf("the snmp block:\n%q %v", got, err)
	}
	kept := filepath.Join(filepath.Dir(s.p.BlocksDir), "blocks-rolled-back")
	if orig, err := os.ReadFile(filepath.Join(kept, "lab/juniper/snmp")); err != nil || string(orig) != snmp {
		t.Errorf("the original: %q %v", orig, err)
	}
	if orig, err := os.ReadFile(filepath.Join(kept, "_devices/jsw1.lab.example.net/juniper/snmp")); err != nil || string(orig) != onlyAbsent {
		t.Errorf("the original of the block that states nothing else: %q %v", orig, err)
	}
	if strings.Contains(string(got), "\nset snmp community other-ro") || strings.Contains(string(got), "\nset snmp community nms-ro-secret clients 192.0.2.51") {
		t.Error("an absent line became a set line")
	}
	// the dry run after the apply has nothing left to do
	s.reload()
	again, err := PlanRollback(s.in)
	if err != nil {
		t.Fatal(err)
	}
	if files, _ := again.BlocksConverted(); files != 0 {
		t.Errorf("the second plan converts %d files", files)
	}
}

func TestRollbackBlocksCommentOutAbsentLines(t *testing.T) {
	out, n, lines, whole := commentOutAdds("absent snmp community c clients 192.0.2.1/32\n")
	if n != 1 || !whole || out != "# absent snmp community c clients 192.0.2.1/32\n" || len(lines) != 1 || lines[0] != "absent snmp community <secret:1> clients 192.0.2.1/32" {
		t.Errorf("%d %v %q %q", n, whole, lines, out)
	}
	// a line of another hierarchy is no absent line of this block
	if _, n, _, _ := commentOutAdds("absent system services telnet\n"); n != 0 {
		t.Errorf("an absent line of the system block counted: %d", n)
	}
	// an absent line has no restrict word
	if _, _, lines, _ := commentOutAdds("absent snmp community c clients 192.0.2.1/32 restrict\n"); len(lines) != 1 || !strings.Contains(lines[0], "does not parse") {
		t.Errorf("%q", lines)
	}
}
