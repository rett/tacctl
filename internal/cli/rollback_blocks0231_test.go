package cli

import (
	"context"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rett/tacctl/internal/execx"
)

// old0230Flag names a 0.2.30 binary built with -tags testknobs, to skip the
// build: go test ./internal/cli -run Rollback0230Blocks -args -old-bin-0230=<path>.
var old0230Flag = flag.String("old-bin-0230", "", "a tacctl 0.2.30 binary built with -tags testknobs (TestRollback0230BlocksRealOldBinary)")

const (
	rbAddSNMP   = "set snmp community nms-ro-secret authorization read-only\nset snmp community nms-ro-secret clients 192.0.2.50/32\nadd snmp community poller-ro-secret clients 192.0.2.60/32\nadd snmp community poller-ro-secret clients 198.51.100.0/24 restrict\n"
	rbAddDevice = "add snmp community poller-ro-secret clients 192.0.2.61/32\n"
	rbPolicy    = "set policy-options prefix-list list-a 192.0.2.50/32\nset policy-options prefix-list list-b 198.51.100.0/24\n"
)

// rollbackBlocksState has the blocks of 0.2.31 in force: an snmp block of the
// scope with add lines, one of a Junos device that states nothing else, and the
// policy-options block of both.
func rollbackBlocksState(t *testing.T) *hostSandbox {
	t.Helper()
	hs := rollback0227State(t)
	put := func(name, text string) string {
		p := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	hs.step("", "scope", "block", "lab", "juniper", "set", "snmp", "--file", put("snmp", rbAddSNMP), "--yes")
	hs.step("", "scope", "block", "lab", "juniper", "set", "policy-options", "--file", put("po", rbPolicy), "--yes")
	hs.step("", "device", "block", "sw2", "set", "snmp", "--file", put("dsnmp", rbAddDevice), "--yes")
	hs.step("", "device", "block", "sw2", "set", "policy-options", "--file", put("dpo", rbPolicy), "--yes")
	return hs
}

// The dry run of the rollback to 0.2.30 names what stops being managed, with
// no community string, and writes nothing; --apply needs --yes, takes the
// snapshot, keeps every original whole beside the blocks, writes the add lines
// as comments (no add line becomes a set line), takes policy-options out of
// the lists and logs counts only; a second run has nothing to do.
func TestRollback0230ConvertsTheBlocksOf0231(t *testing.T) {
	hs := rollbackBlocksState(t)
	before := tree(t, hs.dir)
	hs.run(hs.runner(), "rollback", "0.2.30")
	hs.expect(0, "This was a dry run: nothing was changed.", "")
	out := hs.all()
	for _, want := range []string{"--apply takes a snapshot of the state first", "Blocks 0.2.30 does not read stop being managed",
		"scope lab, snmp: 2 add lines written as comments", "add snmp community <secret:2> clients 192.0.2.60/32",
		"sw2, snmp: 1 add line, the block states nothing else: moved out of the store", "scope lab, policy-options: moved out of the store",
		"Nothing is deleted from a device, and no add line becomes a set line", "To convert the state: tacctl rollback 0.2.30 --apply --yes"} {
		if !strings.Contains(out, want) {
			t.Errorf("the dry run lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "-secret") {
		t.Errorf("the dry run holds a community string:\n%s", out)
	}
	if got := changedFiles(before, tree(t, hs.dir)); len(got) != 0 {
		t.Errorf("the dry run changed %q", got)
	}
	hs.run(hs.runner(), "rollback", "0.2.30", "--apply")
	hs.expect(1, "", "The warnings above need your decision")
	if got := changedFiles(before, tree(t, hs.dir)); len(got) != 0 {
		t.Errorf("a refused apply changed %q", got)
	}

	snaps := hs.snapshots()
	r := hs.runner()
	hs.run(r, "rollback", "0.2.30", "--apply", "--yes")
	hs.expect(0, "Applying.", "")
	out = hs.all()
	for _, want := range []string{"blocks-rolled-back: kept the original of 4 blocks", "took a block out of 2 lists", "wrote 1 block with the add lines as comments",
		"set snmp --file", "Nothing was deleted from a device, and no add line became a set line"} {
		if !strings.Contains(out, want) {
			t.Errorf("--apply lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "-secret") {
		t.Errorf("--apply holds a community string:\n%s", out)
	}
	if hs.snapshots() != snaps+1 {
		t.Errorf("snapshots %d -> %d", snaps, hs.snapshots())
	}
	if got := hs.read("state/blocks/lab/juniper/snmp"); strings.Contains(got, "\nadd ") || !strings.Contains(got, "# add snmp community poller-ro-secret clients 192.0.2.60/32\n") ||
		strings.Contains(got, "\nset snmp community poller") {
		t.Errorf("the snmp block:\n%s", got)
	}
	if got := hs.read("state/blocks-rolled-back/lab/juniper/snmp"); got != rbAddSNMP {
		t.Errorf("the kept original:\n%s", got)
	}
	if got := hs.read("state/blocks-rolled-back/lab/juniper/policy-options"); got != rbPolicy {
		t.Errorf("the kept policy-options:\n%s", got)
	}
	for _, gone := range []string{"state/blocks/lab/juniper/policy-options", "state/blocks/_devices/sw2/juniper/snmp", "state/blocks/_devices/sw2/juniper/policy-options"} {
		if _, err := os.Stat(filepath.Join(hs.dir, gone)); err == nil {
			t.Errorf("%s stays in the store", gone)
		}
	}
	if o := hs.overrides(); strings.Contains(o, "policy-options") || strings.Contains(o, "blocks_device") {
		t.Errorf("tacctl.yaml:\n%s", o)
	}
	var line string
	for _, l := range auditLines(r) {
		if strings.Contains(l, "rollback target=0.2.30") {
			line = l
		}
	}
	if !strings.Contains(line, " block-files=4 block-lists=2 by=") {
		t.Errorf("the audit line: %q", line)
	}
	noLoggerHas(t, "rollback", r, "-secret", "192.0.2.6")

	after := tree(t, hs.dir)
	snaps = hs.snapshots()
	hs.run(hs.runner(), "rollback", "0.2.30", "--apply")
	hs.expect(0, "Nothing to convert: every file is one 0.2.30 can read.", "")
	if hs.snapshots() != snaps || len(changedFiles(after, tree(t, hs.dir))) != 0 {
		t.Errorf("a second run changed %q", changedFiles(after, tree(t, hs.dir)))
	}
}

// The real 0.2.30 refuses the state before the rollback (the policy-options
// name in a list, an add line) and reads it after: config validate has no word
// about a block, and the file the rollback left is one its parser accepts with
// no finding.
func TestRollback0230BlocksRealOldBinary(t *testing.T) {
	bin := oldBinaryOf(t, "0.2.30", old0230Flag)
	hs := rollbackBlocksState(t)
	stubs := t.TempDir()
	for _, name := range []string{"systemctl", "logger", "chown"} {
		if err := os.WriteFile(filepath.Join(stubs, name), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	run := func(args ...string) (string, int) {
		res, err := execx.Real{}.Run(context.Background(), execx.Cmd{Name: bin, Args: args,
			Env: append(append([]string(nil), hs.env...), "PATH="+stubs+":/usr/bin:/bin", "HOME="+t.TempDir(), "LANG=C.UTF-8")})
		if err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		return plain(string(res.Stdout) + string(res.Stderr)), res.Code
	}
	out, code := run("config", "validate")
	if code != 1 || !strings.Contains(out, "'policy-options' is not a block") || !strings.Contains(out, "the snmp block of scope lab has 2 errors and is not rendered") {
		t.Errorf("0.2.30 config validate before: %d\n%s", code, out)
	}
	hs.run(hs.runner(), "rollback", "0.2.30", "--apply", "--yes")
	hs.expect(0, "Applying.", "")
	out, code = run("config", "validate")
	if code != 0 || !strings.Contains(out, "Config blocks:        valid") || strings.Contains(out, "ignored") || strings.Contains(out, "not rendered") || strings.Contains(out, "is not a block") {
		t.Errorf("0.2.30 config validate after: %d\n%s", code, out)
	}
	if out, code = run("scope", "block", "lab", "juniper", "check", "snmp"); code != 0 || strings.Contains(out, "error") {
		t.Errorf("0.2.30 scope block check snmp after: %d\n%s", code, out)
	}
	if out, code = run("scope", "block", "lab", "juniper", "list"); code != 0 || strings.Contains(out, "policy-options") {
		t.Errorf("0.2.30 scope block list after: %d\n%s", code, out)
	}
	if out, code = run("scope", "block", "lab", "juniper", "show", "snmp"); code != 0 || strings.Contains(out, "poller") || !strings.Contains(out, "clients 192.0.2.50/32") {
		t.Errorf("0.2.30 scope block show snmp after: %d\n%s", code, out)
	}
}

// A community string with a blank is one word: the dry run, the apply output
// and the audit line show nothing of it.
func TestRollback0230NeverShowsAStringWithBlanks(t *testing.T) {
	hs := rollback0227State(t)
	f := filepath.Join(t.TempDir(), "snmp")
	text := "set snmp community \"nms ro-secret\" clients 192.0.2.50/32\nadd snmp community \"poller ro-secret\" clients 192.0.2.60/32\n"
	if err := os.WriteFile(f, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	hs.step("", "scope", "block", "lab", "juniper", "set", "snmp", "--file", f, "--yes")
	hs.run(hs.runner(), "rollback", "0.2.30")
	hs.expect(0, "This was a dry run: nothing was changed.", "")
	out := hs.all()
	if !strings.Contains(out, "add snmp community <secret:2> clients 192.0.2.60/32") {
		t.Errorf("the dry run:\n%s", out)
	}
	r := hs.runner()
	hs.run(r, "rollback", "0.2.30", "--apply", "--yes")
	hs.expect(0, "Applying.", "")
	out += hs.all()
	for _, bad := range []string{"ro-secret", "nms ", "poller", `"`} {
		if strings.Contains(out, bad) {
			t.Errorf("the output shows %q:\n%s", bad, out)
		}
	}
	noLoggerHas(t, "rollback", r, "ro-secret", "poller", "nms ")
}
