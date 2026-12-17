package cli

// What a stored pull is taken to have read of the policy-options block, and
// what the plan keeps and prints of its back-out: through the real verbs, with
// the project's fake device.

import (
	"os"
	"strings"
	"testing"

	"github.com/rett/tacctl/internal/devconf"
)

const (
	poOwnPollers = "set policy-options prefix-list snmp-pollers 203.0.113.9/32\n" +
		"set policy-options prefix-list snmp-pollers 203.0.113.10/32\n"
	poBlockOne  = "set policy-options prefix-list mgmt-hosts 192.0.2.50/32\n"
	poBlockBoth = poBlockOne + "set policy-options prefix-list snmp-pollers 198.51.100.0/24\n"
)

// planBoxPolicy is a Junos box whose scope has the policy-options block given
// and whose device holds the rest of the rendering and the device's own text
// (not the block's lines).
func planBoxPolicy(t *testing.T, block, own string) *pullBox {
	t.Helper()
	b := newPullBox(t)
	b.devices([3]string{"lab-j", "192.168.1.20", "juniper"})
	b.setPolicyBlock(block)
	var keep []string
	for _, l := range strings.Split(strings.TrimSpace(b.expected("lab-j")), "\n") {
		if !strings.Contains(l, "policy-options") {
			keep = append(keep, l)
		}
	}
	text := strings.Join(keep, "\n") + "\n" + own
	b.serve("juniper", text)
	b.servePlain(text)
	return b
}

// setPolicyBlock puts the scope's policy-options block in force.
func (b *pullBox) setPolicyBlock(text string) {
	b.t.Helper()
	b.sb.blk("", "lab", "juniper", "set", "policy-options", "--file", b.sb.blockFile("po.txt", text), "--yes")
	b.sb.expect(0, "", "")
}

func (b *pullBox) mustRun(args ...string) string {
	b.t.Helper()
	out := b.run(args...)
	if b.sb.code != 0 {
		b.t.Fatalf("%v: %d\n%s\n%s", args, b.sb.code, out, b.sb.stderr())
	}
	return out
}

// A list added to the block after the pull was not read: nothing of it is
// compared, planned or backed out (the device's own entries of it are not
// deleted), the lists the pull read are planned as usual, and every verb that
// reads the record says to pull.
func TestPlanListAddedToTheBlockAfterThePull(t *testing.T) {
	b := planBoxPolicy(t, poBlockOne, poOwnPollers)
	b.mustRun("device", "config", "pull", "lab-j")
	b.setPolicyBlock(poBlockBoth)

	out := unwrapPlan(b.mustRun("device", "config", "plan", "lab-j", "--section", "policy-options"))
	errText := unwrapPlan(b.sb.stderr())
	if !strings.Contains(out, "set policy-options prefix-list mgmt-hosts 192.0.2.50/32\n") {
		t.Errorf("the list that was read is not planned:\n%s", out)
	}
	if strings.Contains(out, "set policy-options prefix-list snmp-pollers 198.51.100.0/24") {
		t.Errorf("the plan types a list the pull did not read:\n%s", out)
	}
	if !strings.Contains(out, "snmp-pollers") || !strings.Contains(out, "tacctl device config pull lab-j") {
		t.Errorf("the report does not name the list and say to pull:\n%s", out)
	}
	bo := b.mustRun("device", "config", "plan", "lab-j", "--section", "policy-options", "--backout")
	if strings.Contains(bo, "snmp-pollers") {
		t.Errorf("the back-out touches a list the pull did not read:\n%s", bo)
	}
	_ = errText

	diff := unwrapPlan(b.run("device", "config", "diff", "lab-j"))
	if strings.Contains(diff, "snmp-pollers 198.51.100.0/24") || !strings.Contains(diff, "snmp-pollers") {
		t.Errorf("diff:\n%s", diff)
	}
	against := unwrapPlan(b.run("scope", "block", "lab", "juniper", "check", "policy-options", "--file", b.sb.blockFile("po2.txt", poBlockBoth), "--against", "lab-j"))
	if strings.Contains(against, "snmp-pollers 198.51.100.0/24") || !strings.Contains(against, "snmp-pollers") {
		t.Errorf("check --against:\n%s", against)
	}

	// the record's lists after the next pull: both are read, and the entry
	// the device lacks is planned
	b.mustRun("device", "config", "pull", "lab-j")
	out = unwrapPlan(b.mustRun("device", "config", "plan", "lab-j", "--section", "policy-options"))
	if !strings.Contains(out, "set policy-options prefix-list snmp-pollers 198.51.100.0/24\n") {
		t.Errorf("after a pull the list is planned:\n%s", out)
	}
}

// The device already holds the very entry the grown block states: the list
// was not read, so the plan does not say it is missing, and nothing of the
// list is in the back-out.
func TestPlanListAddedAfterThePullThatTheDeviceHolds(t *testing.T) {
	b := planBoxPolicy(t, poBlockOne, poOwnPollers+"set policy-options prefix-list snmp-pollers 198.51.100.0/24\n")
	b.mustRun("device", "config", "pull", "lab-j")
	b.setPolicyBlock(poBlockBoth)
	out := unwrapPlan(b.mustRun("device", "config", "plan", "lab-j", "--section", "policy-options"))
	if strings.Contains(out, "snmp-pollers 198.51.100.0/24\n") && strings.Contains(out, "set policy-options prefix-list snmp-pollers") {
		t.Errorf("the plan types an entry the device holds:\n%s", out)
	}
	bo := b.mustRun("device", "config", "plan", "lab-j", "--section", "policy-options", "--backout")
	if strings.Contains(bo, "snmp-pollers") {
		t.Errorf("the back-out touches the device's list:\n%s", bo)
	}
}

// A record made without the lists (the key is not in it) counts as having read
// none: the plan of the section says to pull.
func TestPlanRecordWithoutTheListsReadNone(t *testing.T) {
	b := planBoxPolicy(t, poBlockOne, poOwnPollers)
	b.mustRun("device", "config", "pull", "lab-j")
	b.editRecord("lab-j", func(r *devconf.Record) {
		s := r.Sections[devconf.SectionPolicyOptions]
		s.Lists = nil
		r.Sections[devconf.SectionPolicyOptions] = s
	})
	out := unwrapPlan(b.run("device", "config", "plan", "lab-j", "--section", "policy-options"))
	if b.sb.code != 1 || strings.Contains(out, "set policy-options") || !strings.Contains(out, "tacctl device config pull lab-j") {
		t.Errorf("a record that does not say what it read is planned (%d):\n%s", b.sb.code, out)
	}
	if _, err := os.Stat(b.sb.path("var-lib", "device-config", "lab-j.backout")); err == nil {
		t.Errorf("a back-out was kept for a plan that typed nothing")
	}
}

// The back-out kept for a plan that created a list is printed long after the
// pull: by then others may have added entries to the list, and the back-out
// takes the plan's entry out and not the list.
func TestKeptBackoutOfACreatedListDeletesTheEntryNotTheList(t *testing.T) {
	b := planBoxPolicy(t, poBlockBoth, "")
	b.mustRun("device", "config", "pull", "lab-j")
	b.mustRun("device", "config", "plan", "lab-j", "--section", "policy-options")
	// somebody creates the list and the paste is made: the device holds the
	// entry of another person and the block's entry
	var have []string
	for _, l := range strings.Split(strings.TrimSpace(b.expected("lab-j")), "\n") {
		have = append(have, l)
	}
	text := strings.Join(have, "\n") + "\nset policy-options prefix-list snmp-pollers 203.0.113.9/32\n"
	b.serve("juniper", text)
	b.servePlain(text)
	b.mustRun("device", "config", "pull", "lab-j")
	bo := b.mustRun("device", "config", "plan", "lab-j", "--section", "policy-options", "--backout")
	if !strings.Contains(bo, "\ndelete policy-options prefix-list snmp-pollers 198.51.100.0/24\n") ||
		strings.Contains(bo, "\ndelete policy-options prefix-list snmp-pollers\n") || strings.Contains(bo, "203.0.113.9") {
		t.Errorf("--backout:\n%s", bo)
	}
	if !strings.Contains(bo, "may remain, empty") {
		t.Errorf("--backout has no word that the list may remain:\n%s", bo)
	}
}

// --- two plans from one pull -------------------------------------------------

// planBoxPolicyAAA is planBoxPolicy for a device that also lacks its first
// authentication-order line: a second section (aaa) to plan beside the block's.
func planBoxPolicyAAA(t *testing.T, block string) *pullBox {
	t.Helper()
	b := newPullBox(t)
	b.devices([3]string{"lab-j", "192.168.1.20", "juniper"})
	b.setPolicyBlock(block)
	var keep []string
	dropped := false
	for _, l := range strings.Split(strings.TrimSpace(b.expected("lab-j")), "\n") {
		if strings.Contains(l, "policy-options") {
			continue
		}
		if !dropped && strings.HasPrefix(l, "set system authentication-order") {
			dropped = true
			continue
		}
		keep = append(keep, l)
	}
	text := strings.Join(keep, "\n") + "\n"
	b.serve("juniper", text)
	b.servePlain(text)
	return b
}

func keptBackoutText(t *testing.T, b *pullBox) string {
	t.Helper()
	data, err := os.ReadFile(b.sb.path("var-lib", "device-config", "lab-j.backout"))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// A block grown between two plans of one pull: the second plan types both
// entries, its back-out undoes both, and what is kept (and what --backout
// prints) is that back-out, not the first plan's, which holds one entry.
func TestSecondPlanOfThePullKeepsItsOwnBackoutWhenTheBlockGrew(t *testing.T) {
	b := planBoxPolicy(t, poBlockOne, "")
	b.mustRun("device", "config", "pull", "lab-j")
	b.mustRun("device", "config", "plan", "lab-j", "--section", "policy-options")
	if kept := keptBackoutText(t, b); !strings.Contains(kept, "delete policy-options prefix-list mgmt-hosts 192.0.2.50/32\n") {
		t.Fatalf("the first plan's back-out:\n%s", kept)
	}
	b.setPolicyBlock(poBlockOne + "set policy-options prefix-list mgmt-hosts 192.0.2.51/32\n")
	out := b.mustRun("device", "config", "plan", "lab-j", "--section", "policy-options")
	if !strings.Contains(out, "set policy-options prefix-list mgmt-hosts 192.0.2.51/32\n") {
		t.Fatalf("the second plan:\n%s", out)
	}
	bo := b.mustRun("device", "config", "plan", "lab-j", "--section", "policy-options", "--backout")
	for _, want := range []string{"delete policy-options prefix-list mgmt-hosts 192.0.2.50/32\n", "delete policy-options prefix-list mgmt-hosts 192.0.2.51/32\n"} {
		if !strings.Contains(bo, want) {
			t.Errorf("--backout lacks %q:\n%s", want, bo)
		}
	}
	// the first plan's back-out is inside the second's: nothing was lost, so
	// no word of a replaced back-out
	if strings.Contains(unwrapPlan(out+b.sb.stderr()), "replaced the kept back-out") {
		t.Errorf("a plan that undoes the earlier one's lines says it lost them:\n%s%s", out, b.sb.stderr())
	}
}

// A narrower plan of the pull whose lines the kept back-out undoes keeps it;
// a plan of another section does not: its back-out replaces the kept one, and
// the report says that the earlier plan's undo is no longer kept.
func TestKeptBackoutIsKeptOnlyWhenItUndoesEveryLineOfTheLaterPlan(t *testing.T) {
	b := planBoxPolicyAAA(t, poBlockOne)
	b.mustRun("device", "config", "pull", "lab-j")
	b.mustRun("device", "config", "plan", "lab-j")
	wide := keptBackoutText(t, b)
	if !strings.Contains(wide, "\nsections: aaa,policy-options\n") {
		t.Fatalf("the first plan's stamp:\n%s", wide)
	}
	// a narrower plan: its lines are in the kept back-out
	b.mustRun("device", "config", "plan", "lab-j", "--section", "policy-options")
	if again := keptBackoutText(t, b); again != wide {
		t.Errorf("a narrower plan replaced the kept back-out:\n%s", again)
	}
	if !strings.Contains(b.sb.stderr(), "undoes every line of this plan") {
		t.Errorf("stderr: %q", b.sb.stderr())
	}
	// the block is edited: the section keeps its name, the lines are not the
	// kept back-out's
	b.setPolicyBlock(poBlockOne + "set policy-options prefix-list mgmt-hosts 192.0.2.51/32\n")
	out := b.mustRun("device", "config", "plan", "lab-j", "--section", "policy-options")
	if again := keptBackoutText(t, b); !strings.Contains(again, "192.0.2.51/32") || !strings.Contains(again, "\nsections: policy-options\n") {
		t.Errorf("the plan with another line did not replace the kept back-out:\n%s", again)
	}
	// what it replaced held the aaa lines this plan's lacks: the report says
	// that the undo of that plan is no longer kept, and does not tell the
	// reader to print what is gone
	w := unwrapPlan(out)
	if !strings.Contains(w, "WARNING: this plan replaced the kept back-out of the plan from the pull of ") ||
		!strings.Contains(w, "(UTC), of aaa, policy-options: if that plan was pasted and not undone, its back-out is no longer kept; use the device's own rollback") {
		t.Errorf("no warning of the replaced back-out:\n%s", out)
	}
}

// The plan whose back-out lines all hold a secret has no kept back-out of its
// own, and the one an earlier plan of the same pull kept is removed with it:
// --backout must not print the earlier plan's lines for this plan, whose
// sentence says to type that command before the next pull.
func TestPlanOfOnlySecretLinesRemovesTheBackoutOfAnEarlierPlanOfThePull(t *testing.T) {
	b := planBoxCommunityClient(t)
	// the device also lacks its first authentication-order line
	exp := strings.Replace(b.expected("lab-j"), "set snmp community example-ro clients 192.0.2.0/24\n", "", 1)
	i := strings.Index(exp, "set system authentication-order")
	exp = exp[:i] + exp[i+strings.Index(exp[i:], "\n")+1:]
	b.serve("juniper", exp)
	b.servePlain(exp)
	b.mustRun("device", "config", "pull", "lab-j")
	b.mustRun("device", "config", "plan", "lab-j")
	if kept := keptBackoutText(t, b); !strings.Contains(kept, "delete system authentication-order") || !strings.Contains(kept, "\nsections: aaa,snmp\n") {
		t.Fatalf("the first plan's back-out:\n%s", kept)
	}
	out := b.mustRun("device", "config", "plan", "lab-j", "--section", "snmp")
	flat := unwrapPlan(out)
	if !strings.Contains(flat, "so tacctl does not keep this back-out: type that command before the next pull") {
		t.Errorf("the second plan's sentence:\n%s", out)
	}
	if _, err := os.Stat(b.sb.path("var-lib", "device-config", "lab-j.backout")); err == nil {
		t.Errorf("the first plan's back-out is still kept after a plan with none of its own")
	}
	bo := b.mustRun("device", "config", "plan", "lab-j", "--section", "snmp", "--backout")
	if strings.Contains(bo, "authentication-order") || !strings.Contains(bo, "delete snmp community ") {
		t.Errorf("--backout prints another plan's lines or none of its own:\n%s", bo)
	}
	if files := keptFiles(t, b); strings.Contains(files, "example-ro") {
		t.Errorf("the community string is in a stored file:\n%s", files)
	}
}
