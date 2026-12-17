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
