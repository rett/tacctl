package cli

// The absent lines of the policy-options block through the real verbs (D337):
// plan, back-out, diff, check --against and apply read the same record, with
// the project's fake device.

import (
	"strings"
	"testing"

	"github.com/rett/tacctl/internal/devconf"
)

const (
	poAbsentBlock = "set policy-options prefix-list mgmt-hosts 192.0.2.50/32\n" +
		"absent policy-options prefix-list mgmt-hosts 192.0.2.51/32\n"
	poAbsentOwn = "set policy-options prefix-list mgmt-hosts 192.0.2.50/32\n" +
		"set policy-options prefix-list mgmt-hosts 192.0.2.51/32\n" +
		"set firewall family inet filter protect-re term allow from source-prefix-list mgmt-hosts\n" +
		"set firewall family inet filter protect-re term allow then accept\n" +
		"set firewall family inet filter protect-re term rest then discard\n" +
		"set interfaces lo0 unit 0 family inet filter input protect-re\n"
)

func TestPlanOfAnAbsentLine(t *testing.T) {
	b := planBoxPolicy(t, poAbsentBlock, poAbsentOwn)
	b.mustRun("device", "config", "pull", "lab-j")
	out := unwrapPlan(b.mustRun("device", "config", "plan", "lab-j", "--section", "policy-options", "--from", "192.0.2.50"))
	if !strings.Contains(out, "\ndelete policy-options prefix-list mgmt-hosts 192.0.2.51/32\n") {
		t.Errorf("no delete of the entry:\n%s", out)
	}
	if strings.Contains(out, "delete policy-options prefix-list mgmt-hosts\n") || strings.Contains(out, "192.0.2.50/32\n") && strings.Contains(out, "delete policy-options prefix-list mgmt-hosts 192.0.2.50") {
		t.Errorf("more than the entry is deleted:\n%s", out)
	}
	bo := unwrapPlan(b.mustRun("device", "config", "plan", "lab-j", "--section", "policy-options", "--from", "192.0.2.50", "--backout"))
	if !strings.Contains(bo, "\nset policy-options prefix-list mgmt-hosts 192.0.2.51/32\n") {
		t.Errorf("--backout:\n%s", bo)
	}
	// the diff shows the entry as required absent
	diff := unwrapPlan(b.run("device", "config", "diff", "lab-j"))
	if !strings.Contains(diff, "192.0.2.51/32 (required absent)") {
		t.Errorf("diff:\n%s", diff)
	}
	// a block's check against the device says the same
	against := unwrapPlan(b.run("scope", "block", "lab", "juniper", "check", "policy-options", "--file", b.sb.blockFile("po2.txt", poAbsentBlock), "--against", "lab-j"))
	if !strings.Contains(against, "delete policy-options prefix-list mgmt-hosts 192.0.2.51/32") {
		t.Errorf("check --against:\n%s", against)
	}
}

// You come from the address the entry names: the plan of this device does not
// type the delete, says why, and exits as a refusal does not (the warning).
func TestPlanOfAnAbsentLineThatWouldLockYouOut(t *testing.T) {
	b := planBoxPolicy(t, poAbsentBlock, poAbsentOwn)
	b.mustRun("device", "config", "pull", "lab-j")
	out := unwrapPlan(b.run("device", "config", "plan", "lab-j", "--section", "policy-options", "--from", "192.0.2.51"))
	if strings.Contains(out, "delete policy-options prefix-list") {
		t.Errorf("the plan types the delete:\n%s", out)
	}
	if !strings.Contains(out, "protect-re") || !strings.Contains(out, "the address you are logged in from (192.0.2.51)") {
		t.Errorf("the reason is not said:\n%s", out)
	}
}

// A record of a tacctl that did not know the line: the plan says to pull and
// types nothing of the list.
func TestPlanOfAnAbsentLineFromAnOlderRecord(t *testing.T) {
	b := planBoxPolicy(t, poAbsentBlock, poAbsentOwn)
	b.mustRun("device", "config", "pull", "lab-j")
	b.editRecord("lab-j", func(r *devconf.Record) {
		s := r.Sections[devconf.SectionPolicyOptions]
		s.Refs = nil
		r.Sections[devconf.SectionPolicyOptions] = s
	})
	out := unwrapPlan(b.run("device", "config", "plan", "lab-j", "--section", "policy-options", "--from", "192.0.2.50"))
	if strings.Contains(out, "delete policy-options prefix-list") || !strings.Contains(out, "tacctl device config pull lab-j") {
		t.Errorf("an older record is planned from:\n%s", out)
	}
}
