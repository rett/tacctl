package lifecycle

// The firewall block (D339) in a rollback to 0.2.30, which does not know it:
// the file leaves the store like the policy-options block's, whole, to the
// kept tree, and the name leaves the lists of tacctl.yaml. Nothing is deleted
// from a device (the terms the plan typed stay).

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const rbFirewall = "set firewall family inet filter protect-re term allow-snmp from source-prefix-list snmp-pollers\n" +
	"set firewall family inet filter protect-re term allow-snmp then accept\n" +
	"insert firewall family inet filter protect-re term allow-snmp before term deny-rest\n" +
	"set firewall family inet6 filter protect-re6 term allow-ssh then accept\n" +
	"delete firewall family inet filter old-filter\n"

func (s *rbSandbox) firewallState() {
	s.t.Helper()
	s.write(s.p.Overrides, rbConf+"blocks:\n  lab:\n    juniper:\n    - snmp\n    - firewall\n    - system\n  dc1:\n    juniper:\n    - firewall\n", 0o640)
	s.write(s.blockFile("lab", "juniper", "firewall"), rbFirewall, 0o600)
	s.write(s.blockFile("lab", "juniper", "snmp"), "set snmp contact noc\n", 0o600)
	s.write(s.blockFile("lab", "juniper", "system"), "set system time-zone UTC\n", 0o600)
	s.write(s.blockFile("dc1", "juniper", "firewall"), rbFirewall, 0o600)
	s.reload()
	s.in.Target = RollbackTarget0230
}

func TestRollbackFirewallPlanNamesTheFiltersAndApplyMovesTheFiles(t *testing.T) {
	s := newRBSandbox(t)
	s.firewallState()
	before := s.snapshotOf()
	p, err := PlanRollback(s.in)
	if err != nil {
		t.Fatal(err)
	}
	text := planText(p)
	for _, want := range []string{
		"remove firewall from blocks.lab.juniper (snmp, system stays)",
		"remove firewall from blocks.dc1.juniper (nothing is left in the list, so the key goes)",
		"scope lab, firewall: moved out of the store",
		"filter protect-re (inet): 1 term", "filter protect-re6 (inet6): 1 term", "1 delete line (not managed on the device)",
		"the policy-options and firewall blocks",
		"tacctl scope block lab juniper set firewall --file " + filepath.Join(filepath.Dir(s.p.BlocksDir), "blocks-rolled-back", "lab", "juniper", "firewall"),
		"Nothing is deleted from a device",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the plan lacks %q:\n%s", want, text)
		}
	}
	if files, lists := p.BlocksConverted(); files != 2 || lists != 2 {
		t.Errorf("converted files %d lists %d", files, lists)
	}
	if len(before) != len(s.snapshotOf()) {
		t.Error("the dry run wrote")
	}

	if _, err := ApplyRollback(p); err != nil {
		t.Fatal(err)
	}
	kept := filepath.Join(filepath.Dir(s.p.BlocksDir), "blocks-rolled-back")
	for _, rel := range []string{"lab/juniper/firewall", "dc1/juniper/firewall"} {
		got, err := os.ReadFile(filepath.Join(kept, rel))
		if err != nil || string(got) != rbFirewall {
			t.Errorf("kept %s: %q %v", rel, got, err)
		}
	}
	for _, f := range []string{s.blockFile("lab", "juniper", "firewall"), s.blockFile("dc1", "juniper", "firewall")} {
		if _, err := os.Stat(f); err == nil {
			t.Errorf("%s stays in the store", f)
		}
	}
	for _, f := range []string{s.blockFile("lab", "juniper", "snmp"), s.blockFile("lab", "juniper", "system")} {
		if _, err := os.Stat(f); err != nil {
			t.Errorf("%s went: %v", f, err)
		}
	}
	y, _ := os.ReadFile(s.p.Overrides)
	if strings.Contains(string(y), "firewall") || strings.Contains(string(y), "dc1") || !strings.Contains(string(y), "- snmp\n    - system") {
		t.Errorf("tacctl.yaml:\n%s", y)
	}
	// the same again: nothing to do
	s.reload()
	s.in.Target = RollbackTarget0230
	p2, err := PlanRollback(s.in)
	if err != nil {
		t.Fatal(err)
	}
	if files, lists := p2.BlocksConverted(); files != 0 || lists != 0 || p2.NeedsYes() {
		t.Errorf("a second plan: %d files, %d lists:\n%s", files, lists, planText(p2))
	}
}
