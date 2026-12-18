package cli

// The name of tacctl's own Junos filter is reserved (0.2.31): a firewall block
// that states terms of a filter of that name is refused at check, set and edit,
// for the scope's name (MGMT-ACL unless renamed), and so is a rename of the
// filter to a name a block uses. A store that has such a block anyway (a block
// of an earlier build, a name set before) still pulls: the block's statements
// of that filter are left out and the plan says so.

import (
	"os"
	"strings"
	"testing"
)

// mgmtClashBlock is a firewall block with one filter of the given name and one
// of its own.
func mgmtClashBlock(name string) string {
	return "set firewall family inet filter " + name + " term allow-ssh from protocol tcp\n" +
		"set firewall family inet filter " + name + " term allow-ssh then accept\n" +
		"set firewall family inet filter protect-re term allow-snmp from protocol udp\n" +
		"set firewall family inet filter protect-re term allow-snmp then accept\n"
}

const mgmtClashWhy = "which is the management filter tacctl renders for scope 'lab'"

// check, set and edit refuse the name, at the scope and at a device, with the
// default name and with the scope's own; nothing is written.
func TestFirewallBlockRefusesTheManagementFilterName(t *testing.T) {
	b := newPullBox(t)
	b.devices([3]string{"lab-j", "192.168.1.20", "juniper"})
	f := b.sb.blockFile("fw.txt", mgmtClashBlock("MGMT-ACL"))

	out := b.run("scope", "block", "lab", "juniper", "check", "firewall", "--file", f)
	if b.sb.code != 1 || !strings.Contains(out, "error: the firewall block names the filter MGMT-ACL, "+mgmtClashWhy) {
		t.Errorf("check: %d\n%s%s", b.sb.code, out, b.sb.stderr())
	}
	out = b.run("scope", "block", "lab", "juniper", "set", "firewall", "--file", f, "--yes")
	if b.sb.code != 1 || !strings.Contains(out+b.sb.stderr(), "Nothing was written.") || !strings.Contains(out, mgmtClashWhy) {
		t.Errorf("set: %d\n%s%s", b.sb.code, out, b.sb.stderr())
	}
	if _, err := os.Stat(b.sb.path("state/blocks")); !os.IsNotExist(err) {
		t.Errorf("the store was written: %v", err)
	}
	// a device's own block
	out = b.run("device", "block", "lab-j", "check", "firewall", "--file", f)
	if b.sb.code != 1 || !strings.Contains(out, "error: the firewall block names the filter MGMT-ACL, "+mgmtClashWhy) {
		t.Errorf("device check: %d\n%s%s", b.sb.code, out, b.sb.stderr())
	}
	out = b.run("device", "block", "lab-j", "set", "firewall", "--file", f, "--yes")
	if b.sb.code != 1 || !strings.Contains(out+b.sb.stderr(), "Nothing was written.") {
		t.Errorf("device set: %d\n%s%s", b.sb.code, out, b.sb.stderr())
	}
	// another name is the owner's: ok at both
	g := b.sb.blockFile("ok.txt", mgmtClashBlock("MGMT-ACL-2"))
	if out := b.run("scope", "block", "lab", "juniper", "check", "firewall", "--file", g); b.sb.code != 0 || !strings.Contains(out, "ok.") {
		t.Errorf("another name: %d\n%s%s", b.sb.code, out, b.sb.stderr())
	}
	// the scope's own name for the filter is the reserved one, and MGMT-ACL is free
	b.run("scope", "mgmt-acl", "lab", "juniper-name", "RE-GUARD")
	if b.sb.code != 0 {
		t.Fatalf("juniper-name: %d %s", b.sb.code, b.sb.stderr())
	}
	out = b.run("scope", "block", "lab", "juniper", "check", "firewall", "--file", b.sb.blockFile("re.txt", mgmtClashBlock("RE-GUARD")))
	if b.sb.code != 1 || !strings.Contains(out, "names the filter RE-GUARD, "+mgmtClashWhy) {
		t.Errorf("the scope's name: %d\n%s%s", b.sb.code, out, b.sb.stderr())
	}
	if out := b.run("scope", "block", "lab", "juniper", "check", "firewall", "--file", f); b.sb.code != 0 || !strings.Contains(out, "ok.") {
		t.Errorf("the default name is free after the rename: %d\n%s%s", b.sb.code, out, b.sb.stderr())
	}
}

// edit refuses it as check does: the editor's text is examined again.
func TestEditRefusesTheManagementFilterName(t *testing.T) {
	b := newEditBox(t)
	ed := b.editor("ed-clash", "printf 'set firewall family inet filter MGMT-ACL term t then accept\\n' >> \"$f\"")
	out := b.edit("n\n", ed, "firewall")
	if b.sb.code != 1 || !strings.Contains(out+b.sb.stderr(), "names the filter MGMT-ACL") || !strings.Contains(out+b.sb.stderr(), "Nothing was written.") {
		t.Errorf("edit: %d\n%s%s", b.sb.code, out, b.sb.stderr())
	}
	if _, err := os.Stat(b.sb.path("state/blocks")); !os.IsNotExist(err) {
		t.Errorf("the store was written: %v", err)
	}
}

// Renaming tacctl's filter, for the scope or for every scope, to a name a
// block uses is refused, and nothing is changed; a name no block uses is not.
func TestMgmtFilterRenameRefusedForAName(t *testing.T) {
	b := newPullBox(t)
	b.devices([3]string{"lab-j", "192.168.1.20", "juniper"})
	b.sb.blk("", "lab", "juniper", "set", "firewall", "--file", b.sb.blockFile("fw.txt", mgmtClashBlock("protect-re")), "--yes")
	b.sb.expect(0, "", "")
	for _, args := range [][]string{
		{"scope", "mgmt-acl", "lab", "juniper-name", "protect-re"},
		{"config", "mgmt-acl", "juniper-name", "protect-re"},
	} {
		out := b.run(args...)
		if b.sb.code != 1 || !strings.Contains(out+b.sb.stderr(), "states terms of, and tacctl's management filter") || !strings.Contains(out+b.sb.stderr(), "scope 'lab'") ||
			!strings.Contains(out+b.sb.stderr(), "Nothing was changed.") {
			t.Errorf("%v: %d\n%s%s", args, b.sb.code, out, b.sb.stderr())
		}
		if got := b.run("scope", "mgmt-acl", "lab", "juniper-name"); !strings.Contains(got, "MGMT-ACL") {
			t.Errorf("%v changed the name:\n%s", args, got)
		}
	}
	// a scope with a name of its own is not reached by the global name
	b.run("scope", "mgmt-acl", "lab", "juniper-name", "RE-GUARD")
	b.run("config", "mgmt-acl", "juniper-name", "protect-re")
	if b.sb.code != 0 {
		t.Errorf("the global name is refused for a scope that has its own: %d\n%s", b.sb.code, b.sb.stderr())
	}
	// a device's own block counts as well
	b2 := newPullBox(t)
	b2.devices([3]string{"lab-j", "192.168.1.20", "juniper"})
	b2.run("device", "block", "lab-j", "set", "firewall", "--file", b2.sb.blockFile("fw.txt", mgmtClashBlock("protect-re")), "--yes")
	if b2.sb.code != 0 {
		t.Fatalf("device set: %d\n%s", b2.sb.code, b2.sb.stderr())
	}
	out := b2.run("scope", "mgmt-acl", "lab", "juniper-name", "protect-re")
	if b2.sb.code != 1 || !strings.Contains(out+b2.sb.stderr(), "device 'lab-j'") {
		t.Errorf("a device's block: %d\n%s%s", b2.sb.code, out, b2.sb.stderr())
	}
	// no block uses it: set
	b2.run("scope", "mgmt-acl", "lab", "juniper-name", "RE-GUARD")
	if b2.sb.code != 0 {
		t.Errorf("a free name: %d\n%s", b2.sb.code, b2.sb.stderr())
	}
}

// A store that has such a block already (it was fine before the name was
// reserved) does not make the scope unpullable: the device pulls, the plan
// leaves the management filter's statements out of the block and says so, the
// block's other filter is planned, and block list names the finding.
func TestPullAndPlanWithAStoredBlockThatNamesTheManagementFilter(t *testing.T) {
	b := newPullBox(t)
	b.devices([3]string{"lab-j", "192.168.1.20", "juniper"})
	// the scope's filter is renamed and has a permit list; the block is put in
	// the store as an earlier build kept it (the name was free then)
	b.run("scope", "mgmt-acl", "lab", "juniper-name", "MGMT-ACL-X")
	b.run("scope", "mgmt-acl", "lab", "add", "10.0.0.0/24")
	if b.sb.code != 0 {
		t.Fatalf("mgmt-acl add: %d %s", b.sb.code, b.sb.stderr())
	}
	if err := os.MkdirAll(b.sb.path("state/blocks/lab/juniper"), 0o700); err != nil {
		t.Fatal(err)
	}
	b.sb.write("state/blocks/lab/juniper/firewall", mgmtClashBlock("MGMT-ACL-X"), 0o600)
	b.sb.write("state/tacctl.yaml", b.sb.overrides()+"blocks:\n  lab:\n    juniper:\n    - firewall\n", 0o640)
	text := b.expected("lab-j")
	if strings.Contains(text, "filter MGMT-ACL-X term allow-ssh") {
		t.Fatalf("the rendering holds the block's statements of the management filter:\n%s", text)
	}
	b.serve("juniper", text)
	b.servePlain(text)
	out := b.run("device", "config", "pull", "lab-j")
	if b.sb.code != 0 || strings.Contains(out+b.sb.stderr(), "cannot build the expected configuration") {
		t.Fatalf("pull: %d\n%s%s", b.sb.code, out, b.sb.stderr())
	}
	plan := unwrapPlan(b.run("device", "config", "plan", "lab-j"))
	if !strings.Contains(plan, "the firewall block names the filter MGMT-ACL-X, which is the management filter tacctl renders itself") ||
		!strings.Contains(plan, "left out of the plan and of the comparison") {
		t.Errorf("the plan does not say the filter is left out:\n%s", plan)
	}
	if strings.Contains(plan, "filter MGMT-ACL-X term allow-ssh") {
		t.Errorf("the plan types a term of the management filter:\n%s", plan)
	}
	if list := b.run("scope", "block", "lab", "juniper", "list"); !strings.Contains(list, "names the management filter, left out of every plan") {
		t.Errorf("block list:\n%s", list)
	}
}
